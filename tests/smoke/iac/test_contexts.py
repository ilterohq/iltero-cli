"""The golden contexts, evaluated by the compiled starter assertions under the real pinned binary.

The contexts are built from real plans; the assertions are the shipped ones.
Each verdict below is a fact about the fixture: what the plan says, what was
hidden, and what the rule makes of it. Every golden context has a line here,
so a new one cannot go unverified.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from iltero_schemas.opa import PolicyAnswer

from iltero.assurance.assertions.loader import load_assertions
from iltero.assurance.bundle.build import EvaluatorBundle, build_local_bundle
from iltero.assurance.evaluation.compile import compile_all
from iltero.assurance.evaluation.evaluator import OpaAssertionEvaluator, Sandbox
from iltero.assurance.evaluation.opa_binary import OpaBinary
from tests.conftest import STARTER_FILES
from tests.golden.iac.refresh import GOLDEN
from tests.smoke.conftest import requires_opa

pytestmark = requires_opa
CONTEXTS = GOLDEN / "contexts"
RETENTION_UNKNOWN = {"path": "resource.after.backup_retention_period", "reason": "known_after_deploy"}
ENCRYPTION_UNKNOWN = {"path": "resource.after.server_side_encryption_configuration", "reason": "known_after_deploy"}
NO_OPEN_SSH_OR_RDP = "ILT.IAC.RESOURCE.AWS.EC2.NO_OPEN_SSH_OR_RDP"
KMS = "ILT.IAC.RESOURCE.AWS.S3.KMS_ENCRYPTED"
# (fixture, assertion, subject file) → status and the ``unknown`` observation (the path and reason
# the verdict could not be reached for; None when it was).
EXPECTED: dict[tuple[str, str, str], tuple[str, dict[str, Any] | None]] = {
    ("plan-create", "ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED", "aws_db_instance.payments"): ("pass", None),
    ("plan-create", "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC", "aws_db_instance.payments"): ("pass", None),
    # Retention is 3 days, under the 7 the check requires.
    ("plan-create", "ILT.IAC.RESOURCE.AWS.RDS.BACKUPS_KEPT_7_DAYS", "aws_db_instance.payments"): ("fail", None),
    # The instance class is db.t3.micro, which a production database may not use.
    ("plan-create", "ILT.IAC.RESOURCE.AWS.RDS.PRODUCTION_INSTANCE_CLASS", "aws_db_instance.payments"): ("fail", None),
    # The access block leaves restrict_public_buckets false.
    ("plan-create", "ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED", "aws_s3_bucket.logs"): ("fail", None),
    # Neither instance sets storage encryption.
    ("plan-shapes", "ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED", "aws_db_instance.w"): ("fail", None),
    ("plan-shapes", "ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED", "aws_db_instance.w2"): ("fail", None),
    ("plan-shapes", "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC", "aws_db_instance.w"): ("pass", None),
    ("plan-shapes", "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC", "aws_db_instance.w2"): ("pass", None),
    # Retention is known only after apply.
    ("plan-shapes", "ILT.IAC.RESOURCE.AWS.RDS.BACKUPS_KEPT_7_DAYS", "aws_db_instance.w"): (
        "unknown",
        RETENTION_UNKNOWN,
    ),
    ("plan-shapes", "ILT.IAC.RESOURCE.AWS.RDS.BACKUPS_KEPT_7_DAYS", "aws_db_instance.w2"): (
        "unknown",
        RETENTION_UNKNOWN,
    ),
    # The instance class is db.t3.micro, which a production database may not use.
    ("plan-shapes", "ILT.IAC.RESOURCE.AWS.RDS.PRODUCTION_INSTANCE_CLASS", "aws_db_instance.w"): ("fail", None),
    ("plan-shapes", "ILT.IAC.RESOURCE.AWS.RDS.PRODUCTION_INSTANCE_CLASS", "aws_db_instance.w2"): ("fail", None),
    # No access block refers to the bucket.
    ("plan-shapes", "ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED", "aws_s3_bucket.b"): ("fail", None),
    # The group lets in only 10.0.0.0/16, on port 5432.
    ("plan-create", NO_OPEN_SSH_OR_RDP, "aws_security_group.db"): ("pass", None),
    # Each bucket's encryption settings are known only after apply.
    ("plan-create", KMS, "aws_s3_bucket.logs"): ("unknown", ENCRYPTION_UNKNOWN),
    ("plan-shapes", KMS, "aws_s3_bucket.b"): ("unknown", ENCRYPTION_UNKNOWN),
    # The code of both groups gives no inbound rule, so a new group has none. The separate rule opens port 1 to no
    # address range.
    ("plan-shapes", NO_OPEN_SSH_OR_RDP, "aws_security_group.sg"): ("pass", None),
    ("plan-shapes", NO_OPEN_SSH_OR_RDP, "aws_security_group.sg2"): ("pass", None),
    ("plan-shapes", NO_OPEN_SSH_OR_RDP, "aws_security_group_rule.r"): ("pass", None),
    ("plan-shapes-targeted", NO_OPEN_SSH_OR_RDP, "aws_security_group.sg"): ("pass", None),
    ("plan-shapes-targeted", NO_OPEN_SSH_OR_RDP, "aws_security_group.sg2"): ("pass", None),
    ("plan-shapes-targeted", NO_OPEN_SSH_OR_RDP, "aws_security_group_rule.r"): ("pass", None),
}


@pytest.fixture(scope="module")
def bundle(binary: OpaBinary, tmp_path_factory: pytest.TempPathFactory) -> EvaluatorBundle:
    state = tmp_path_factory.mktemp("state")
    compiled = compile_all(load_assertions(STARTER_FILES).assertions, (), ())
    return build_local_bundle(compiled, binary, work_dir=state / "run", base=state)


@pytest.fixture(scope="module")
def evaluator(binary: OpaBinary, tmp_path_factory: pytest.TempPathFactory) -> OpaAssertionEvaluator:
    state = tmp_path_factory.mktemp("eval")
    sandbox = Sandbox(timeout_seconds=30.0, memory_bytes=512 * 1024 * 1024)
    return OpaAssertionEvaluator(binary, sandbox, work_dir=state / "e", base=state)


def test_every_golden_context_has_an_expected_verdict() -> None:
    files = {
        (path.parent.parent.name, path.parent.name, path.stem)
        for path in CONTEXTS.rglob("*.json")
        if path.name != "index.json"
    }
    assert files == set(EXPECTED)


@pytest.mark.parametrize("case", sorted(EXPECTED), ids=lambda case: "/".join(case))
def test_a_golden_context_gets_the_verdict_the_fixture_deserves(
    bundle: EvaluatorBundle, evaluator: OpaAssertionEvaluator, case: tuple[str, str, str]
) -> None:
    fixture, assertion_id, subject = case
    golden = json.loads((CONTEXTS / fixture / assertion_id / f"{subject}.json").read_text(encoding="utf-8"))
    evaluation = evaluator.evaluate(bundle.tarball, bundle.tarball_digest, assertion_id, [golden["context"]])
    (answer,) = evaluation.answers
    assert isinstance(answer, PolicyAnswer), answer
    status, unknown = EXPECTED[case]
    assert answer.status == status
    assert answer.subject == {"kind": "resource", "key": golden["context"]["subject"]["key"]}
    assert answer.observations["unknown"] == unknown
