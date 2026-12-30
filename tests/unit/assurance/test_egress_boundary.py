"""Nothing sensitive leaves the runner: byte-level, over every path a value can take out.

The real plan fixture carries stand-in secrets in every place Terraform can
put one — a sensitive attribute, a sensitive variable, a sensitive module
input copied into a tag, provider credentials in the configuration, a
credential in a connection URL, a credential-shaped string in ``user_data``.
After redaction, none of them may appear in the observation, in the
artifact, in either report, or in any evaluation input built from them.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from iltero_schemas.canonical import canonical_bytes

from iltero.assurance.artifacts.writer import write_artifact
from iltero.assurance.context.builder import plan_contexts, plan_envelope
from iltero.assurance.iac.adapters.terraform.plan import load_plan
from iltero.assurance.iac.context.plan import plan_facts
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.digest_rule import TOOL_RUN_DIGESTS
from tests.conftest import TERRAFORM
from tests.golden.iac.refresh import REFERENCE_TIME, RUN, SCOPE, SOURCE, UNIT, plan_assertions

FIXTURES = Path(__file__).resolve().parents[3] / "tests" / "fixtures"
# Every stand-in secret each fixture contains, as written in the configuration next to it.
STAND_INS = {
    "plan-create": (
        "fixture-db-password-not-real",
        "fixture-secret-key-not-real",
        "fixture-smtp-login-not-real",
        "fixture-conn-password-not-real",
        "FIXTUREACCESSKEYID",
        "AKIAIOSFODNN7EXAMPLE",
        "fixture/secret/not/real",
    ),
    "plan-move": ("fixture-api-token-not-real",),
    "plan-shapes": (
        "fixture-secret-key-not-real",
        "fixture-wo-constant-not-real",
        "fixture-wo-variable-not-real",
        "fixture-unplanned-secret-not-real",
        "AKIAIOSFODNN7EXAMPLE",
    ),
    "plan-shapes-targeted": (
        "fixture-secret-key-not-real",
        "fixture-wo-constant-not-real",
        "fixture-wo-variable-not-real",
        "fixture-unplanned-secret-not-real",
        "AKIAIOSFODNN7EXAMPLE",
    ),
}


@pytest.mark.parametrize("name", list(STAND_INS))
def test_the_fixture_really_contains_every_stand_in(name: str) -> None:
    raw = (FIXTURES / "iac" / "terraform" / f"{name}.json").read_bytes()
    for secret in STAND_INS[name]:
        assert secret.encode() in raw


@pytest.mark.parametrize("name", list(STAND_INS))
def test_no_stand_in_survives_either_ingress(name: str, tmp_path: Path) -> None:
    fixture = FIXTURES / "iac" / "terraform" / f"{name}.json"
    outcome = load_plan(fixture)
    policy = policy_from_config(None)
    facts = plan_facts(outcome, TERRAFORM, policy, digests=TOOL_RUN_DIGESTS, saved_plan=None)
    observation = facts.observation
    ref = write_artifact(
        outcome.document,
        source=fixture,
        source_digest=outcome.source_digest,
        marks=outcome.document_marks,
        anchors=outcome.document_anchors,
        names=outcome.document_names,
        known_sensitive=outcome.sensitive_values,
        policy=policy,
        collector="terraform_plan",
        out_dir=tmp_path,
    )
    envelope = plan_envelope(
        facts, run=RUN, reference_time=REFERENCE_TIME, scope=SCOPE, source=SOURCE, unit=UNIT, rules=()
    )
    contexts = [context for assertion in plan_assertions() for context in plan_contexts(assertion, envelope)]
    assert contexts or name in ("plan-move", "plan-shapes-targeted"), (
        "no evaluation input was built; the check is empty"
    )
    egress = [
        canonical_bytes(observation.tree),
        json.dumps(observation.report.as_dict()).encode(),
        ref.path.read_bytes(),
        json.dumps(ref.as_dict()).encode(),
        *(canonical_bytes(context.document) for context in contexts),
    ]
    for data in egress:
        for secret in STAND_INS[name]:
            assert secret.encode() not in data, secret
