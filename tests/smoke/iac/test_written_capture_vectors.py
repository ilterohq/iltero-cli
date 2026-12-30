"""The CLI's writer reproduces, byte for byte, the contract's sample records of a plan from four providers.

The plan is a real capture, made once with Terraform and once with OpenTofu, of one configuration: aws and awscc
buckets, a random password, a random id, and a null resource with and one without a provisioner. The plan stage reads
the pinned Checkov's report of each plan, and checks the starters and one check of the project's own.

The project's check names the random password's type, so the password stays in scope and the check evaluates it. No
check names the random id's type, so the id is left out as creating nothing outside the tool. One record shows both.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.conftest import FIXTURES, IAC_STARTER_FILES, TERRAFORM_FIXTURES
from tests.smoke.conftest import requires_opa
from tests.smoke.iac.test_written_vectors import _plan_stage
from tests.written_vectors import assert_reproduced, sample_record

pytestmark = [requires_opa, pytest.mark.usefixtures("written_as_the_samples")]
# A check of the project's own, on a resource type that creates nothing outside the tool.
PASSWORD_LONG_ENOUGH = """\
apiVersion: iltero.com/v1
kind: TechnicalAssertion
metadata:
  id: ACME.IAC.RESOURCE.RANDOM.PASSWORD.LONG_ENOUGH
  version: "1.0.0"
  title: A generated password is at least 16 characters long
spec:
  change_type: iac_change
  stage: plan
  target:
    kind: resource
    resources:
      - tool: terraform
        provider: random
        resource_types: [random_password]
  assert:
    path: resource.after.length
    greater_than_or_equal: 16
"""
# Each record, with the captured plan and the pinned Checkov's report of it.
CAPTURES = {
    "iac/local_run_captured_providers.json": ("plan-providers.json", "checkov-pinned-plan-providers.json"),
    "iac/local_run_captured_providers_opentofu.json": (
        "plan-providers-opentofu.json",
        "checkov-pinned-plan-providers-opentofu.json",
    ),
}


@pytest.mark.parametrize("name", sorted(CAPTURES))
def test_the_writer_reproduces_the_record_of_a_plan_from_four_providers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    plan, report = CAPTURES[name]
    vector = sample_record(name)
    own = tmp_path / "ACME.IAC.RESOURCE.RANDOM.PASSWORD.LONG_ENOUGH.yaml"
    own.write_text(PASSWORD_LONG_ENOUGH, encoding="utf-8")
    unit = _plan_stage(
        tmp_path,
        monkeypatch,
        vector,
        assertion_paths=[*IAC_STARTER_FILES, own],
        scans=(("checkov", FIXTURES / "iac" / "scanners" / report),),
        mapping=None,
        plan=TERRAFORM_FIXTURES / plan,
    )
    assert_reproduced(unit, name, vector)
