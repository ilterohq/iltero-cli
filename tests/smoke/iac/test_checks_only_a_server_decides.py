"""The plan stage of a local run with the shipped check of a production database's instance class.

Only a server says whether the environment is production. The check stays open in a local run, and the stage can still
be met, unless the plan already shows an instance class the check refuses.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from iltero import cli
from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.verified import verify_record
from iltero.core.exit_codes import ExitCode
from tests.conftest import TERRAFORM_FIXTURES, git_project, own, shipped_file
from tests.signing_keys_helper import signing_keys_source
from tests.smoke.conftest import OVERRIDE, requires_opa

pytestmark = requires_opa
ENCRYPTED = "ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED"
OPEN_KINDS = ["value_only_a_server_supplies", "checked_after_deployment"]
PRODUCTION_CLASS = "ILT.IAC.RESOURCE.AWS.RDS.PRODUCTION_INSTANCE_CLASS"
Check = Callable[..., tuple[int, str]]


@pytest.fixture
def check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Check:
    project = git_project(tmp_path / "project", ENCRYPTED, PRODUCTION_CLASS)
    monkeypatch.chdir(project)
    if OVERRIDE:  # the root fixtures clear it; the command reads it as a setting
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)

    def _check(
        instance_class: str, production_class: Path, fixture: str = "plan-create", known_after_deployment: bool = False
    ) -> tuple[int, str]:
        text = (TERRAFORM_FIXTURES / f"{fixture}.json").read_text(encoding="utf-8")
        document = json.loads(text.replace("db.t3.micro", instance_class))
        for resource in document["resource_changes"] if known_after_deployment else ():
            if resource["type"] == "aws_db_instance":
                del resource["change"]["after"]["instance_class"]
                resource["change"]["after_unknown"]["instance_class"] = True
        plan = tmp_path / "plan.json"
        plan.write_text(json.dumps(document), encoding="utf-8")
        argv = ["--scratch-dir", str(tmp_path / "state"), "iac", "check", "--stage", "plan", "--plan", str(plan)]
        for each in (project / "assertions" / f"{own(ENCRYPTED)}.yaml", production_class):
            argv += ["--assertions", str(each)]
        monkeypatch.setattr(sys, "argv", ["iltero", *argv, "--out", str(tmp_path / "out")])
        code = cli._run()
        captured = capsys.readouterr()
        return code, " ".join((captured.out + captured.err).split())

    return _check


def test_an_allowed_instance_class_leaves_the_shipped_check_open_and_the_step_passes(check: Check) -> None:
    code, output = check("db.m5.large", shipped_file(f"{PRODUCTION_CLASS}.yaml"))
    assert code == ExitCode.OK, output
    assert f"not decided. Assertion: {PRODUCTION_CLASS}." in output


def test_an_instance_class_the_check_refuses_keeps_the_stage_undecided(check: Check) -> None:
    code, output = check("db.t3.micro", shipped_file(f"{PRODUCTION_CLASS}.yaml"))
    assert code == ExitCode.INDETERMINATE, output


def test_an_instance_class_known_only_after_the_deployment_keeps_the_stage_undecided(check: Check) -> None:
    code, output = check("db.m5.large", shipped_file(f"{PRODUCTION_CLASS}.yaml"), known_after_deployment=True)
    assert code == ExitCode.INDETERMINATE, output


def test_the_project_s_own_copy_keeps_the_stage_undecided(check: Check, tmp_path: Path) -> None:
    code, output = check("db.m5.large", tmp_path / "project" / "assertions" / f"{own(PRODUCTION_CLASS)}.yaml")
    assert code == ExitCode.INDETERMINATE, output


def test_a_postponed_check_and_one_only_a_server_decides_are_both_left_open(check: Check, tmp_path: Path) -> None:
    """The record lists both gaps, in the contract's order, and verifies."""
    code, output = check("db.m5.large", shipped_file(f"{PRODUCTION_CLASS}.yaml"), "plan-rds-storage-encrypted-unknown")
    unit = tmp_path / "out" / "units" / "root"
    record = load_record(unit)
    kinds = [gap.kind for gap in record.car.coverage.gaps]
    assert [kind for kind in kinds if kind in OPEN_KINDS] == OPEN_KINDS, output
    # Neither check passed, so the stage decided nothing.
    assert code == ExitCode.INDETERMINATE, output
    report = verify_record(
        record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    assert report.problems == ()
