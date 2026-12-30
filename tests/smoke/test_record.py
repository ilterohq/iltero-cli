"""A record produced by a real evaluation is bundled and verified end to end."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from iltero_schemas.models.common.verification import VerificationReport

from iltero import cli
from iltero.assurance.car.record_package import ASSERTIONS_DIR, CAR_FILE, MANIFEST_FILE
from iltero.assurance.car.report.markdown import escape as markdown_escape
from iltero.core.exit_codes import ExitCode
from tests.conftest import TERRAFORM_FIXTURES, git_project, own
from tests.smoke.conftest import OVERRIDE, requires_opa

pytestmark = requires_opa
Run = Callable[..., tuple[int, str]]
ASSERTIONS = ("ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED", "ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED")


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Run:
    project = git_project(tmp_path / "project", *ASSERTIONS)
    monkeypatch.chdir(project)
    if OVERRIDE:
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)

    def _run(*argv: str) -> tuple[int, str]:
        monkeypatch.setattr(sys, "argv", ["iltero", *argv])
        code = cli._run()
        captured = capsys.readouterr()
        return code, captured.out + captured.err

    return _run


def test_a_real_run_is_bundled_and_verifies(run: Run, tmp_path: Path) -> None:
    out = tmp_path / "out"
    plan = TERRAFORM_FIXTURES / "plan-create.json"
    argv = ["--scratch-dir", str(tmp_path / "state"), "iac", "check", "--stage", "plan", "--plan", str(plan)]
    code, output = run(*argv, "--out", str(out))
    assert code == ExitCode.ASSERTION_FAILED, output  # the bucket's access block leaves one setting off
    code, output = run("record", "build", "--out", str(out), "--allow-missing-stages")
    assert code == ExitCode.OK, output
    (bundle,) = list((out / "units" / "root").glob("car-*"))
    code, output = run("record", "verify", str(bundle), "--format", "json")
    assert code == ExitCode.OK, output
    # The report is the first document on stdout; the notes after it go to stderr.
    report = VerificationReport.model_validate(json.JSONDecoder().raw_decode(output)[0])
    assert report.properties.integrity.state == "claimed_by_record"

    car = json.loads((bundle / CAR_FILE).read_bytes())
    manifest = json.loads((bundle / MANIFEST_FILE).read_bytes())
    # Every rule is in the bundle as its author wrote it, beside the program that ran.
    documents = {name for name in manifest["files"] if name.startswith(f"{ASSERTIONS_DIR}/")}
    for assertion_id in ASSERTIONS:
        stem = f"{ASSERTIONS_DIR}/{own(assertion_id)}@1.0.0"
        assert {f"{stem}.yaml", f"{stem}.rego", f"{stem}.ast.json"} <= documents
    # Every file the record cites is in the bundle, by its digest, and nothing points outside it.
    for ref in car["evidence_refs"]:
        assert manifest["files"][ref["path"]] == ref["digest"]
        assert not ref["path"].startswith("/") and ".." not in ref["path"]
    assert "fixture-db-password-not-real" not in (bundle / CAR_FILE).read_text(encoding="utf-8")


def test_the_run_directory_verifies_without_being_bundled(run: Run, tmp_path: Path) -> None:
    out = tmp_path / "out"
    plan = TERRAFORM_FIXTURES / "plan-shapes.json"
    argv = ["--scratch-dir", str(tmp_path / "state"), "iac", "check", "--stage", "plan", "--plan", str(plan)]
    run(*argv, "--out", str(out))
    code, output = run("record", "verify", str(out / "units" / "root"))
    assert code == ExitCode.OK, output


def test_a_real_run_is_reported_with_each_check_that_did_not_pass(run: Run, tmp_path: Path) -> None:
    out = tmp_path / "out"
    plan = TERRAFORM_FIXTURES / "plan-create.json"
    argv = ["--scratch-dir", str(tmp_path / "state"), "iac", "check", "--stage", "plan", "--plan", str(plan)]
    code, output = run(*argv, "--out", str(out))
    assert code == ExitCode.ASSERTION_FAILED, output
    assert "Not met: An S3 bucket has its own public access block with all four settings turned on" in output
    assert run("record", "build", "--out", str(out), "--allow-missing-stages")[0] == ExitCode.OK
    (bundle,) = list((out / "units" / "root").glob("car-*"))
    code, report = run("record", "report", str(bundle))
    assert code == ExitCode.OK, report
    assert "### Plan stage: " in report
    assert "Not met: An S3 bucket has its own public access block with all four settings turned on" in report
    assert markdown_escape("Integrity: the record's files agree.") in report
