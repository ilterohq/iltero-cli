"""``iltero iac check --stage plan`` end to end under the real pinned binary: the exit matrix and the record."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from iltero_schemas.canonical import digest

from iltero import cli
from iltero.core.exit_codes import ExitCode
from tests.conftest import git_project, own
from tests.golden.iac.refresh import FIXTURES
from tests.smoke.conftest import OVERRIDE, requires_opa

pytestmark = requires_opa
Assure = Callable[..., tuple[int, str]]
PLAN_STARTERS = (
    "ILT.IAC.RESOURCE.AWS.RDS.BACKUPS_KEPT_7_DAYS",
    "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC",
    "ILT.IAC.RESOURCE.AWS.RDS.PRODUCTION_INSTANCE_CLASS",
    "ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED",
    "ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED",
)
# (fixture, assertions) → (enforcing exit, advisory exit). The assertion set decides as much as the plan:
# the encryption rule holds over plan-create, so that pair is the only way to earn a 0.
PASSING = ("ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED",)
# Without the server, nothing says whether the environment is production, so the production check is undecided.
FAILING = tuple(name for name in PLAN_STARTERS if name != "ILT.IAC.RESOURCE.AWS.RDS.PRODUCTION_INSTANCE_CLASS")
MATRIX: dict[str, tuple[tuple[str, ...], ExitCode, ExitCode]] = {
    "a passing check": ("plan-create", PASSING, ExitCode.OK, ExitCode.OK),
    "a failed check": ("plan-create", FAILING, ExitCode.ASSERTION_FAILED, ExitCode.OK),
    "a production check without the server": ("plan-create", PLAN_STARTERS, ExitCode.INDETERMINATE, ExitCode.OK),
    "an undecided check": (
        "plan-shapes",
        ("ILT.IAC.RESOURCE.AWS.RDS.BACKUPS_KEPT_7_DAYS",),
        ExitCode.INDETERMINATE,
        ExitCode.OK,
    ),
    # No assertion found a resource in scope. Each still counts as evaluated, so the stage is met. The unit tests
    # check that its evidence names the gap.
    "no subject in scope": ("plan-move", PLAN_STARTERS, ExitCode.OK, ExitCode.OK),
}


@pytest.fixture
def assure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Assure:
    # The project blocks on a value known only after the deployment, so an undecided check holds the gate here.
    project = git_project(tmp_path / "project", *PLAN_STARTERS, blocks_late_values=True)
    monkeypatch.chdir(project)
    if OVERRIDE:  # the root fixtures clear it; the command reads it as a setting
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)

    def _assure(fixture: str, *extra: str, assertions: tuple[str, ...] = PLAN_STARTERS) -> tuple[int, str]:
        plan = FIXTURES / "iac" / "terraform" / f"{fixture}.json"
        argv = ["--scratch-dir", str(tmp_path / "state"), "iac", "check", "--stage", "plan", "--plan", str(plan)]
        argv += ["--out", str(tmp_path / "out"), *extra]
        for assertion_id in assertions:
            argv += ["--assertions", str(project / "assertions" / f"{own(assertion_id)}.yaml")]
        monkeypatch.setattr(sys, "argv", ["iltero", *argv])
        code = cli._run()
        captured = capsys.readouterr()
        return code, captured.out + captured.err

    return _assure


@pytest.mark.parametrize("case", list(MATRIX))
def test_the_exit_matrix_over_the_real_fixtures(assure: Assure, tmp_path: Path, case: str) -> None:
    fixture, assertions, enforcing, advisory = MATRIX[case]
    code, output = assure(fixture, assertions=assertions)
    assert code == enforcing, output
    code, output = assure(fixture, "--unit", "again", "--advisory", assertions=assertions)
    assert code == advisory, output
    run = json.loads((tmp_path / "out" / "run.json").read_bytes())
    assert run["exit_codes"] == {"plan": int(enforcing)}
    assert run["units"]["again"]["stages"]["plan"] == {"exit_code": int(enforcing), "enforcement_mode": "advisory"}


def test_the_record_is_whole_and_every_digest_it_cites_is_true(assure: Assure, tmp_path: Path) -> None:
    code, _ = assure("plan-create")
    assert code == ExitCode.INDETERMINATE  # the production check is undecided without the server
    out = tmp_path / "out"
    unit = out / "units" / "root"
    car = json.loads((unit / "car.json").read_bytes())
    assert car["run"]["opened_by"] == "local" and car["all_expected_stages_reported"] is False
    # An undecided check still counts as a check that was made, so the evidence is whole. The undecided check shows in
    # the status counts and in exit 3.
    assert "trust_level" not in car and car["evidence_status"]["value"] == "whole"
    assert car["verdict"] == {"value": "not_met", "reason": None, "computed_from": "stage_precedence", "stage": "plan"}
    counts = car["coverage"]["status_counts"]
    assert (counts["fail"], counts["pass"], counts["unknown"]) == (2, 2, 1)
    events = car["events"]
    assert len(events) == 5 == car["coverage"]["evaluations"]
    by_path = {ref["path"]: ref for ref in car["evidence_refs"]}
    for path, ref in by_path.items():
        assert digest((out / path).read_bytes()) == ref["digest"]
    for event in events:
        context = unit / "plan" / "contexts" / event["provenance"]["input_digest"].replace(":", "-", 1)
        assert context.exists()
        assert digest(context.read_bytes()) == event["provenance"]["input_digest"]
        stem = f"{event['assertion']['id']}@{event['assertion']['version']}"
        assert (
            digest((unit / "plan" / "assertions" / f"{stem}.rego").read_bytes())
            == event["provenance"]["compiled_digest"]
        )
        assert event["provenance"]["evaluator"]["digest"] == car["stages"]["plan"]["execution"]["evaluator"]["digest"]
    events_file = json.loads((unit / "plan" / "events.json").read_bytes())
    assert events_file["events"] == events
    assert car["stages"]["plan"]["events"]["digest"] == digest((unit / "plan" / "events.json").read_bytes())
    # No stand-in secret survives anywhere in the record, by either redaction ingress.
    for path in out.rglob("*"):
        if path.is_file():
            assert b"fixture-db-password-not-real" not in path.read_bytes(), path


def test_nothing_is_written_under_the_working_directory(assure: Assure, tmp_path: Path) -> None:
    project = tmp_path / "project"
    before = {p for p in project.rglob("*") if ".git" not in p.parts}
    assure("plan-create")
    assert {p for p in project.rglob("*") if ".git" not in p.parts} == before
    assert not list((tmp_path / "state" / "runs").iterdir())
