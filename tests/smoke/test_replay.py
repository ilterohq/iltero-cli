"""Replay under the real evaluator: what reproduces, what is refused, and what does not come out the same."""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import digest
from iltero_schemas.opa import OPA_RELEASE_PIN

from iltero import cli
from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.replay import DIFFERENT_EVALUATOR
from iltero.assurance.car.verified import verify_record
from iltero.core.exit_codes import ExitCode
from tests.conftest import TERRAFORM_FIXTURES, git_project, own, rewrite_record
from tests.signing_keys_helper import signing_keys_source
from tests.smoke.conftest import OVERRIDE, requires_opa

pytestmark = requires_opa
Run = Callable[..., tuple[int, str]]
ASSERTIONS = ("ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED", "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC")
NOT_PUBLIC = own("ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC")


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Run:
    project = git_project(tmp_path / "project", *ASSERTIONS)
    monkeypatch.chdir(project)
    if OVERRIDE:
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)

    def _run(*argv: str) -> tuple[int, str]:
        monkeypatch.setattr(sys, "argv", ["iltero", "--scratch-dir", str(tmp_path / "state"), *argv])
        code = cli._run()
        captured = capsys.readouterr()
        return code, captured.out + captured.err

    return _run


@pytest.fixture
def evaluated(run: Run, tmp_path: Path) -> Path:
    """A record of a real evaluation: both rules hold over the plan fixture."""
    plan = TERRAFORM_FIXTURES / "plan-create.json"
    code, output = run("iac", "check", "--stage", "plan", "--plan", str(plan), "--out", str(tmp_path / "out"))
    assert code == ExitCode.OK, output
    return tmp_path / "out" / "units" / "root"


def _report(run: Run, unit: Path) -> dict[str, Any]:
    code, output = run("record", "replay", str(unit), "--format", "json")
    report: dict[str, Any] = json.loads(output)
    assert report["exit_code"] == code
    return report


def test_a_record_of_a_real_evaluation_reproduces(run: Run, evaluated: Path) -> None:
    report = _report(run, evaluated)
    assert report["outcome"] == "reproduced" and report["exit_code"] == ExitCode.OK
    assert report["replayed"] == 2 and report["not_replayable"] == 0
    assert report["same_evaluator"] is True and report["differences"] == [] and report["problems"] == []


def test_a_bundle_of_it_reproduces_too(run: Run, evaluated: Path, tmp_path: Path) -> None:
    code, output = run("record", "build", "--out", str(tmp_path / "out"), "--allow-missing-stages")
    assert code == ExitCode.OK, output
    (bundle,) = list(evaluated.glob("car-*"))
    report = _report(run, bundle)
    assert report["outcome"] == "reproduced" and report["replayed"] == 2


def _flip(car: dict[str, Any]) -> None:
    """Record a failure where the rule gives a pass."""
    for event in car["events"]:
        if event["assertion"]["id"] == NOT_PUBLIC:
            event["evaluation"]["status"] = "fail"
            event["evaluation"]["policy_reason"] = "assert: false"
    counts = car["stages"]["plan"]["coverage"]["status_counts"]
    counts["pass"], counts["fail"] = counts["pass"] - 1, counts["fail"] + 1


def test_a_recorded_verdict_that_the_rule_does_not_give_is_a_mismatch(run: Run, evaluated: Path) -> None:
    """The record is internally consistent — only re-running the rule shows the verdict was never earned."""

    rewrite_record(evaluated, _flip)
    code, output = run("record", "verify", str(evaluated))
    assert code == ExitCode.OK, output  # every digest still holds
    report = _report(run, evaluated)
    assert report["outcome"] == "mismatched" and report["exit_code"] == ExitCode.REPLAY_MISMATCH
    (difference,) = [d for d in report["differences"] if d["field"] == "status"]
    assert difference["recorded"] == "fail" and difference["replayed"] == "pass"
    assert difference["assertion"] == NOT_PUBLIC


OTHER_RELEASE = {"version": "1.20.2", "digest": "sha256:" + "0" * 64}
OTHER_PROGRAM_FILE = {"digest": "sha256:" + "0" * 64}


def _evaluators(car: dict[str, Any]) -> list[dict[str, Any]]:
    """Every place the record names the evaluator: its plan stage, then each event."""
    return [
        car["stages"]["plan"]["execution"]["evaluator"],
        *(event["provenance"]["evaluator"] for event in car["events"]),
    ]


def _name_another_release(car: dict[str, Any]) -> None:
    """The record as a CLI that carried another release of the evaluator wrote it."""
    for evaluator in _evaluators(car):
        evaluator.update(OTHER_RELEASE)


def _notes(unit: Path) -> list[str]:
    """What ``record verify`` tells the reader of a record that holds together."""
    report = verify_record(
        load_record(unit), signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    assert report.problems == () and report.exit_code is ExitCode.OK
    return list(report.notes)


def test_a_record_of_another_release_verifies_and_its_reader_is_told_how_to_replay_it(
    run: Run, evaluated: Path
) -> None:
    rewrite_record(evaluated, _name_another_release)
    (note,) = _notes(evaluated)
    assert "Open Policy Agent 1.20.2 evaluated some or all of its checks" in note
    assert f"This CLI carries release {OPA_RELEASE_PIN.version}," in note
    code, output = run("record", "verify", str(evaluated))
    assert code == ExitCode.OK and "iltero record replay --allow-different-evaluator" in " ".join(output.split())


def test_a_record_of_another_program_file_of_the_same_release_says_so(evaluated: Path) -> None:
    def rename(car: dict[str, Any]) -> None:
        for evaluator in _evaluators(car):
            evaluator.update(OTHER_PROGRAM_FILE)

    rewrite_record(evaluated, rename)
    (note,) = _notes(evaluated)
    assert "the release this CLI carries, but not the program file this CLI expects" in note
    assert "another result" not in note


def test_the_reader_is_told_only_the_releases_that_differ(evaluated: Path) -> None:
    """The second evaluation names the carried release, which is never listed as another one."""
    rewrite_record(evaluated, lambda car: car["events"][0]["provenance"]["evaluator"].update(OTHER_RELEASE))
    (note,) = _notes(evaluated)
    assert "Open Policy Agent 1.20.2 evaluated some or all" in note


def test_a_record_of_the_carried_evaluator_gets_no_note_about_it(evaluated: Path) -> None:
    assert _notes(evaluated) == []


def _replayed_here(run: Run, unit: Path) -> dict[str, Any]:
    """The report of a replay that allows another evaluator than the record names."""
    _, output = run("record", "replay", str(unit), "--allow-different-evaluator", "--format", "json")
    report: dict[str, Any] = json.loads(output[output.index("{") : output.rindex("}") + 1])
    assert report["evaluator"] == DIFFERENT_EVALUATOR and report["same_evaluator"] is False
    return report


def test_a_record_of_another_release_reproduces_when_its_verdicts_are_right(run: Run, evaluated: Path) -> None:
    rewrite_record(evaluated, _name_another_release)
    refused = _report(run, evaluated)
    assert refused["replayed"] == 0 and refused["exit_code"] == ExitCode.REPLAY_MISMATCH
    report = _replayed_here(run, evaluated)
    assert report["outcome"] == "reproduced" and report["exit_code"] == ExitCode.OK and report["replayed"] == 2


def test_a_verdict_another_release_got_wrong_is_a_mismatch_and_never_called_reproduced(
    run: Run, evaluated: Path
) -> None:
    def wrong(car: dict[str, Any]) -> None:
        _name_another_release(car)
        _flip(car)

    rewrite_record(evaluated, wrong)
    report = _replayed_here(run, evaluated)
    assert report["outcome"] == "mismatched" and report["exit_code"] == ExitCode.REPLAY_MISMATCH
    assert {difference["assertion"] for difference in report["differences"]} == {NOT_PUBLIC}
    assert "status" in {difference["field"] for difference in report["differences"]}
    _, output = run("record", "replay", str(evaluated), "--allow-different-evaluator")
    assert "MISMATCHED" in output and "reproduced" not in output.lower()


def test_a_check_left_out_of_the_record_fails_verification(run: Run, evaluated: Path) -> None:
    """A forger who drops a check but leaves the assertion index as it was breaks the owed count and digest."""

    def drop(car: dict[str, Any]) -> None:
        # A forger keeps the events, the counts and the denominator in agreement.
        car["events"] = [e for e in car["events"] if e["assertion"]["id"] != NOT_PUBLIC]
        coverage = car["stages"]["plan"]["coverage"]
        coverage["evaluations"] = coverage["status_counts"]["pass"] = len(car["events"])
        coverage["assertions_evaluated"] = coverage["assertions_required"]["value"] = len(car["events"])
        coverage["subjects_per_assertion"].pop(f"{NOT_PUBLIC}@1.0.0", None)
        car["stages"]["plan"]["events"]["count"] = len(car["events"])

    rewrite_record(evaluated, drop)
    code, output = run("record", "verify", str(evaluated))
    assert code == ExitCode.INTEGRITY_FAILED
    assert "is not the count the stage gives its assertion index" in " ".join(output.split())
    assert "does not describe the assertions of the stage's events" in " ".join(output.split())


def test_a_subject_left_out_of_the_record_fails_verification_and_is_not_replayed(run: Run, tmp_path: Path) -> None:
    """The stage still owes the same assertions. The plan the stage kept shows the missing one."""
    out = tmp_path / "shapes"
    run("iac", "check", "--stage", "plan", "--plan", str(TERRAFORM_FIXTURES / "plan-shapes.json"), "--out", str(out))
    unit = out / "units" / "root"
    dropped = "aws_db_instance.w2"

    def drop(car: dict[str, Any]) -> None:
        # A forger keeps the events, the counts and the denominator in agreement.
        (gone,) = [
            e
            for e in car["events"]
            if e["assertion"]["id"] == NOT_PUBLIC and e["subject"]["identities"][0]["value"] == dropped
        ]
        car["events"].remove(gone)
        coverage = car["stages"]["plan"]["coverage"]
        coverage["evaluations"] -= 1
        coverage["status_counts"][gone["evaluation"]["status"]] -= 1
        coverage["subjects_per_assertion"][f"{NOT_PUBLIC}@1.0.0"] -= 1
        car["stages"]["plan"]["events"]["count"] = len(car["events"])

    rewrite_record(unit, drop)
    code, output = run("record", "verify", str(unit))
    assert code == ExitCode.INTEGRITY_FAILED, output
    assert f"has no evaluation of {NOT_PUBLIC} for 1 of the 2 resources" in " ".join(output.split())
    # Replay checks the record the same way first, so it runs nothing again over a record that hides a subject.
    report = _report(run, unit)
    assert report["outcome"] == "refused" and report["exit_code"] == ExitCode.INTEGRITY_FAILED


def test_a_record_that_replayed_nothing_is_not_a_reproduction(run: Run, tmp_path: Path) -> None:
    plan = TERRAFORM_FIXTURES / "plan-move.json"  # no aws resource: every check is not applicable
    out = tmp_path / "gap"
    code, output = run("iac", "check", "--stage", "plan", "--plan", str(plan), "--out", str(out))
    # No check found a resource in scope, so the stage is met. Replay still re-runs nothing.
    assert code == ExitCode.OK, output
    report = _report(run, out / "units" / "root")
    assert report["outcome"] == "partial" and report["exit_code"] == ExitCode.COVERAGE_GAP
    assert report["replayed"] == 0 and report["not_replayable"] == 2
    assert report["differences"] == []  # the plan really has nothing for these rules


def test_an_altered_program_is_refused_although_the_record_holds_together(run: Run, evaluated: Path) -> None:
    """Every digest is repaired, so only re-deriving the rule shows the program is not what it compiles to."""
    module = next((evaluated / "plan" / "assertions").glob("*NOT_PUBLIC*.rego"))
    altered = module.read_bytes() + b"\n# a line the compiler never writes\n"
    module.write_bytes(altered)

    def repair(car: dict[str, Any]) -> None:
        for ref in car["evidence_refs"]:
            if ref["ref_id"] == module.name:
                ref["digest"], ref["size_bytes"] = digest(altered), len(altered)

    rewrite_record(evaluated, repair)
    code, output = run("record", "verify", str(evaluated))
    assert code == ExitCode.INTEGRITY_FAILED  # the index still names the program's real digest
    report = _report(run, evaluated)
    assert report["outcome"] == "refused" and report["replayed"] == 0
    assert report["evaluator"] == "nothing was run"


def test_a_record_compiled_by_another_build_is_not_replayed_here(run: Run, evaluated: Path) -> None:
    def other_compiler(car: dict[str, Any]) -> None:
        car["stages"]["plan"]["compiler"]["version"] = "0.0.1-other"

    rewrite_record(evaluated, other_compiler)
    report = _report(run, evaluated)
    assert report["outcome"] == "refused"
    expected = "Replay requires a version of the CLI with the same compiler"
    assert any(expected in p["message"] for p in report["problems"])
