"""A local ``iltero image check`` whose build passed every check that can be decided without a server.

The check that the image was built from the commit of the CI job requires a value only a server supplies. A local run
leaves it open, passes, and names it wherever it shows the result.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.assertions import BUILT_FROM_RUN_COMMIT_ID, SIGNED_FOR_RUN_ID

from iltero import cli
from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.verified import verify_record
from iltero.core.exit_codes import ExitCode
from tests.conftest import git_project, own, rewrite_record, shipped_file
from tests.signing_keys_helper import signing_keys_source
from tests.smoke.conftest import OVERRIDE, requires_opa
from tests.unit.commands.image.test_image_check import BUILD

pytestmark = requires_opa
TESTS_RAN = "ILT.IMAGE.ARTIFACT.TESTS.AT_LEAST_ONE_RAN"
SCANNED = "ILT.IMAGE.ARTIFACT.VULNERABILITIES.ALL_PLATFORMS_SCANNED_AT_BUILD"
KIND = "value_only_a_server_supplies"
Run = Callable[..., tuple[int, str]]


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Run:
    if OVERRIDE:  # the root fixtures clear it; the command reads it as a setting
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)

    def _run(*argv: str) -> tuple[int, str]:
        monkeypatch.setattr(sys, "argv", ["iltero", "--scratch-dir", str(tmp_path / "state"), *argv])
        code = cli._run()
        captured = capsys.readouterr()
        return code, captured.out + captured.err

    return _run


@pytest.fixture
def check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run: Run) -> Callable[..., tuple[int, str]]:
    def _check(
        *extra: str, copies: tuple[str, ...] = (TESTS_RAN,), shipped: tuple[str, ...] = (), linked: bool = False
    ) -> tuple[int, str]:
        project = git_project(tmp_path / "project", *copies, linked=linked)
        monkeypatch.chdir(project)
        for each in (*(str(project / "assertions" / f"{own(copy)}.yaml") for copy in copies), *_files(shipped)):
            extra = (*extra, "--assertions", each)
        return run("image", "check", "--stage", "plan", *BUILD, "--out", str(tmp_path / "out"), *extra)

    return _check


def _files(shipped: tuple[str, ...]) -> list[str]:
    return [str(shipped_file(f"{each}.yaml")) for each in shipped]


def _unit(tmp_path: Path) -> Path:
    return tmp_path / "out" / "units" / "root"


def _summary(tmp_path: Path) -> dict[str, Any]:
    document: dict[str, Any] = json.loads((_unit(tmp_path) / "plan" / "summary.json").read_bytes())
    return document


def _problems(unit: Path) -> tuple[Any, ...]:
    return verify_record(
        load_record(unit), signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    ).problems


def test_the_step_passes_and_the_terminal_the_summary_and_the_record_name_the_open_check(
    tmp_path: Path, check: Run
) -> None:
    code, output = check()
    assert code == ExitCode.OK, output
    assert f"was not decided. Assertion: {BUILT_FROM_RUN_COMMIT_ID}." in " ".join(output.split())
    summary = _summary(tmp_path)
    assert (summary["verdict"]["value"], summary["outcome"]) == ("met", "checks_met_with_gaps")
    assert [each["assertion"] for each in summary["checks_only_a_server_decides"]] == [BUILT_FROM_RUN_COMMIT_ID]
    car = load_record(_unit(tmp_path)).car
    assert [gap.model_dump(exclude={"stage"}) for gap in car.coverage.gaps] == [{"kind": KIND, "count": 1}]
    assert car.evidence_status.value == "has_gaps"
    assert _problems(_unit(tmp_path)) == ()


@pytest.mark.parametrize("form", ["markdown", "html", "sarif"])
def test_every_form_of_the_report_names_the_open_check(tmp_path: Path, check: Run, run: Run, form: str) -> None:
    check()
    code, _ = run("record", "report", "--format", form, "--out", str(tmp_path / "report"), str(_unit(tmp_path)))
    assert code == ExitCode.OK
    (written,) = [path for path in (tmp_path / "report").rglob("*") if path.is_file()]
    assert BUILT_FROM_RUN_COMMIT_ID in written.read_text(encoding="utf-8")


def test_the_sentence_that_says_the_verdict_names_the_open_check(tmp_path: Path, check: Run, run: Run) -> None:
    check()
    run("record", "report", "--format", "html", "--out", str(tmp_path / "report"), str(_unit(tmp_path)))
    (written,) = (tmp_path / "report").rglob("*.html")
    assert (
        "The plan stage could not decide 1 check, because it requires a value that only a server supplies. "
        f"Assertion: {BUILT_FROM_RUN_COMMIT_ID}."
    ) in written.read_text(encoding="utf-8")


def test_the_report_tells_the_open_check_apart_from_another_undecided_one(tmp_path: Path, check: Run, run: Run) -> None:
    check(copies=(TESTS_RAN, SIGNED_FOR_RUN_ID))
    run("record", "report", "--format", "html", "--out", str(tmp_path / "report"), str(_unit(tmp_path)))
    (written,) = (tmp_path / "report").rglob("*.html")
    assert (f"Assertion: {BUILT_FROM_RUN_COMMIT_ID}. It could not decide 1 other check either.") in written.read_text(
        encoding="utf-8"
    )


def test_a_report_that_exits_with_the_record_says_not_everything_was_checked(
    tmp_path: Path, check: Run, run: Run
) -> None:
    check()
    out = str(tmp_path / "report")
    code, output = run("record", "report", "--exit-with-record", "--out", out, str(_unit(tmp_path)))
    assert code == ExitCode.COVERAGE_GAP, output


def test_the_json_output_names_the_open_check(tmp_path: Path, check: Run) -> None:
    code, output = check("--format", "json")
    assert code == ExitCode.OK, output
    printed, _ = json.JSONDecoder().raw_decode(output[output.index("{") :])
    assert printed["checks_only_a_server_decides"] == _summary(tmp_path)["checks_only_a_server_decides"]
    assert [each["assertion"] for each in printed["checks_only_a_server_decides"]] == [BUILT_FROM_RUN_COMMIT_ID]


def test_the_shipped_signature_check_is_left_open_too(tmp_path: Path, check: Run) -> None:
    code, output = check(shipped=(SIGNED_FOR_RUN_ID,))
    assert code == ExitCode.OK, output
    assert f"were not decided. Assertions: {SIGNED_FOR_RUN_ID}, {BUILT_FROM_RUN_COMMIT_ID}." in " ".join(output.split())


def test_the_project_s_own_copy_of_the_signature_check_keeps_the_stage_undecided(check: Run) -> None:
    code, output = check(copies=(TESTS_RAN, SIGNED_FOR_RUN_ID))
    assert code == ExitCode.INDETERMINATE, output


def test_a_stage_where_no_check_passed_stays_undecided_and_says_what_to_add(tmp_path: Path, check: Run) -> None:
    code, output = check(copies=(), shipped=(SIGNED_FOR_RUN_ID,))
    assert code == ExitCode.INDETERMINATE, output
    assert "Add an assertion that this stage can decide without a server." in " ".join(output.split())
    assert _summary(tmp_path)["verdict"]["value"] == "undecided"


def test_a_failed_check_still_fails_the_step(check: Run) -> None:
    code, output = check(copies=(TESTS_RAN, SCANNED))
    assert code == ExitCode.ASSERTION_FAILED, output


def test_a_local_check_of_a_linked_project_passes_the_same_way(check: Run) -> None:
    code, output = check("--local", linked=True)
    assert code == ExitCode.OK, output


def test_a_record_that_counts_another_number_of_open_checks_fails_verification(tmp_path: Path, check: Run) -> None:
    check(copies=(TESTS_RAN, SIGNED_FOR_RUN_ID))

    def miscount(car: dict[str, Any]) -> None:
        for gap in car["stages"]["plan"]["coverage"]["gaps"]:
            if gap["kind"] == KIND:
                gap["count"] = 2

    rewrite_record(_unit(tmp_path), miscount)
    assert any(KIND in problem.message for problem in _problems(_unit(tmp_path)))
