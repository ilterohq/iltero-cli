"""``iltero audit package`` and its run lists, over the contract's audit packages that hold run lists."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Final

import pytest
from iltero_schemas.run_list import MonthNotChecked, PackagePopulation, RunListProblem
from iltero_schemas.vectors.audit_package_archive_writer import archive, gzipped, member

from iltero.assurance.car.audit_package.population import PopulationResult
from iltero.assurance.car.audit_package.render_other_records import UNIT_NOT_FULLY_CHECKED
from iltero.assurance.car.report.display import (
    population_checked,
    population_not_checked,
    run_list_does_not_show,
    run_without_a_statement,
    runs_open_after_the_period,
)
from iltero.assurance.car.run_list.read import ReadRunList, RunListRefusal
from iltero.core.exit_codes import ExitCode
from tests.unit.assurance.car.audit_package.packages import ARCHIVES, STATEMENT_FILE, run_cli, verify_argv
from tests.unit.assurance.car.run_list.vectors import case_file, cases_of, trust_for, write_envelope

# The time the sample packages say they were issued. No signed sample gets the reason that names it, so no sentence
# printed here shows it.
ISSUED_AT: Final = "2026-12-02T00:00:00Z"
CASES: Final = cases_of("audit_packages_with_run_lists")


def _compact(envelope: dict[str, Any]) -> bytes:
    """The bytes the vectors list a file by: the envelope as compact JSON."""
    return json.dumps(envelope, separators=(",", ":")).encode()


def _package_archive(tmp_path: Path, case: dict[str, Any]) -> Path:
    """The archive of a case: the signed statement first, then each file the case holds."""
    members = [member(STATEMENT_FILE, _compact(case["package"]))]
    members += [member(name, _compact(envelope)) for name, envelope in sorted(case["files"].items())]
    path = tmp_path / "package.tar.gz"
    path.write_bytes(gzipped(archive(members)))
    return path


def _expected_code(case: dict[str, Any], runs: list[dict[str, Any]]) -> ExitCode:
    """9 for a problem, else 6 when a month was not compared, else 0. The vectors' run folders hold a run statement and
    no record, which the run's own check reports as a problem, so that is 9 too."""
    if case["problems"] or any(run["problems"] for run in runs):
        return ExitCode.INTEGRITY_FAILED
    return ExitCode.COVERAGE_GAP if case["months_not_checked"] else ExitCode.OK


def _run(
    case: dict[str, Any],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    *options: str,
) -> tuple[int, str, str]:
    trust_for(monkeypatch, "development")
    given = [str(write_envelope(tmp_path, f"given-{i}.json", each)) for i, each in enumerate(case["given_run_lists"])]
    argv = verify_argv(tmp_path, _package_archive(tmp_path, case), *options)
    for path in given:
        argv += ["--run-list", path]
    return run_cli(monkeypatch, capsys, *argv)


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_each_package_case_exits_with_the_code_its_population_gives(
    case: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = _run(case, tmp_path, monkeypatch, capsys, "--format", "json")
    document = json.loads(out)
    population = document["population"]
    assert sorted(problem["reason"] for problem in population["problems"]) == sorted(case["problems"])
    assert sorted(note["reason"] for note in population["notes"]) == sorted(case["notes"])
    assert population["months_checked"] == [start[:7] for start in case["months_checked"]]
    assert [
        {"run_id": run["run_id"], "ended_at": run["ended_at"], "reason": run["reason"]}
        for run in population["runs_without_a_statement"]
    ] == case["runs_without_a_statement"]
    after = population["runs_open_after_the_period"]
    assert (None if after is None else {"month": after["month"], "count": after["count"]}) == case[
        "runs_open_after_the_period"
    ]
    assert [month["month"] for month in population["months_not_checked"]] == [
        each["month"][:7] for each in case["months_not_checked"]
    ]
    assert code == _expected_code(case, document["runs"])


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_each_package_case_prints_the_contract_s_words_for_its_population(
    case: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _, out, _ = _run(case, tmp_path, monkeypatch, capsys)
    words = " ".join(out.split())
    if case["months_checked"]:
        assert " ".join(population_checked(", ".join(m[:7] for m in case["months_checked"])).split()) in words
        for sentence in run_list_does_not_show():
            assert " ".join(sentence.split()) in words
    else:
        assert run_list_does_not_show()[0] not in words
    for each in case["months_not_checked"]:
        assert " ".join(population_not_checked(each["reason"], each["month"][:7], ISSUED_AT).split()) in words
    for run in case["runs_without_a_statement"]:
        assert " ".join(run_without_a_statement(run["run_id"], run["ended_at"], run["reason"]).split()) in words
    after = case["runs_open_after_the_period"]
    if after is not None:
        assert " ".join(runs_open_after_the_period(after["count"], after["month"]).split()) in words
    for reason in case["problems"]:
        assert f"Problem ({reason})" in out


def test_a_month_not_compared_exits_6_when_nothing_else_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    case = next(each for each in CASES if each["name"] == "package_of_ten_days_inside_a_month")
    code, out, _ = _run(case, tmp_path, monkeypatch, capsys, "--format", "json")
    document = json.loads(out)
    assert document["population"]["problems"] == []
    assert code == _expected_code(case, document["runs"])


def test_a_package_that_holds_the_other_records_and_whose_month_is_compared_with_a_run_list_exits_0(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The month holds and the package holds the records that count at the units' other stages, so nothing is left
    uncompared and the package exits 0 with no folder given."""
    trust_for(monkeypatch, "development")
    package = ARCHIVES / "a_package_with_every_file_its_record_cites.tar.gz"
    run_list = case_file("run_lists/2026-10.json")
    code, out, err = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, package, "--run-list", str(run_list)))
    assert (code, err) == (ExitCode.OK, "")
    assert " ".join(population_checked("2026-10").split()) in " ".join(out.split())
    assert UNIT_NOT_FULLY_CHECKED not in out


def test_the_same_package_with_no_run_list_exits_6(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_for(monkeypatch, "development")
    package = ARCHIVES / "a_package_with_every_file_its_record_cites.tar.gz"
    code, out, _ = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, package))
    assert code == ExitCode.COVERAGE_GAP
    assert " ".join(population_not_checked("no_run_list_held", "2026-10", ISSUED_AT).split()) in " ".join(out.split())


def test_a_run_list_given_that_is_not_a_run_list_exits_5(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_for(monkeypatch, "development")
    package = ARCHIVES / "a_package_with_every_file_its_record_cites.tar.gz"
    garbled = tmp_path / "garbled.json"
    garbled.write_bytes(b"{}")
    code, out, _ = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, package, "--run-list", str(garbled)))
    assert code == ExitCode.INVALID_INPUT
    assert "garbled.json is refused" in out


def _population(problems: int, not_checked: int) -> PopulationResult:
    found = PackagePopulation(
        problems=[RunListProblem("listed_run_not_packaged", "a run is missing")] * problems,
        months_not_checked=[MonthNotChecked("2026-10-01T00:00:00Z", "no_run_list_held")] * not_checked,
    )
    return PopulationResult((), (), found)


@pytest.mark.parametrize(
    ("problems", "not_checked", "expected"),
    [
        (0, 0, ExitCode.OK),
        (0, 1, ExitCode.COVERAGE_GAP),
        (1, 0, ExitCode.INTEGRITY_FAILED),
        (1, 1, ExitCode.INTEGRITY_FAILED),
    ],
)
def test_the_population_exits_9_for_a_problem_then_6_for_a_month_not_compared_else_0(
    problems: int, not_checked: int, expected: ExitCode
) -> None:
    assert _population(problems, not_checked).exit_code is expected


def test_a_run_list_given_that_is_a_run_list_but_does_not_hold_exits_9(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_for(monkeypatch, "development")
    package = ARCHIVES / "a_package_with_every_file_its_record_cites.tar.gz"
    case = next(
        each for each in cases_of("run_lists_invalid", "signed_cases.json") if each["refused"] == "signature_invalid"
    )
    given = write_envelope(tmp_path, "given.json", case["envelope"])
    code, out, _ = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, package, "--run-list", str(given)))
    assert code == ExitCode.INTEGRITY_FAILED
    assert "given.json is refused (signature_invalid)" in out


def test_a_run_list_the_package_holds_with_a_revoked_key_is_refused_and_exits_9() -> None:
    refusal = RunListRefusal("key_revoked", "the run list's key is revoked", ExitCode.INTEGRITY_FAILED)
    held = ReadRunList("run-lists/2026-10.json", refusal=refusal)
    result = PopulationResult((held,), (), PackagePopulation())
    assert result.failed(held)
    assert result.exit_code is ExitCode.INTEGRITY_FAILED


def test_each_run_list_shows_its_month_and_both_digests_in_text_and_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    case = CASES[0]
    _, out, _ = _run(case, tmp_path, monkeypatch, capsys)
    _, as_json, _ = _run(case, tmp_path, monkeypatch, capsys, "--format", "json")
    (listed,) = json.loads(as_json)["population"]["run_lists"]
    assert listed["month"] == "2026-10"
    assert listed["content_digest"].startswith("sha256:") and listed["payload_digest"].startswith("sha256:")
    assert (
        f"run-lists/2026-10.json: month 2026-10, content digest {listed['content_digest']}, "
        f"payload digest {listed['payload_digest']}"
    ) in out
