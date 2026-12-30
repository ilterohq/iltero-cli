"""Reading an audit package that no key signs, with ``--unsigned``, through the CLI: what it says, how it refuses the
other kind, what it exits with and which files it writes."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Any, Final

import pytest
from iltero_schemas.audit_package import NOT_AN_UNSIGNED_AUDIT_PACKAGE
from iltero_schemas.audit_package.reasons import (
    ARCHIVE_REFUSALS,
    PACKAGE_IS_SIGNED,
    PACKAGE_NOT_SIGNED,
    AuditPackageError,
)
from iltero_schemas.display import DISPLAY_WORDS

from iltero.assurance.car.audit_package.package_files import (
    UNSIGNED_PERIOD_REPORT_FILE,
    UNSIGNED_POPULATION_FILE,
)
from iltero.assurance.car.audit_package.read import (
    NOT_SIGNED_MESSAGE,
    SIGNED_MESSAGE,
    AuditPackageRefusedError,
    _refusal_code,
    unpack_audit_package,
)
from iltero.assurance.car.report.display import audit_package_checks, compliance_sentence, no_run_in_audit_package
from iltero.assurance.car.report.display_period import (
    period_report_nothing_signed,
    unsigned_audit_package_checks,
    unsigned_audit_package_does_not_show,
    unsigned_audit_package_not_signed,
)
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import signing_keys_source
from tests.unit.assurance.car.audit_package.packages import (
    ARCHIVES,
    run_cli,
    signed_package,
    throwaway_keys,
    trust_these_keys,
    vector_trust,
    verify_argv,
)
from tests.unit.assurance.car.audit_package.population_cases import (
    CASES,
    UNSIGNED_ARCHIVES,
    case_files,
    run_case,
)

DAY_FOLDER: Final = "audit-package"
ALL_MONTHS_CHECKED: Final = "an_unsigned_package_of_a_past_period_with_every_month_checked"
CURRENT_MONTH: Final = "an_unsigned_package_of_the_current_month"
LATER_RUN_LIST_GIVEN: Final = "an_unsigned_package_of_the_current_month_with_the_later_run_list_given"
ISSUED_AFTER: Final = "an_unsigned_package_holding_a_run_list_issued_after_it"
LEFT_OUT: Final = "an_unsigned_package_with_a_run_left_out_and_the_later_run_list_given"
NOTHING_SIGNED: Final = "an_unsigned_package_with_nothing_signed"
SIGNED_ARCHIVE: Final = ARCHIVES / "a_package_with_its_files.tar.gz"
UNSIGNED_ARCHIVE: Final = UNSIGNED_ARCHIVES / "an_unsigned_package_given_to_the_signed_reader.tar.gz"
UNSIGNED_REFUSAL_CASES: Final = [
    case
    for case in json.loads((UNSIGNED_ARCHIVES / "cases.json").read_text(encoding="utf-8"))
    if "refused" in case and case["reader"] == "unsigned"
]


def _case(name: str) -> dict[str, Any]:
    return next(each for each in CASES if each["name"] == name)


def _text_and_json(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> tuple[str, int, dict[str, Any], str]:
    """The text the command prints for a case, its exit code, its JSON, and what the JSON run printed on stderr."""
    files = case_files(_case(name), tmp_path, monkeypatch)
    options = ["--unsigned", "--cited-files", str(files.given)]
    for path in files.run_lists:
        options += ["--run-list", str(path)]
    code, text, _ = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, files.archive, *options))
    _, out, err = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, files.archive, *options, "--format", "json"))
    return text, code, json.loads(out), err


def test_an_unsigned_package_prints_its_not_signed_sentence_before_any_run_and_none_of_the_signed_words(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    text, _, document, _ = _text_and_json(CURRENT_MONTH, tmp_path, monkeypatch, capsys)
    package = document["package"]
    not_signed = unsigned_audit_package_not_signed(package["package_id"], package["issued_at"])
    flat = " ".join(text.split())
    assert " ".join(not_signed.split()) in flat
    assert flat.index(" ".join(not_signed.split())) < text.index("Run folder")
    assert " ".join(unsigned_audit_package_checks().split()) in flat
    assert " ".join(audit_package_checks().split()) not in flat
    assert "The audit package is signed by" not in text
    assert "as the server states it" not in text
    assert "checked only to fall within its key's validity" not in text
    assert "Replaces" not in text and "replaces the audit package" not in text
    assert f"Statement digest: {package['statement_digest']} (not signed)" in text
    assert "(the holder's word, not signed by the server)" in text
    head = text[: text.index("Server:")]
    assert "Checked by iltero" in head and "Statement digest:" in head


def test_the_head_of_an_unsigned_package_shows_the_compliance_sentence_before_the_unsigned_ones(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    text, _, _, _ = _text_and_json(CURRENT_MONTH, tmp_path, monkeypatch, capsys)
    before_the_runs = " ".join(text[: text.index("Run folder")].split())
    compliance = before_the_runs.index(" ".join(compliance_sentence().split()))
    unsigned = before_the_runs.index(" ".join(unsigned_audit_package_does_not_show()[0].split()))
    assert compliance < unsigned


def test_the_nothing_signed_sentence_is_in_the_head_only_when_the_period_report_lists_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    sentence = " ".join(period_report_nothing_signed().split())
    listed, _, _, _ = _text_and_json(NOTHING_SIGNED, tmp_path, monkeypatch, capsys)
    not_listed, _, _, _ = _text_and_json(CURRENT_MONTH, tmp_path / "y", monkeypatch, capsys)
    flat = " ".join(listed.split())
    head = flat[: flat.index(" ".join(no_run_in_audit_package().split()))]
    assert sentence in head
    assert head.index(" ".join(unsigned_audit_package_does_not_show()[-1].split())) < head.index(sentence)
    assert sentence not in " ".join(not_listed.split())


def test_an_unsigned_package_prints_what_it_does_not_show_in_the_contract_s_order_before_any_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    text, _, document, _ = _text_and_json(CURRENT_MONTH, tmp_path, monkeypatch, capsys)
    before_the_runs = " ".join(text[: text.index("Run folder")].split())
    sentences = unsigned_audit_package_does_not_show()
    assert compliance_sentence() not in document["does_not_show"]
    assert document["does_not_show"][: len(sentences)] == sentences
    positions = [before_the_runs.index(" ".join(sentence.split())) for sentence in sentences]
    assert positions == sorted(positions)


def test_an_unsigned_package_s_json_says_it_is_not_signed_and_holds_no_signed_claim(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _, _, document, _ = _text_and_json(CURRENT_MONTH, tmp_path, monkeypatch, capsys)
    assert document["package"]["signed"] is False
    assert document["package"]["signed_by"] is None and document["package"]["replaces"] is None
    assert document["server_files"] is None
    assert document["checks"] == unsigned_audit_package_checks()
    assert document["checks"] != audit_package_checks()
    assert "signed_by" not in json.dumps(document["does_not_show"])
    assert document["period_report"]["package"]["signed"] is False


def test_an_unsigned_package_with_nothing_signed_names_it_after_the_unsigned_sentences(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _, _, document, _ = _text_and_json(NOTHING_SIGNED, tmp_path, monkeypatch, capsys)
    sentences = unsigned_audit_package_does_not_show()
    shown = document["does_not_show"]
    assert shown[len(sentences)] == period_report_nothing_signed()
    assert shown[: len(sentences)] == sentences


def test_the_json_run_says_on_stderr_that_the_package_is_not_signed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _, _, document, err = _text_and_json(CURRENT_MONTH, tmp_path, monkeypatch, capsys)
    package = document["package"]
    sentence = unsigned_audit_package_not_signed(package["package_id"], package["issued_at"])
    assert " ".join(sentence.split()) in " ".join(err.split())


def test_an_unsigned_package_with_every_month_checked_exits_6_with_the_cause_unsigned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, document, _ = run_case(_case(ALL_MONTHS_CHECKED), tmp_path, monkeypatch, capsys)
    assert document["population"]["months_not_checked"] == []
    assert code == ExitCode.COVERAGE_GAP
    assert document["coverage_gap_causes"] == ["unsigned"]


def test_an_unsigned_package_with_a_month_not_checked_exits_6_with_both_causes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, document, _ = run_case(_case(CURRENT_MONTH), tmp_path, monkeypatch, capsys)
    assert code == ExitCode.COVERAGE_GAP
    assert document["coverage_gap_causes"] == ["unsigned", "month_not_checked"]


def test_the_text_of_an_unsigned_package_says_why_it_has_a_coverage_gap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    both, _, _, _ = _text_and_json(CURRENT_MONTH, tmp_path, monkeypatch, capsys)
    only, _, _, _ = _text_and_json(ALL_MONTHS_CHECKED, tmp_path / "y", monkeypatch, capsys)
    assert (
        "This package has a coverage gap because it is unsigned and one or more months of its period were not "
        "compared with a run list."
    ) in " ".join(both.split())
    assert "This package has a coverage gap because it is unsigned." in only


def test_an_unsigned_package_that_fails_says_its_coverage_gap_after_the_failure_as_an_also(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    files = case_files(_case(LEFT_OUT), tmp_path, monkeypatch)
    options = ["--unsigned", "--cited-files", str(files.given)]
    for path in files.run_lists:
        options += ["--run-list", str(path)]
    code, text, _ = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, files.archive, *options))
    assert code == ExitCode.INTEGRITY_FAILED
    flat = " ".join(text.split())
    assert "This package also has a coverage gap because it is unsigned" in flat
    assert "This package has a coverage gap" not in flat


def test_an_unsigned_package_with_a_failure_exits_9_and_still_names_its_causes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, document, _ = run_case(_case(LEFT_OUT), tmp_path, monkeypatch, capsys)
    assert code == ExitCode.INTEGRITY_FAILED
    assert "unsigned" in document["coverage_gap_causes"]


def test_a_run_list_issued_after_the_package_exits_9(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, document, _ = run_case(_case(ISSUED_AFTER), tmp_path, monkeypatch, capsys)
    assert code == ExitCode.INTEGRITY_FAILED
    assert [each["reason"] for each in document["population"]["problems"]] == ["run_list_issued_after_the_package"]


def test_a_month_that_had_not_ended_when_the_package_was_issued_is_a_coverage_gap_and_names_the_issue_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, document, _ = run_case(_case(CURRENT_MONTH), tmp_path, monkeypatch, capsys)
    (month,) = document["population"]["months_not_checked"]
    assert month["reason"] == "month_not_ended_when_issued"
    assert document["package"]["issued_at"] in month["sentence"]
    assert code == ExitCode.COVERAGE_GAP


def test_a_run_list_given_beside_the_package_after_its_issue_time_is_not_a_problem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _, document, _ = run_case(_case(LATER_RUN_LIST_GIVEN), tmp_path, monkeypatch, capsys)
    assert document["population"]["problems"] == []
    assert document["population"]["months_not_checked"] == []


def test_the_out_files_of_an_unsigned_package_carry_the_word_unsigned_and_say_it_is_not_signed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _, document, out = run_case(_case(CURRENT_MONTH), tmp_path, monkeypatch, capsys)
    (folder,) = [path for path in out.iterdir() if path.is_dir()]
    assert sorted(path.name for path in folder.iterdir()) == [UNSIGNED_PERIOD_REPORT_FILE, UNSIGNED_POPULATION_FILE]
    rows = list(csv.DictReader(io.StringIO((folder / UNSIGNED_POPULATION_FILE).read_text(encoding="utf-8-sig"))))
    assert {row["package_signed"] for row in rows} == {"false"}
    report = json.loads((folder / UNSIGNED_PERIOD_REPORT_FILE).read_bytes())
    assert report["package"]["signed"] is False
    assert document["period_report"] == report


def test_a_signed_archive_read_with_unsigned_is_refused_with_exit_5_and_says_to_drop_the_option(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, throwaway_keys())
    code, out, err = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, SIGNED_ARCHIVE, "--unsigned"))
    assert (code, out) == (ExitCode.INVALID_INPUT, "")
    assert SIGNED_MESSAGE in err and "The command was reading an unsigned audit package." in err
    code, out, _ = run_cli(
        monkeypatch, capsys, *verify_argv(tmp_path, SIGNED_ARCHIVE, "--unsigned", "--format", "json")
    )
    refusal = json.loads(out)["refusal"]
    assert (code, refusal["reason"], refusal["read_as"]) == (
        ExitCode.INVALID_INPUT,
        PACKAGE_IS_SIGNED,
        "unsigned",
    )


def test_an_unsigned_archive_read_without_the_option_is_refused_with_exit_9_and_says_to_add_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, vector_trust("development"))
    code, out, err = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, UNSIGNED_ARCHIVE))
    assert (code, out) == (ExitCode.INTEGRITY_FAILED, "")
    assert NOT_SIGNED_MESSAGE in err and "The command was reading a signed audit package." in err
    code, out, _ = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, UNSIGNED_ARCHIVE, "--format", "json"))
    refusal = json.loads(out)["refusal"]
    assert (code, refusal["reason"], refusal["read_as"]) == (
        ExitCode.INTEGRITY_FAILED,
        PACKAGE_NOT_SIGNED,
        "signed",
    )


@pytest.mark.parametrize("reason", sorted(NOT_AN_UNSIGNED_AUDIT_PACKAGE))
def test_each_reason_that_the_statement_is_not_an_unsigned_one_exits_5_when_reading_unsigned(reason: str) -> None:
    assert _refusal_code(AuditPackageError(reason, "x"), unsigned=True) == ExitCode.INVALID_INPUT


@pytest.mark.parametrize("reason", sorted(ARCHIVE_REFUSALS - {PACKAGE_IS_SIGNED}))
def test_each_archive_reason_exits_9_when_reading_unsigned(reason: str) -> None:
    assert _refusal_code(AuditPackageError(reason, "x"), unsigned=True) == ExitCode.INTEGRITY_FAILED


def test_a_signed_package_read_as_unsigned_exits_5_and_an_unsigned_one_read_as_signed_exits_9() -> None:
    assert _refusal_code(AuditPackageError(PACKAGE_IS_SIGNED, "x"), unsigned=True) == ExitCode.INVALID_INPUT
    assert _refusal_code(AuditPackageError(PACKAGE_NOT_SIGNED, "x"), unsigned=False) == ExitCode.INTEGRITY_FAILED


@pytest.mark.parametrize("case", UNSIGNED_REFUSAL_CASES, ids=lambda case: case["name"])
def test_each_refused_unsigned_archive_vector_is_refused_with_its_reason(
    case: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trust_these_keys(monkeypatch, vector_trust("development"))
    folder = tmp_path / "unpacked"
    folder.mkdir(mode=0o700)
    path = (
        ARCHIVES / case["archive"]
        if case["archive_folder"] == "audit_package_archives"
        else UNSIGNED_ARCHIVES / case["archive"]
    )
    with pytest.raises(AuditPackageRefusedError) as raised:
        unpack_audit_package(path, folder, signing_keys_source(), unsigned=True)
    assert raised.value.reason == case["refused"]["reason"]
    assert raised.value.unsigned is True
    expected = (
        ExitCode.INVALID_INPUT
        if case["refused"]["reason"] in NOT_AN_UNSIGNED_AUDIT_PACKAGE | {PACKAGE_IS_SIGNED}
        else ExitCode.INTEGRITY_FAILED
    )
    assert raised.value.code == expected


def test_a_signed_package_reads_as_before_and_says_it_is_signed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_these_keys(monkeypatch, throwaway_keys())
    package = signed_package(tmp_path)
    code, out, err = run_cli(monkeypatch, capsys, *verify_argv(tmp_path, package.archive, "--format", "json"))
    document = json.loads(out)
    assert document["package"]["signed"] is True
    assert document["package"]["signed_by"] is not None
    assert document["checks"] == audit_package_checks()
    assert document["coverage_gap_causes"] is None
    assert code == ExitCode.COVERAGE_GAP and err == ""
    assert unsigned_audit_package_not_signed("x", "y").split(" (")[0] not in out
    assert DISPLAY_WORDS.unsigned_audit_package.checks.text not in out
