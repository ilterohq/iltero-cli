"""The wording of the vulnerability notes: the CLI words each note as the contract's display vectors do."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.display import DISPLAY_WORDS
from iltero_schemas.models.common.display_words import Notes
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.car.report import display
from iltero.core.exceptions import EvaluatorError

Values = dict[str, str]

_AGE = "/notes/vulnerability_database_age"
_LIMIT = f"{_AGE}/limit/"
_NO_EXCEPTION = "/notes/no_exception_in_force/"
_NOT_ALL_LISTED = "/notes/vulnerability_findings_not_all_listed/"
# The entry of each note the CLI words, and the function that words it.
_WORDING: dict[str, Callable[[Values], str | display.NoteLine]] = {
    f"{_AGE}/age": lambda values: display.database_age_note(**values),
    f"{_AGE}/downloaded_from_a_mirror": lambda values: display.database_mirror_note(**values),
    "/notes/scan_names_another_image/manifest": lambda values: display.another_image_note(**values),
    "/notes/scan_names_another_image/configuration": lambda values: display.another_configuration_note(**values),
    "/notes/scanner_settings_not_checked": lambda values: display.scanner_settings_not_checked_note(**values),
    "/notes/vulnerability_finding_not_excepted": display.finding_not_excepted_line,
    "/notes/vulnerability_finding_excepted": display.finding_excepted_line,
}
# The notes of the contract about vulnerabilities, by the name of their entry under ``notes``.
_WORDED = {
    "vulnerability_database_age",
    "scan_names_another_image",
    "scanner_settings_not_checked",
    "vulnerability_finding_not_excepted",
    "vulnerability_finding_excepted",
    "vulnerability_findings_not_all_listed",
    "no_exception_in_force",
    "vulnerability_gap_from_the_build",
}
# The notes about an image the environment accepted by its digest. The CLI does not word them yet: no server serves an
# accepted external image or a scan run of one, so no record the CLI reads holds one.
_OF_AN_EXTERNAL_IMAGE = {"external_image_not_scanned", "external_image_scanned", "external_image_scan"}
# The notes that come from the contract's other displays and are not about vulnerabilities.
_NOT_ABOUT_VULNERABILITIES = {
    "served_exception",
    "project_exception",
    "suppressed_in_source_excepted",
    "suppressed_in_source_not_excepted",
    "every_failure_excepted",
    "advisory_let_through",
    "incomplete_stopped",
    "kept_file_storage_not_attested",
}
_ENTRIES_OF_VULNERABILITY_NOTES = (
    "/notes/vulnerability_",
    "/notes/no_exception_in_force",
    "/notes/scan_names_another_image",
    "/notes/scanner_settings_not_checked",
)


def _cases() -> list[dict[str, Any]]:
    path = Path(str(VECTORS)) / "display_words" / "cases.json"
    cases: list[dict[str, Any]] = json.loads(path.read_text(encoding="utf-8"))["cases"]
    return cases


def _word(case: dict[str, Any]) -> str:
    entry, values = case["entry"], case["values"]
    if entry.startswith(_LIMIT):
        return display.age_limit_note(entry.removeprefix(_LIMIT), values)
    if entry.startswith(_NO_EXCEPTION):
        found: str | display.NoteLine = display.no_exception_in_force_line(entry.removeprefix(_NO_EXCEPTION), values)
    elif entry.startswith(_NOT_ALL_LISTED):
        found = display.findings_not_all_listed_line(entry.removeprefix(_NOT_ALL_LISTED))
    else:
        found = _WORDING[entry](values)
    if isinstance(found, str):
        return found
    return found.with_values_as_code(case["code_markup"]) if "code_markup" in case else found.text()


def _worded(entry: str) -> bool:
    return entry in _WORDING or entry.startswith((_LIMIT, _NO_EXCEPTION, _NOT_ALL_LISTED))


def _vulnerability_cases() -> list[dict[str, Any]]:
    return [case for case in _cases() if _worded(case.get("entry") or "")]


@pytest.mark.parametrize("case", _vulnerability_cases(), ids=lambda case: str(case["name"]))
def test_the_vulnerability_note_vectors_word_as_the_contract_does(case: dict[str, Any]) -> None:
    if "refused" in case:
        with pytest.raises(EvaluatorError, match=case["refused"]):
            _word(case)
    else:
        assert _word(case) == case["text"]


def test_every_vulnerability_note_of_the_contract_has_a_cli_wording() -> None:
    """A note the contract adds fails here until the CLI words it."""
    notes = set(Notes.model_fields)
    assert _WORDED | _OF_AN_EXTERNAL_IMAGE | _NOT_ABOUT_VULNERABILITIES == notes
    assert display.gap_from_the_build_note() == DISPLAY_WORDS.notes.vulnerability_gap_from_the_build.text
    for key, entry in DISPLAY_WORDS.notes.vulnerability_database_age.limit.items():
        values = {name: "1" for name in entry.placeholders}
        assert display.age_limit_note(key, values) == entry.text.replace("{limit_days}", "1").replace(
            "{policy_version}", "1"
        )


def test_every_reason_an_exception_did_not_cover_a_finding_and_every_reason_not_all_are_listed_has_a_wording() -> None:
    for reason, entry in DISPLAY_WORDS.notes.no_exception_in_force.items():
        values = {name: "x" for name in entry.placeholders}
        assert display.no_exception_in_force_line(reason, values).text() == re.sub(r"\{[a-z_]+\}", "x", entry.text)
    for reason in ("findings_not_read", "too_many_to_list"):
        assert (
            display.findings_not_all_listed_line(reason).text()
            == getattr(DISPLAY_WORDS.notes.vulnerability_findings_not_all_listed, reason).text
        )


def test_every_vulnerability_vector_case_is_worded() -> None:
    """The contract's cases of a vulnerability note are all run."""
    unplaced = [
        case["name"]
        for case in _cases()
        if (case.get("entry") or "").startswith(_ENTRIES_OF_VULNERABILITY_NOTES) and not _worded(case["entry"])
    ]
    assert unplaced == []


def test_a_platform_the_index_does_not_name_reads_platform_not_named() -> None:
    assert display.platform_words(None) == DISPLAY_WORDS.placeholder_words.platform_not_named == "platform not named"
    assert display.platform_words("") == "platform not named"
    assert display.platform_words("linux/arm64") == "linux/arm64"


def test_a_database_is_named_by_its_scanner_and_role() -> None:
    assert display.database_words("trivy", "java_database") == "Trivy Java database"
    assert display.database_words("grype", "vulnerability_database") == "Grype vulnerability database"
    assert display.scanner_words("grype") == "Grype"


_STORAGE_WORDS = DISPLAY_WORDS.notes.kept_file_storage_not_attested


def test_the_note_for_a_storage_that_is_not_attested_is_the_contract_s_sentence_for_its_problem() -> None:
    for problem, entry in _STORAGE_WORDS.not_attested.items():
        assert display.kept_file_storage_not_attested_note("not_attested", problem) == entry.text  # type: ignore[arg-type]


def test_the_note_for_a_run_with_no_storage_is_the_contract_s_sentence() -> None:
    assert display.kept_file_storage_not_attested_note("no_storage", None) == _STORAGE_WORDS.no_storage.text


def test_an_attested_storage_has_no_note() -> None:
    assert display.kept_file_storage_not_attested_note("attested", None) is None


def test_a_storage_that_is_not_attested_with_no_problem_raises_and_never_prints_no_note() -> None:
    with pytest.raises(EvaluatorError):
        display.kept_file_storage_not_attested_note("not_attested", None)
