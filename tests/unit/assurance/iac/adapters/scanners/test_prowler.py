"""The Prowler adapter, over the Prowler report vectors that ship with the contract."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import digest
from iltero_schemas.models.iac.scanner_reports.common import ReportError
from iltero_schemas.models.iac.scanner_reports.prowler import kept_prowler
from iltero_schemas.vectors.prowler_report_cases import FOLDER, MAPPED_CHECKS, captured_report, case_report, source_of

from iltero.assurance.iac.adapters.scanners import prowler as prowler_module
from iltero.assurance.iac.adapters.scanners.prowler import Prowler
from iltero.core.exceptions import InvalidInputError, sanitize_error_message

_CASES: list[dict[str, Any]] = json.loads(FOLDER.joinpath("cases.json").read_bytes())
_MARKER_KEYS = ('"__redacted"', '"__unknown"')
# The contract refuses these when it reads the results, not when it checks the whole report, so `read` refuses them.
_REFUSED_BY_READ = frozenset({"one_check_twice_for_one_resource"})
# The contract refuses these when the report is given, in words of its own rather than the case's.
_REFUSED_AT_LOAD_IN_OTHER_WORDS = {
    "a_report_with_no_finding": (
        "the prowler report holds no finding: a scan that wrote no report is given as an empty reading, not as a file"
    )
}


def _holds_marker(case: dict[str, Any]) -> bool:
    text = json.dumps(case_report(case))
    return any(key in text for key in _MARKER_KEYS)


_WITH_MARKER = [case for case in _CASES if _holds_marker(case)]
_REFUSED = [case for case in _CASES if case["observations_refused"] is not None and case not in _WITH_MARKER]
_ACCEPTED = [case for case in _CASES if case["observations_refused"] is None and case not in _WITH_MARKER]


def _written(directory: Path, report: object) -> Path:
    path = directory / "prowler.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    return path


def test_the_vectors_include_cases_with_a_redaction_marker() -> None:
    assert len(_WITH_MARKER) >= 4


def test_the_adapter_reads_prowler_findings_of_the_resources_as_deployed() -> None:
    adapter = Prowler()
    assert (adapter.tool, adapter.input_kind) == ("prowler", "deployed_resources")


@pytest.mark.parametrize("case", _WITH_MARKER, ids=lambda case: case["name"])
def test_a_report_the_pipeline_gave_may_not_hold_a_redaction_marker(case: dict[str, Any], tmp_path: Path) -> None:
    path = _written(tmp_path, case_report(case))
    with pytest.raises(InvalidInputError, match="uses a key reserved for redaction markers") as refused:
        Prowler().load(path, case["mapped_checks"])
    assert sanitize_error_message(str(path)) in str(refused.value)


@pytest.mark.parametrize("case", _WITH_MARKER, ids=lambda case: case["name"])
def test_a_kept_form_that_holds_a_redaction_marker_is_read_as_the_contract_reads_it(case: dict[str, Any]) -> None:
    """A record's kept form may hold the markers the stage's redaction policy wrote, so `read` accepts them."""
    report = case_report(case)
    mapped = case["mapped_checks"]
    try:
        observations = (
            Prowler()
            .read(kept_prowler(report, mapped), mapped, source_of(report, mapped))
            .model_dump(mode="json", by_alias=True)
        )
    except ReportError as refused:
        assert str(refused) == case["observations_refused"]
        return
    assert case["observations_refused"] is None
    assert observations == case["observations"]


@pytest.mark.parametrize("case", _REFUSED, ids=lambda case: case["name"])
def test_every_report_the_contract_refuses_is_refused_with_its_message(case: dict[str, Any], tmp_path: Path) -> None:
    report = case_report(case)
    path = _written(tmp_path, report)
    mapped = case["mapped_checks"]
    if case["name"] in _REFUSED_BY_READ:
        loaded = Prowler().load(path, mapped)
        with pytest.raises(ReportError) as read_refused:
            Prowler().read(loaded.document, mapped, source_of(report, mapped))
        assert str(read_refused.value) == case["observations_refused"]
        return
    with pytest.raises(InvalidInputError) as refused:
        Prowler().load(path, mapped)
    message = _REFUSED_AT_LOAD_IN_OTHER_WORDS.get(case["name"], case["observations_refused"])
    assert str(refused.value) == f"{sanitize_error_message(str(path))}: {message}"


@pytest.mark.parametrize("case", _ACCEPTED, ids=lambda case: case["name"])
def test_load_accepts_every_report_the_contract_accepts_and_read_gives_its_observations(
    case: dict[str, Any], tmp_path: Path
) -> None:
    report = case_report(case)
    mapped = case["mapped_checks"]
    loaded = Prowler().load(_written(tmp_path, report), mapped)
    observations = Prowler().read(loaded.document, mapped, source_of(report, mapped))
    assert observations.model_dump(mode="json", by_alias=True) == case["observations"]


def test_the_loaded_report_is_the_report_a_stage_keeps_and_names_the_digest_of_the_file(tmp_path: Path) -> None:
    report = captured_report()
    path = _written(tmp_path, report)
    loaded = Prowler().load(path, MAPPED_CHECKS)
    assert loaded.document == kept_prowler(report, MAPPED_CHECKS)
    assert loaded.source_digest == digest(path.read_bytes())


def test_a_report_past_the_contracts_size_limit_is_refused_before_it_is_parsed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _written(tmp_path, captured_report())
    monkeypatch.setattr(prowler_module, "MAX_GIVEN_BYTES", path.stat().st_size - 1)
    with pytest.raises(InvalidInputError, match="larger than"):
        Prowler().load(path, MAPPED_CHECKS)


def test_a_file_that_is_not_json_is_refused_naming_the_file(tmp_path: Path) -> None:
    path = tmp_path / "prowler.json"
    path.write_text("not json", encoding="utf-8")
    with pytest.raises(InvalidInputError, match=re.escape(sanitize_error_message(str(path)))):
        Prowler().load(path, MAPPED_CHECKS)


@pytest.mark.parametrize("text", ['[{"a": 1, "a": 2}]', "[NaN]", "[Infinity]"])
def test_a_report_with_a_repeated_key_or_a_constant_that_is_not_json_is_refused(text: str, tmp_path: Path) -> None:
    path = tmp_path / "prowler.json"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(InvalidInputError, match=re.escape(sanitize_error_message(str(path)))):
        Prowler().load(path, MAPPED_CHECKS)
