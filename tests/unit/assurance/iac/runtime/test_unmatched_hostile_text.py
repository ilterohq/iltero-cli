"""Text from a kept file never reaches a report unescaped, and the printed report names nothing from this section."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.models.iac.scanner_observations import AccountOrRegionFailure, ScannerResult

from iltero import cli
from iltero.assurance.car.loaded_record import Record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.report.collect import build_report
from iltero.assurance.car.report.formats import ReportFormat, render_report
from iltero.assurance.car.report.html import render_html
from iltero.assurance.car.report.location import UnitLocation
from iltero.assurance.car.report.markdown import render_markdown
from iltero.assurance.car.verified import verify_record
from iltero.assurance.iac.runtime.kept_files import reading_files
from iltero.assurance.iac.runtime.unmatched import SEE_NAMES
from tests.signing_keys_helper import signing_keys_source
from tests.unit.assurance.car.runtime_vector_helpers import TRACKED, record_of, trusting_the_vector_keys
from tests.unit.assurance.iac.runtime.unmatched_helpers import (
    OTHER_ACCOUNT,
    _change,
    _fail_unmatched,
    _observed,
    _result,
    _serve,
)

HOSTILE = "<img src=x onerror=alert(1)>|**b**[a](http://e.example)&amp;"


def _hostile_report(record: Record, monkeypatch: pytest.MonkeyPatch, *, list_names: bool) -> Any:
    (base,) = _observed(record, lambda document: None)
    failure = AccountOrRegionFailure.model_construct(rule_id=HOSTILE, account=HOSTILE, region=HOSTILE)
    result = ScannerResult.model_construct(**_result(HOSTILE, HOSTILE, "fail"))
    observations = [
        base.model_copy(
            update={
                "failures_about_an_account_or_region": [failure],
                "results": [*base.results, result],
                "results_about_an_account_or_region": 1,
            }
        )
    ]
    unresolved = reading_files(record, _change(record)).unresolved
    assert unresolved is not None
    entry = unresolved.resources[0].model_copy(
        update={"identity": unresolved.resources[0].identity.model_copy(update={"value": HOSTILE})}
    )
    _serve(monkeypatch, observations, unresolved=unresolved.model_copy(update={"resources": [entry]}))
    return build_report(
        record,
        verify_record(record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE),
        list_names=list_names,
    )


def test_hostile_text_from_a_kept_file_is_escaped_in_markdown_and_html(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trusting_the_vector_keys(monkeypatch)
    record = record_of(TRACKED, tmp_path)
    report = _hostile_report(record, monkeypatch, list_names=True)
    markdown = render_markdown(report)
    html = render_html(report)
    # Markdown shows a value from a file in a code span, where it cannot act, with the table's pipe escaped.
    span = "`<img src=x onerror=alert(1)>\\|**b**[a](http://e.example)&amp;`"
    assert markdown.count("<img src=x") == markdown.count(span) > 0
    assert "<img src=x" not in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html and "onerror=alert(1)>" not in html


def test_the_printed_html_and_sarif_hold_no_name_from_this_section(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    trusting_the_vector_keys(monkeypatch)
    record = record_of(TRACKED, tmp_path)
    report = _hostile_report(record, monkeypatch, list_names=False)
    location = UnitLocation("database", ".", tmp_path, tmp_path)
    for output_format in (ReportFormat.HTML, ReportFormat.SARIF):
        text = render_report(report, record.car, output_format, location)
        assert "onerror" not in text and "http://e.example" not in text and OTHER_ACCOUNT not in text
        assert "runtime-check-vector-unmanaged" not in text


def test_the_printed_report_names_nothing_and_the_report_written_to_a_file_does(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    trusting_the_vector_keys(monkeypatch)
    record = record_of(TRACKED, tmp_path / "record")
    _serve(monkeypatch, _observed(record, _fail_unmatched))

    def run(*argv: str) -> str:
        monkeypatch.setattr(sys, "argv", ["iltero", *argv])
        cli._run()
        captured = capsys.readouterr()
        return captured.out + captured.err

    target = str(record.root / "car.json")
    printed = run("record", "report", target)
    summary = run("record", "report", target, "--summary")
    run("record", "report", target, "--out", str(tmp_path / "out"))
    written = (tmp_path / "out" / "record-report.md").read_text(encoding="utf-8")
    assert "What failed outside this unit's resources?" in printed
    assert SEE_NAMES in printed
    assert "runtime-check-vector-unmanaged" not in printed and "runtime-check-vector-unmanaged" not in summary
    assert "runtime-check-vector-unmanaged" in written
