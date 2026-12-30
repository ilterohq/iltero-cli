"""How a report shows record text in Markdown and HTML: escaped, as code, on one line, and never as a link."""

from __future__ import annotations

import dataclasses
import re
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.car.loaded_record import Record, load_record
from iltero.assurance.car.record_package import MANIFEST_FILE
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.report.assertions import stage_assertions
from iltero.assurance.car.report.collect import (
    build_report,
    check_out_dir,
)
from iltero.assurance.car.report.html import escape as html_escape
from iltero.assurance.car.report.html import render_html
from iltero.assurance.car.report.markdown import code, render_markdown
from iltero.assurance.car.report.markdown import escape as markdown_escape
from iltero.assurance.car.report.model import Facts, FindingList, Items, Paragraph, Report, Section, Table
from iltero.assurance.car.verified import verify_record
from iltero.assurance.run.findings import Finding
from iltero.core.exceptions import UsageError
from tests.signing_keys_helper import signing_keys_source

HOSTILE = "[click](javascript:alert(1)) @someone #12 <img src=x> | `code` *bold* www.e.com"


@pytest.fixture
def record(recorded: Path) -> Record:
    return load_record(recorded / "units" / "root")


def _report(record: Record, **car: Any) -> Report:
    """The report of ``record``, with parts of its record replaced, verified as the record it came from."""
    changed = dataclasses.replace(record, car=record.car.model_copy(update=car)) if car else record
    return build_report(
        changed,
        verify_record(record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE),
        list_names=False,
    )


def _hostile_report() -> Report:
    finding = Finding("fail", HOSTILE, "A.ONE", HOSTILE, (HOSTILE,), None, None, HOSTILE, "opa", HOSTILE)
    blocks = (
        Paragraph(HOSTILE),
        Facts((("label", HOSTILE),)),
        Table(("h", "v"), ((HOSTILE, HOSTILE),), (False, True)),
        FindingList("Plan", (finding,), {}),
    )
    return Report(HOSTILE, HOSTILE, (HOSTILE,), (Section("Q?", blocks),), verified=True, failed_because=())


def test_markdown_puts_every_link_like_word_in_a_code_span_and_escapes_the_rest() -> None:
    escaped = markdown_escape(HOSTILE)
    for word in ("@someone", "#12", "www.e.com"):
        assert code(word) in escaped
    outside_code = re.sub(r"(`+).*?\1", "", escaped)
    assert re.search(r"(?<!\\)[\[\]<>*|!`]", outside_code) is None


def test_a_code_span_holds_any_backticks() -> None:
    assert code("a`b") == "``a`b``" and code("`x") == "`` `x ``"


def test_markdown_shows_record_text_only_escaped_or_as_code() -> None:
    """Outside code spans, no markup from the record survives: no link, no HTML, no emphasis."""
    outside_code = re.sub(r"(`+).*?\1", "", render_markdown(_hostile_report()))
    assert re.search(r"(?<!\\)(\]\(|<img|\*bold)", outside_code) is None


def test_html_shows_record_text_literally_and_loads_nothing() -> None:
    document = render_html(_hostile_report())
    assert not re.search(r"<(img|script|a|link|iframe)\b", document)
    assert not re.search(r"<[^>]*\b(src|href)=", document)
    assert "default-src 'none'" in document
    assert document.count(html_escape(HOSTILE)) >= 6


def test_markdown_and_html_show_the_suggested_action_as_text() -> None:
    markdown, html = render_markdown(_hostile_report()), render_html(_hostile_report())
    assert f"  - Suggested action: {markdown_escape(HOSTILE)}" in markdown
    assert f'<li class="action">Suggested action: {html_escape(HOSTILE)}</li>' in html


@pytest.mark.parametrize("word", ["(:white_check_mark:)", ":100:", ":1234:", ":-1:", ":+1:"])
def test_an_emoji_code_anywhere_in_a_word_is_a_code_span(word: str) -> None:
    assert code(word) in markdown_escape(f"done {word} now")


def test_a_record_package_read_by_its_car_json_is_still_a_record_package(record: Record, tmp_path: Path) -> None:
    """Read by its car.json, a bundle carries no manifest; the manifest file in its folder still marks it."""
    (record.root / MANIFEST_FILE).write_text("{}", encoding="utf-8")
    with pytest.raises(UsageError, match="inside the record package"):
        check_out_dir(record.root / "reports", record)


@pytest.mark.parametrize(
    ("text", "shown"),
    [
        ("- nested", "\\- nested"),
        ("1. item", "1\\. item"),
        ("2) x", "2\\) x"),
        ("-\tfoo", "\\-\tfoo"),
        ("1.\tfoo", "1\\.\tfoo"),
    ],
)
def test_record_text_never_starts_a_list(text: str, shown: str) -> None:
    assert markdown_escape(text) == shown


@pytest.mark.parametrize("word", ["GH-123", "JIRA-7"])
def test_a_reference_github_links_by_prefix_is_a_code_span(word: str) -> None:
    assert markdown_escape(f"see {word} now") == f"see {code(word)} now"


def test_the_suggested_action_comes_from_the_assertion_the_record_keeps(record: Record) -> None:
    held = stage_assertions(record)[Stage.PLAN].about["ILT.IAC.RESOURCE.AWS.RDS.BACKUPS_KEPT_7_DAYS"]
    assert held.remediation == "Set backup_retention_period to 7 or more."


def test_an_altered_stored_assertion_gives_no_suggested_action(record: Record) -> None:
    """Text is read only from a document held to its digest; an altered one falls back to the index's title alone."""
    (stored,) = (record.root / "units" / "root" / "plan" / "assertions").glob(
        "ILT.IAC.RESOURCE.AWS.RDS.BACKUPS_KEPT_7_DAYS@*.yaml"
    )
    stored.write_bytes(stored.read_bytes().replace(b"7 or more", b"8 or more"))
    held = stage_assertions(load_record(record.source.parent))[Stage.PLAN].about[
        "ILT.IAC.RESOURCE.AWS.RDS.BACKUPS_KEPT_7_DAYS"
    ]
    assert held.remediation is None


def test_a_table_shows_record_values_as_code_and_other_cells_as_text() -> None:
    table = Table(("Stage", "Address"), (("Plan", "a|b"),), (False, True))
    (_, _, row) = render_markdown(
        Report("t", "s", ("n",), (Section("Q?", (table,)),), verified=True, failed_because=())
    ).splitlines()[-3:]
    assert row == "| Plan | `a\\|b` |"
    html = render_html(Report("t", "s", ("n",), (Section("Q?", (table,)),), verified=True, failed_because=()))
    assert "<td>Plan</td><td><code>a|b</code></td>" in html


def _row(table: Table) -> str:
    return render_markdown(
        Report("t", "s", ("n",), (Section("Q?", (table,)),), verified=True, failed_because=())
    ).splitlines()[-1]


def _unescaped_pipes(row: str) -> int:
    """The pipes GitHub splits a row at. Like GitHub, it counts a pipe as escaped after an odd number of backslashes."""
    return sum(len(found[1]) % 2 == 0 for found in re.finditer(r"(\\*)\|", row))


@pytest.mark.parametrize("text", ["Bucket x|http://evil.example/login is private", "x\\|http://a.example", "a\\\\|b"])
@pytest.mark.parametrize("exact", [False, True])
def test_no_pipe_in_a_cell_ends_the_cell(text: str, exact: bool) -> None:
    """GitHub splits a row before it reads code spans, so a pipe inside a span must be escaped too."""
    row = _row(Table(("Stage", "Title"), (("Plan", text),), (False, exact)))
    assert _unescaped_pipes(row) == 3


def test_a_link_like_word_in_a_text_cell_is_a_code_span_with_its_pipe_escaped() -> None:
    row = _row(Table(("Title",), (("Bucket x|http://evil.example/login is private",),), (False,)))
    assert row == "| Bucket `x\\|http://evil.example/login` is private |"


@pytest.mark.parametrize(("value", "shown"), [("a|b", "`a\\|b`"), ("a\\|b", "`a\\\\\\|b`"), ("a\\\\|b", "`a\\\\\\|b`")])
def test_a_record_value_cell_gives_each_pipe_the_backslashes_it_needs(value: str, shown: str) -> None:
    assert _row(Table(("Value",), ((value,),), (True,))) == f"| {shown} |"


@pytest.mark.parametrize("text", ["x\nhttps://evil.example/login", "runner\rclock", "a\r\n- b"])
@pytest.mark.parametrize("exact", [False, True])
def test_a_line_break_in_a_cell_is_shown_as_a_space(text: str, exact: bool) -> None:
    """A line break would end the row, and the next line could hold a link outside any code span."""
    row = _row(Table(("Stage", "Clock"), (("Plan", text),), (False, exact)))
    assert "\r" not in row and "\n" not in row and _unescaped_pipes(row) == 3


def test_record_text_outside_a_table_stays_on_its_line() -> None:
    report = _hostile_report()
    blocks = (Paragraph("a\nhttps://evil.example"), Items(("b\r===",)))
    markdown = render_markdown(dataclasses.replace(report, sections=(Section("Q?", blocks),)))
    assert "a `https://evil.example`" in markdown and "- b \\=\\=\\=" in markdown
    assert code("x\ny") == "`x y`"


def test_a_code_span_outside_a_table_keeps_its_pipe() -> None:
    assert markdown_escape("see x|http://a.example now") == "see `x|http://a.example` now"


def test_a_table_needs_one_flag_for_each_column() -> None:
    with pytest.raises(ValueError, match="one literal flag for each column"):
        Table(("a", "b"), (), (True,))


def test_a_value_ending_a_sentence_leaves_the_full_stop_outside_its_code_span() -> None:
    assert (
        markdown_escape("ran to 2026-09-23T01:46:43.389Z. Nothing")
        == f"ran to {code('2026-09-23T01:46:43.389Z')}. Nothing"
    )
