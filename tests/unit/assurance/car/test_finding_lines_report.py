"""The lines beside a failed vulnerability check, as each report format shows them."""

from __future__ import annotations

from pathlib import Path

from iltero.assurance.car.report import display
from iltero.assurance.car.report.assertions import stage_assertions
from iltero.assurance.car.report.html import render_html
from iltero.assurance.car.report.markdown import render_markdown
from iltero.assurance.car.report.model import FindingList, Paragraph, Report, Section
from iltero.assurance.car.report.sections import checked_section
from iltero.assurance.car.vulnerability_notes import NO_NOTES, VulnerabilityNotes
from iltero.assurance.image.deploy.vulnerability_notes import finding_lines_of
from iltero.assurance.run.findings import Finding
from tests.unit.assurance.image.deploy.failed_findings import NO_CRITICAL_OR_HIGH_AT_DEPLOY, failed_deploy

FAILED = Finding(
    "fail",
    "image x",
    NO_CRITICAL_OR_HIGH_AT_DEPLOY,
    "No critical or high findings",
    ("It fails.",),
    None,
    None,
    None,
    "trivy",
    None,
)
VALUES = {
    "vulnerability_id": "CVE-2026-1",
    "package_name": "a`b <script>",
    "installed_version": "1.0",
    "platform": "linux/amd64",
}
LINE = display.finding_not_excepted_line(VALUES)


def _report(lines: dict[str, tuple[display.NoteLine, ...]]) -> Report:
    blocks = (FindingList("Pre-deploy", (FAILED,), lines), Paragraph("End."))
    return Report("title", "status", (), (Section("What was checked?", blocks),), True, ())


def test_markdown_shows_each_value_of_a_finding_line_as_code_and_the_sentence_as_it_is() -> None:
    text = render_markdown(_report({NO_CRITICAL_OR_HIGH_AT_DEPLOY: (LINE,)}))
    assert (
        "  - Vulnerability `CVE-2026-1` in ``a`b <script>`` `1.0` (`linux/amd64`): not met, no exception covers it."
        in text
    )


def test_html_shows_each_value_of_a_finding_line_as_escaped_code() -> None:
    document = render_html(_report({NO_CRITICAL_OR_HIGH_AT_DEPLOY: (LINE,)}))
    assert "<code>a`b &lt;script&gt;</code>" in document and "<script>" not in document
    assert '<li class="why">Vulnerability <code>CVE-2026-1</code> in' in document


def test_a_check_with_no_lines_shows_none() -> None:
    assert "Vulnerability" not in render_markdown(_report({})) + render_html(_report({}))


def test_the_lines_of_another_check_are_not_shown_beside_this_one() -> None:
    assert "Vulnerability" not in render_markdown(_report({"ILT.OTHER.CHECK": (LINE,)}))


def test_the_lines_are_attached_to_the_pre_deploy_stage_of_a_deployment(tmp_path: Path) -> None:
    record, files = failed_deploy(tmp_path)
    notes = VulnerabilityNotes((), (), {}, finding_lines_of(record, files))
    section = checked_section(record.car, record.document["events"], stage_assertions(record), notes)
    (block,) = [each for each in section.blocks if isinstance(each, FindingList) and each.stage == "Pre-deploy"]
    assert [line.values["vulnerability_id"] for line in block.lines[NO_CRITICAL_OR_HIGH_AT_DEPLOY]][:1] == [
        "CVE-2026-100290"
    ]


def test_no_lines_are_attached_without_notes(tmp_path: Path) -> None:
    record, _ = failed_deploy(tmp_path)
    section = checked_section(record.car, record.document["events"], stage_assertions(record), NO_NOTES)
    assert all(each.lines == {} for each in section.blocks if isinstance(each, FindingList))
