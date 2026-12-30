"""Write a report as one self-contained HTML page.

The page has no script, loads nothing from anywhere, and says so in its
content security policy. Every text from the record is HTML-escaped, so a
title or an address cannot add markup, a link or a script. Its style is
inline, and follows the reader's light or dark setting.
"""

from __future__ import annotations

from html import escape as _html_escape

from iltero.assurance.car.report.model import (
    UNDECIDED,
    Block,
    Facts,
    FindingList,
    Items,
    Paragraph,
    Report,
    Table,
)
from iltero.assurance.run.explain import plural
from iltero.assurance.run.findings import failures_by_subject, undecided_by_reason

# Nothing may load, and only the page's own inline style applies.
POLICY = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"
STYLE = """
:root { --fg: #1f2328; --muted: #59636e; --line: #d1d9e0; --bg: #ffffff; --panel: #f6f8fa;
        --fail: #cf222e; --notice: #9a6700; --notice-bg: #fff8c5; }
@media (prefers-color-scheme: dark) {
  :root { --fg: #f0f6fc; --muted: #9198a1; --line: #3d444d; --bg: #0d1117; --panel: #151b23;
          --fail: #ff7b72; --notice: #d29922; --notice-bg: #2e2410; }
}
body { margin: 0; background: var(--bg); color: var(--fg);
       font: 15px/1.5 -apple-system, "Segoe UI", Helvetica, Arial, sans-serif; }
main { max-width: 960px; margin: 0 auto; padding: 24px 16px 48px; }
h1 { font-size: 24px; margin: 0 0 4px; }
h2 { font-size: 19px; margin: 32px 0 12px; padding-bottom: 6px; border-bottom: 1px solid var(--line); }
h3 { font-size: 16px; margin: 20px 0 8px; }
.status { color: var(--muted); margin: 0 0 16px; }
.notice { background: var(--notice-bg); border-left: 4px solid var(--notice); padding: 8px 16px; margin: 16px 0; }
.notice p { margin: 6px 0; }
.failed { border: 2px solid var(--fail); color: var(--fail); font-weight: 600; padding: 8px 16px; margin: 16px 0; }
.unchecked { border: 2px solid var(--notice); font-weight: 600; padding: 8px 16px; margin: 16px 0; }
dd, td, .subject { unicode-bidi: isolate; }
dl { display: grid; grid-template-columns: max-content 1fr; gap: 4px 16px; margin: 0; }
dt { color: var(--muted); }
dd { margin: 0; overflow-wrap: anywhere; }
.table { overflow-x: auto; }
table { border-collapse: collapse; width: 100%; font-size: 14px; }
th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--line); overflow-wrap: break-word; }
th { white-space: nowrap; }
th { background: var(--panel); }
.finding { margin: 12px 0; }
.subject { font-weight: 600; color: var(--fail); overflow-wrap: anywhere; }
.subject.undecided { color: var(--fg); }
.why { color: var(--muted); }
.action { font-style: italic; }
code { font: 13px ui-monospace, SFMono-Regular, Menlo, monospace; }
"""


def escape(text: str) -> str:
    """``text`` as HTML that shows it literally."""
    return _html_escape(text, quote=True)


def _cell(text: str, exact: bool) -> str:
    """One table cell. A value from the record is shown in code type."""
    return f"<td><code>{escape(text)}</code></td>" if exact else f"<td>{escape(text)}</td>"


def _table(table: Table) -> str:
    if not table.rows:
        return "<p>None.</p>"
    head = "".join(f"<th>{escape(cell)}</th>" for cell in table.header)
    body = "".join(
        "<tr>" + "".join(_cell(cell, exact) for cell, exact in zip(row, table.literal, strict=True)) + "</tr>"
        for row in table.rows
    )
    return f'<div class="table"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def _findings(block: FindingList) -> str:
    recorded = [finding.as_dict() for finding in block.findings]
    parts = [f"<h3>{escape(block.stage)} stage: {plural(len(recorded), 'evaluation', 'evaluations')} did not pass</h3>"]
    for subject, failed in failures_by_subject(recorded):
        parts.append(f'<div class="finding"><div class="subject">✗ {escape(subject)}</div><ul>')
        for finding in failed:
            why = "".join(f'<li class="why">{escape(line)}</li>' for line in finding["why"])
            why += "".join(
                f'<li class="why">{line.with_values_as_code("html")}</li>'
                for line in block.lines.get(finding["assertion"], ())
            )
            if finding["remediation"]:
                why += f'<li class="action">Suggested action: {escape(finding["remediation"])}</li>'
            title, assertion = escape(finding["title"]), escape(finding["assertion"])
            parts.append(f"<li>Not met: {title} (<code>{assertion}</code>)<ul>{why}</ul></li>")
        parts.append("</ul></div>")
    undecided = undecided_by_reason(recorded)
    if undecided:
        total = sum(len(group) for _, group in undecided)
        parts.append(f'<div class="finding"><div class="subject undecided">? {plural(total, *UNDECIDED)}</div><ul>')
        for why, group in undecided:
            checks = "".join(
                f'<li class="why"><code>{escape(f["assertion"])}</code> on {escape(f["subject"])}'
                + (f": {escape(f['detail'])}" if f["detail"] else "")
                + "</li>"
                for f in group
            )
            parts.append(f"<li>{escape(why)}<ul>{checks}</ul></li>")
        parts.append("</ul></div>")
    return "".join(parts)


def _item(block: Items, number: int) -> str:
    """One list item, with the list under it when it has one."""
    inner = block.under[number] if block.under else ()
    under = "<ul>" + "".join(f"<li>{escape(each)}</li>" for each in inner) + "</ul>" if inner else ""
    return f"<li>{escape(block.items[number])}{under}</li>"


def _block(block: Block) -> str:
    if isinstance(block, Facts):
        rows = "".join(f"<dt>{escape(label)}</dt><dd>{escape(value)}</dd>" for label, value in block.rows)
        return f"<dl>{rows}</dl>"
    if isinstance(block, Paragraph):
        return f"<p>{escape(block.text)}</p>"
    if isinstance(block, Items):
        return "<ul>" + "".join(_item(block, number) for number in range(len(block.items))) + "</ul>"
    if isinstance(block, Table):
        return _table(block)
    return _findings(block)


def render_html(report: Report) -> str:
    """The whole report as one HTML page."""
    mark, shown_as = ("?", "unchecked") if report.undecided else ("✗", "failed")
    failed = "" if report.verified else f'<div class="{shown_as}" role="alert">{mark} {escape(report.notice[0])}</div>'
    notice = "".join(f"<p>{escape(text)}</p>" for text in report.notice[0 if report.verified else 1 :])
    sections = "".join(
        f"<section><h2>{escape(section.question)}</h2>" + "".join(_block(b) for b in section.blocks) + "</section>"
        for section in report.sections
    )
    return (
        "<!doctype html>\n"
        '<html lang="en"><head><meta charset="utf-8">'
        f'<meta http-equiv="Content-Security-Policy" content="{POLICY}">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{escape(report.title)}</title><style>{STYLE}</style></head>"
        f"<body><main><h1>{escape(report.title)}</h1>{failed}"
        f'<p class="status">{escape(report.status)}</p>'
        f'<div class="notice">{notice}</div>{sections}</main></body></html>\n'
    )
