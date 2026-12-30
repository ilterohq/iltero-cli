"""Write a report as Markdown.

Values from the record, such as an address, a digest or an id, are written
as code spans. A code span shows its text exactly, and GitHub does not turn
a link, a mention, an issue reference, a commit hash or an emoji code inside
one into anything else. Sentences are written as text, with every character
that Markdown would act on escaped. A backslash escape is not enough for
links and mentions, because GitHub finds those after escapes are removed. So
any word of a sentence that looks like one is written as a code span too.
Nothing from the record can open a link, start HTML, mention a person or
break a table.
"""

from __future__ import annotations

import re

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

# The characters Markdown acts on inside a line of text. Each is escaped with a backslash.
_SYNTAX = re.compile(r"([\\`*_{}\[\]()<>#!|~@&+=$^])")
# A word GitHub would make into something: an emoji code anywhere in it, a link, an e-mail address, a
# mention, an issue or commit reference, or a commit hash.
# Any alias GitHub might render, letters or not (``:100:``, ``:-1:``). A clock time such as 10:30:00 matches
# too, and is shown in a code span, which changes nothing a reader sees but its font.
_EMOJI = re.compile(r":[\w+-]+:")
_LINKISH = re.compile(r"://|www\.|@|#\d|\b[0-9a-f]{7,64}\b|\b[a-z][a-z0-9]*-\d+\b", re.IGNORECASE)
# What starts a list at the beginning of a line: a bullet, or a number with a full stop or bracket, then a space,
# a tab or the end of the line.
_LIST_MARKER = re.compile(r"^([-+*]|\d+[.)])(?=\s|$)")
_BACKTICKS = re.compile(r"`+")
# A carriage return or a line feed ends a line in Markdown, and so ends a table row, a list item or a heading.
# Record text is written on one line, with each line break shown as a space.
_LINE_BREAK = re.compile(r"[\r\n]")
# GitHub splits a table row at each pipe before it reads code spans. A pipe is escaped only when an odd number of
# backslashes comes before it. So in a cell, the CLI adds a backslash before each pipe in a code span. GitHub then
# removes one backslash before each pipe. A value with an odd number of backslashes before a pipe shows one backslash
# more than it holds, so ``a\|b`` and ``a\\|b`` look alike in a table. The HTML report shows both exactly.
_CELL_PIPE = re.compile(r"(\\*)\|")


# Punctuation that ends a sentence or a clause, kept outside a word's code span.
_TRAILING = re.compile(r"[,.;:!?)]+$")
_SENTENCE_END = re.compile(r"[,.;!?]+$")


def _cell_span(span: str) -> str:
    """A code span that cannot end the table cell it is in."""
    return _CELL_PIPE.sub(lambda found: found[1] + "\\" * (len(found[1]) % 2) + "\\|", span)


def _word(word: str, cell: bool) -> str:
    emoji = _EMOJI.search(word) is not None
    if not emoji and not _LINKISH.search(word):
        return _SYNTAX.sub(r"\\\1", word)
    # The punctuation that ends a sentence stays outside the span, so a value copied from it is the record's value.
    # A colon or a bracket can be part of an emoji code, so only the punctuation that ends a sentence is taken off one.
    trailing = (_SENTENCE_END if emoji else _TRAILING).search(word)
    end = trailing.start() if trailing and trailing.start() > 0 else len(word)
    span = code(word[:end])
    return (_cell_span(span) if cell else span) + _SYNTAX.sub(r"\\\1", word[end:])


def escape(text: str, cell: bool = False) -> str:
    """``text`` as Markdown that shows it literally, as a sentence. It never starts a list, nor ends a table cell."""
    words = [_word(word, cell) for word in _LINE_BREAK.sub(" ", text).split(" ")]
    if words:
        words[0] = _LIST_MARKER.sub(lambda found: re.sub(r"([-+*.)])", r"\\\1", found[0]), words[0], count=1)
    return " ".join(words)


def code(text: str) -> str:
    """``text`` as a code span: shown exactly, whatever backticks it holds, with each line break shown as a space."""
    text = _LINE_BREAK.sub(" ", text)
    fence = "`" * (max((len(run) for run in _BACKTICKS.findall(text)), default=0) + 1)
    padded = f" {text} " if text.startswith("`") or text.endswith("`") or not text.strip() else text
    return f"{fence}{padded}{fence}"


def _cell(text: str, exact: bool) -> str:
    """One table cell. A value from the record is a code span; any other text is escaped. Neither can end the cell."""
    return _cell_span(code(text)) if exact else escape(text, cell=True)


def _table(table: Table) -> list[str]:
    if not table.rows:
        return ["None."]
    header = "| " + " | ".join(escape(cell, cell=True) for cell in table.header) + " |"
    rows = [
        "| " + " | ".join(_cell(cell, exact) for cell, exact in zip(row, table.literal, strict=True)) + " |"
        for row in table.rows
    ]
    return [header, "|" + " --- |" * len(table.header), *rows]


def _findings(block: FindingList) -> list[str]:
    recorded = [finding.as_dict() for finding in block.findings]
    lines = [f"### {escape(block.stage)} stage: {plural(len(recorded), 'evaluation', 'evaluations')} did not pass", ""]
    for subject, failed in failures_by_subject(recorded):
        lines.extend([f"**✗** {code(subject)}", ""])
        for finding in failed:
            lines.append(f"- Not met: {escape(finding['title'])} ({code(finding['assertion'])})")
            lines.extend(f"  - {escape(line)}" for line in finding["why"])
            lines.extend(
                f"  - {line.with_values_as_code('markdown')}" for line in block.lines.get(finding["assertion"], ())
            )
            if finding["remediation"]:
                lines.append(f"  - Suggested action: {escape(finding['remediation'])}")
        lines.append("")
    undecided = undecided_by_reason(recorded)
    if undecided:
        lines.extend([f"**? {plural(sum(len(group) for _, group in undecided), *UNDECIDED)}**", ""])
        for why, group in undecided:
            lines.append(f"- {escape(why)}")
            for finding in group:
                detail = f": {escape(finding['detail'])}" if finding["detail"] else ""
                lines.append(f"  - {code(finding['assertion'])} on {code(finding['subject'])}{detail}")
    return lines


def _block(block: Block) -> list[str]:
    if isinstance(block, Facts):
        return [f"- **{escape(label)}:** {escape(value)}" for label, value in block.rows]
    if isinstance(block, Paragraph):
        return [escape(block.text)]
    if isinstance(block, Items):
        lines: list[str] = []
        for number, item in enumerate(block.items):
            lines.append(f"- {escape(item)}")
            lines.extend(f"  - {escape(inner)}" for inner in (block.under[number] if block.under else ()))
        return lines
    if isinstance(block, Table):
        return _table(block)
    return _findings(block)


def render_markdown(report: Report) -> str:
    """The whole report as one Markdown document."""
    lines = [f"# {escape(report.title)}", ""]
    if not report.verified:
        lines.extend([f"## {'?' if report.undecided else '✗'} {escape(report.notice[0])}", ""])
    lines.extend([f"**{escape(report.status)}**", ""])
    for notice in report.notice[0 if report.verified else 1 :]:
        lines.extend([f"> {escape(notice)}", ">"])
    lines[-1] = ""
    for section in report.sections:
        lines.extend([f"## {escape(section.question)}", ""])
        for block in section.blocks:
            lines.extend([*_block(block), ""])
    return "\n".join(line for line in lines).replace("\n\n\n", "\n\n").rstrip("\n") + "\n"
