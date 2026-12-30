"""What a record's report says, before it is written in any format.

A report is a title, a status line, a notice that a reader cannot miss, and
one section for each question it answers. A section holds blocks: named
facts, sentences, lists, tables and the checks that did not pass. Every
text here comes from the record or from this package, as plain text. The
writer for each format escapes it.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import TypeAlias

from iltero.assurance.car.report.display import NoteLine
from iltero.assurance.run.findings import Finding


@dataclass(frozen=True)
class Facts:
    """Named values, one per line: a label and its value."""

    rows: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class Paragraph:
    text: str


@dataclass(frozen=True)
class Items:
    """A list of separate statements. An item may have a list under it: ``under`` is empty, or holds one list for each
    item (empty for an item that has none)."""

    items: tuple[str, ...]
    under: tuple[tuple[str, ...], ...] = ()

    def __post_init__(self) -> None:
        if self.under and len(self.under) != len(self.items):
            raise ValueError("a list under items needs one list for each item")


@dataclass(frozen=True)
class Table:
    header: tuple[str, ...]
    rows: tuple[tuple[str, ...], ...]
    # Which columns hold values copied from the record, such as an address or an id. A writer shows those exactly,
    # and the other columns as text.
    literal: tuple[bool, ...]

    def __post_init__(self) -> None:
        if len(self.literal) != len(self.header):
            raise ValueError("a table needs one literal flag for each column")


@dataclass(frozen=True)
class FindingList:
    """The checks of one stage that did not pass."""

    stage: str
    findings: tuple[Finding, ...]
    # The lines that follow a failed check's own reasons, by the check's assertion id: the vulnerability findings it
    # fails on, and notes about them. A format shows each line in its own way.
    lines: Mapping[str, tuple[NoteLine, ...]]


Block: TypeAlias = Facts | Paragraph | Items | Table | FindingList


@dataclass(frozen=True)
class Section:
    """One question the report answers, and what the record says about it."""

    question: str
    blocks: tuple[Block, ...]


@dataclass(frozen=True)
class Report:
    title: str
    # One line: the record's verdict and whether it verified.
    status: str
    # What a reader must know before reading anything else, such as what integrity does not show.
    notice: tuple[str, ...]
    sections: tuple[Section, ...]
    # Whether the record verified. A writer shows a record that did not as a failure, before anything else.
    verified: bool
    # Why the record failed, when it did: a record that did not verify, or a run statement that does not hold for it.
    failed_because: tuple[str, ...]
    # Whether the record fails only because something could not be checked, and nothing was found wrong. A writer
    # then marks it as not checked, never as failed.
    undecided: bool = False
    # That the signing keys file lists as revoked a key one of the record's documents names, or ``None``.
    revoked_keys: str | None = None
    # How the record was verified, for a SARIF file's runs.
    sarif_properties: Mapping[str, str] = field(default_factory=dict)

    def findings(self) -> Iterator[tuple[str, Finding]]:
        """Every check that did not pass, with the name of its stage, in the order the report lists them."""
        for section in self.sections:
            for block in section.blocks:
                if isinstance(block, FindingList):
                    yield from ((block.stage, finding) for finding in block.findings)

    def finding_lines(self) -> dict[tuple[str, str], tuple[NoteLine, ...]]:
        """The lines that follow each failed check, by the name of its stage and its assertion id."""
        return {
            (block.stage, assertion_id): lines
            for section in self.sections
            for block in section.blocks
            if isinstance(block, FindingList)
            for assertion_id, lines in block.lines.items()
        }


# How a list of checks that could not be decided is headed, for one check and for several.
UNDECIDED = ("evaluation could not be decided", "evaluations could not be decided")
