"""The assertions a record's stages checked, read back from the files the record keeps.

Each stage keeps an index of what it compiled, and each assertion's document
as its author wrote it. The title comes from that document, held to the
digest the index gives it. Verification checks the document's bytes against
the digest the record gives them, so a report that states the verification
result can show the title.

A rule written by hand has no assertion document. Its title comes from the
index, and its comparisons are never worded.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from iltero_schemas.ast.nodes import to_json
from iltero_schemas.canonical import digest
from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.assertions.loader import LoadedAssertion, load_bytes
from iltero.assurance.car.assertion_index import cited_index
from iltero.assurance.car.loaded_record import Problem, Record, read_cited
from iltero.assurance.evaluation.compile import IndexEntry
from iltero.assurance.run.explain import every_part_must_hold
from iltero.assurance.run.findings import About


@dataclass(frozen=True)
class HeldAssertion:
    """One assertion a stage checked, as the record keeps it."""

    id: str
    version: str
    title: str
    # What the author says to do when a subject fails it, read from the kept document.
    remediation: str | None


@dataclass(frozen=True)
class StageAssertions:
    entries: tuple[HeldAssertion, ...]
    # What each assertion says of itself, by id.
    about: dict[str, About]
    # The assertions whose false comparisons are the reasons they fail.
    worded: frozenset[str]


def _document(record: Record, item: IndexEntry) -> LoadedAssertion | None:
    """An assertion's document as the record keeps it, parsed and held to the index. ``None`` when it is not."""
    ref = next((ref for ref in record.car.evidence_refs if ref.ref_id == item.document_file), None)
    data = None if ref is None else read_cited(record, ref.path)
    if ref is None or data is None or digest(data) != ref.digest:
        return None
    loaded = load_bytes(Path(ref.path), data)
    if not isinstance(loaded, LoadedAssertion) or loaded.document_digest != item.document_digest:
        return None
    return loaded


def stage_assertions(record: Record) -> dict[Stage, StageAssertions]:
    """What each stage checked. A stage whose index cannot be read lists nothing; verification reports why."""
    held: dict[Stage, StageAssertions] = {}
    for stage in record.car.stages:
        index = cited_index(record, stage)
        entries: list[HeldAssertion] = []
        worded: set[str] = set()
        for item in [] if isinstance(index, Problem) else index.assertions:
            loaded = _document(record, item)
            title, remediation = (item.title, None) if loaded is None else (loaded.title, loaded.remediation)
            entries.append(HeldAssertion(item.id, item.version, title, remediation))
            if loaded is not None and every_part_must_hold(to_json(loaded.assertion)):
                worded.add(item.id)
        about = {entry.id: About(entry.title, entry.remediation) for entry in entries}
        held[stage] = StageAssertions(tuple(entries), about, frozenset(worded))
    return held
