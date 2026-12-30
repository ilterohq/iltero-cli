"""The order of a record's register, and what a replay keeps of the evaluations it goes through."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from iltero.assurance.car.build import _merged
from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.replay_tally import ReplayTally
from tests.unit.assurance.car.collected_events import collected_events, runtime_files_read
from tests.unit.assurance.car.conftest import sample_record_folder

DIGEST = "sha256:" + "a" * 64


def _line(path: str, ref_id: str) -> dict[str, Any]:
    return {"path": path, "ref_id": ref_id, "digest": DIGEST, "size_bytes": 1, "media_type": "text/plain"}


def test_the_register_is_sorted_by_the_bytes_of_the_path_then_the_name() -> None:
    register = [_line("units/root/plan/b.json", "b"), _line("units/root/plan/a.json", "z")]
    added = [_line("units/root/plan/é.json", "e"), _line("Z/first", "f")]
    merged = _merged(register, [_Item(each) for each in added])  # type: ignore[arg-type]
    assert [(entry["path"], entry["ref_id"]) for entry in merged] == [
        ("Z/first", "f"),
        ("units/root/plan/a.json", "z"),
        ("units/root/plan/b.json", "b"),
        ("units/root/plan/é.json", "e"),
    ]


class _Item:
    """Stands for a register line of a stage, which gives its entry as a document."""

    def __init__(self, entry: dict[str, Any]) -> None:
        self.entry = entry

    def as_dict(self) -> dict[str, Any]:
        return self.entry


def test_a_replay_tally_counts_what_the_events_say_and_holds_no_event(tmp_path: Path) -> None:
    record = load_record(sample_record_folder("iac/tracked_run_runtime_check.json", tmp_path))
    events = collected_events(record)
    tally = ReplayTally()
    runtime_files_read(record, tally)
    assert tally.total == len(events) > 0
    assert tally.replayable_count + tally.not_replayable_count == tally.total
    assert sum(len(names) for names in tally.subjects.values()) <= tally.total
    assert not any(isinstance(value, list) and len(value) == tally.total for value in vars(tally).values())
    assert set(tally.subjects) == {event.assertion.id for event in events}
