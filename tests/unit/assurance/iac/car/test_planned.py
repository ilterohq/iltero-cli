"""The changes the checked plan makes, as a report lists them from the plan the record keeps."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import pytest
from iltero_schemas.canonical import digest, digest_of

from iltero.assurance.car.loaded_record import Record, load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.report.collect import build_report
from iltero.assurance.car.report.model import Paragraph, Table
from iltero.assurance.car.report.text import MAX_CHANGES
from iltero.assurance.car.verified import verify_record
from iltero.assurance.iac.car.planned import PlannedChanges, planned_changes
from iltero.assurance.iac.car.report import PLAN_UNREADABLE, planned_blocks
from iltero.assurance.iac.context.plan import PlanEntry
from tests.signing_keys_helper import signing_keys_source

CHANGE_QUESTION = "What change was evaluated?"


@pytest.fixture
def record(recorded: Path) -> Record:
    return load_record(recorded / "units" / "root")


def _blocks(record: Record) -> tuple[object, ...]:
    report = build_report(
        record,
        verify_record(record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE),
        list_names=False,
    )
    return next(section for section in report.sections if section.question == CHANGE_QUESTION).blocks


def _kept_path(record: Record) -> str:
    (kept,) = [ref for ref in record.car.evidence_refs if ref.path.endswith(record.car.change.plan.context_digest[7:])]
    return kept.path


def _keeping(record: Record, recorded: Path, data: bytes, *, plan_digest: str | None) -> Record:
    """``record`` keeping ``data`` as its plan, cited by its digest; ``plan_digest`` is the plan's own digest."""
    path = _kept_path(record)
    (recorded / path).write_bytes(data)
    refs = [
        ref.model_copy(update={"digest": digest(data)}) if ref.path == path else ref for ref in record.car.evidence_refs
    ]
    plan = record.car.change.plan.model_copy(
        update={"context_digest": plan_digest or record.car.change.plan.context_digest}
    )
    return dataclasses.replace(
        record,
        car=record.car.model_copy(
            update={"evidence_refs": refs, "change": record.car.change.model_copy(update={"plan": plan})}
        ),
    )


def _plan(recorded: Path, record: Record, action: object) -> dict[str, object]:
    tree = json.loads((recorded / _kept_path(record)).read_bytes())
    tree["resources"][0]["action"] = action
    return tree


def test_the_change_section_lists_each_change_the_evaluated_plan_makes(record: Record) -> None:
    blocks = _blocks(record)
    (table,) = [block for block in blocks if isinstance(block, Table)]
    assert table.header == ("Resource", "Planned action") and table.literal == (True, False)
    assert len(table.rows) == 20 and ("aws_db_instance.payments", "create") in table.rows
    texts = [block.text for block in blocks if isinstance(block, Paragraph)]
    assert "The plan changes 20 resources: 20 to create." in texts
    assert (
        f"The record keeps the plan the assertions read, with sensitive values hidden, as {_kept_path(record)}."
        in texts
    )


def test_the_planned_changes_are_listed_up_to_the_cap_and_the_rest_counted(record: Record) -> None:
    entries = tuple(PlanEntry(n, f"r.n{n}", "aws", "t", None, "update", None) for n in range(MAX_CHANGES + 2))
    blocks = planned_blocks(PlannedChanges(entries, 3, "p"))
    (table,) = [block for block in blocks if isinstance(block, Table)]
    assert len(table.rows) == MAX_CHANGES and table.rows[0][1] == "update in place"
    texts = [block.text for block in blocks if isinstance(block, Paragraph)]
    total = MAX_CHANGES + 2
    assert (
        f"The plan changes {total} resources: {total} to update in place. It leaves 3 resources as they are." in texts
    )
    assert texts[-1] == "2 more changes are in the record."


def test_a_plan_that_changes_nothing_says_so(record: Record) -> None:
    blocks = planned_blocks(PlannedChanges((), 4, "p"))
    texts = [block.text for block in blocks if isinstance(block, Paragraph)]
    assert "The plan changes no resource. It leaves 4 resources as they are." in texts
    assert not [block for block in blocks if isinstance(block, Table)]


def test_a_kept_plan_whose_bytes_changed_lists_no_change_and_says_so(record: Record, recorded: Path) -> None:
    (recorded / _kept_path(record)).write_bytes(b"{}")
    blocks = _blocks(load_record(recorded / "units" / "root"))
    assert PLAN_UNREADABLE in [block.text for block in blocks if isinstance(block, Paragraph)]
    assert not [block for block in blocks if isinstance(block, Table)]


def test_a_record_that_cites_no_kept_plan_lists_no_change(record: Record) -> None:
    refs = [ref for ref in record.car.evidence_refs if ref.path != _kept_path(record)]
    assert (
        planned_changes(dataclasses.replace(record, car=record.car.model_copy(update={"evidence_refs": refs}))) is None
    )


def test_a_kept_plan_that_is_not_the_evaluated_plan_lists_no_change(record: Record, recorded: Path) -> None:
    data = json.dumps(_plan(recorded, record, "update")).encode()
    assert planned_changes(_keeping(record, recorded, data, plan_digest=None)) is None


@pytest.mark.parametrize("action", ["explode", ["create"], 3])
def test_a_kept_plan_with_an_action_the_contract_does_not_define_lists_no_change(
    record: Record, recorded: Path, action: object
) -> None:
    tree = _plan(recorded, record, action)
    assert planned_changes(_keeping(record, recorded, json.dumps(tree).encode(), plan_digest=digest_of(tree))) is None


def test_a_kept_plan_nested_too_deep_lists_no_change(record: Record, recorded: Path) -> None:
    data = b"[" * 200_000 + b"]" * 200_000
    assert planned_changes(_keeping(record, recorded, data, plan_digest=None)) is None


def test_a_kept_plan_without_the_shape_this_build_writes_lists_no_change(record: Record, recorded: Path) -> None:
    tree = {"resources": [{"action": "create"}]}
    assert planned_changes(_keeping(record, recorded, json.dumps(tree).encode(), plan_digest=digest_of(tree))) is None


def test_a_redacted_plan_that_is_missing_or_changed_lists_no_change(record: Record, recorded: Path) -> None:
    """What is left out of the plan is read from the redacted plan the stage kept, so without it nothing is listed."""
    (kept,) = [ref for ref in record.car.evidence_refs if ref.collector.tool == "terraform_plan"]
    (recorded / kept.path).write_bytes(b"{}")
    assert planned_changes(load_record(recorded / "units" / "root")) is None
