"""A record is built a stage at a time: its parts, then each stage added once, with the top level recomputed."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.redaction.common.apply import Redacted
from iltero_schemas.vectors import VECTORS
from iltero_schemas.vectors.vector_run_statements import PACKAGED_RECORD

from iltero.assurance.car.build import (
    EvidenceEntry,
    add_stage,
    checked_record,
    iac_change_body,
    plan_block,
    start_record,
)
from iltero.assurance.context.not_reported import NOT_REPORTED
from iltero.assurance.iac.adapters.terraform.plan import load_plan
from iltero.assurance.iac.context.plan import PlanFacts, plan_facts
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.digest_rule import TOOL_RUN_DIGESTS
from iltero.assurance.run.layout import CAR_FILE, RUN_FILE
from iltero.core.exceptions import EvaluatorError, IntegrityError, InvalidInputError
from tests.conftest import TERRAFORM, TERRAFORM_FIXTURES

# The contract's record vectors, as a path, so that each one is named by its path from this folder.
_RECORD_VECTORS = Path(str(VECTORS)) / "records"

_TOP_LEVEL = ("coverage", "verdict", "evidence_status")


def _written(recorded: Path) -> dict[str, Any]:
    document: dict[str, Any] = json.loads((recorded / "units" / "root" / CAR_FILE).read_bytes())
    return document


def _entries(refs: list[dict[str, Any]]) -> list[EvidenceEntry]:
    return [
        EvidenceEntry(**{key: value for key, value in ref.items() if key not in ("storage_uri", "retention_until")})
        for ref in refs
    ]


def _started(document: dict[str, Any]) -> dict[str, Any]:
    """The record as ``start_record`` gives it: no stage, no event, no file, no top level."""
    started = {key: value for key, value in copy.deepcopy(document).items() if key not in _TOP_LEVEL}
    return {**started, "stages": {}, "events": [], "evidence_refs": []}


def _add_plan(document: dict[str, Any], written: dict[str, Any], **changes: Any) -> dict[str, Any]:
    parts = {
        "stage_record": written["stages"]["plan"],
        "events": written["events"],
        "evidence": _entries(written["evidence_refs"]),
        **changes,
    }
    return add_stage(document, stage=Stage.PLAN, **parts)


def test_a_record_made_from_its_parts_is_the_record_the_run_wrote(recorded: Path) -> None:
    written = _written(recorded)
    run = json.loads((recorded / RUN_FILE).read_bytes())
    facts = plan_facts(
        load_plan(TERRAFORM_FIXTURES / "plan-create.json"),
        TERRAFORM,
        policy_from_config(None),
        digests=TOOL_RUN_DIGESTS,
        saved_plan=None,
    )
    started = start_record(
        run=run,
        unit="root",
        subject=written["subject"],
        change=iac_change_body(facts, "root", written["subject"]["environment"]["name"]),
        redaction_policy=policy_from_config(None),
    )
    assert started == _started(written)
    assert _add_plan(started, written) == written


@pytest.mark.parametrize("flag", ["tool_version", "complete", "applyable"])
def test_a_plan_fact_the_tool_did_not_report_is_recorded_as_the_not_reported_marker(flag: str) -> None:
    facts = plan_facts(
        load_plan(TERRAFORM_FIXTURES / "plan-create.json"),
        TERRAFORM,
        policy_from_config(None),
        digests=TOOL_RUN_DIGESTS,
        saved_plan=None,
    )
    tree = {**facts.tree, flag: None}
    unreported = PlanFacts(
        Redacted(tree, facts.observation.report),
        facts.digest,
        None,
        TERRAFORM,
        facts.kept_copy,
        facts.resource_categories_digest,
    )
    assert plan_block(unreported)[flag] == NOT_REPORTED.model_dump(mode="json")
    assert plan_block(facts)[flag] == facts.tree[flag]


def test_a_stage_is_added_once(recorded: Path) -> None:
    written = _written(recorded)
    with pytest.raises(InvalidInputError, match=r"already has its plan stage\. Give a new folder with --out"):
        _add_plan(written, written)


@pytest.mark.parametrize(
    ("field", "value"),
    [("digest", "sha256:" + "0" * 64), ("size_bytes", 1), ("media_type", "text/plain")],
)
def test_another_file_at_a_registered_path_is_an_integrity_failure(recorded: Path, field: str, value: Any) -> None:
    written = _written(recorded)
    started = {**_started(written), "evidence_refs": [{**written["evidence_refs"][0], field: value}]}
    with pytest.raises(IntegrityError, match="The record already lists this path for another file"):
        _add_plan(started, written)


def test_a_file_two_stages_keep_is_registered_once_as_first_collected(recorded: Path) -> None:
    written = _written(recorded)
    first = {**written["evidence_refs"][0], "collected_at": "2026-01-01T00:00:00.000Z"}
    record = _add_plan({**_started(written), "evidence_refs": [first]}, written)
    assert record["evidence_refs"] == [first, *written["evidence_refs"][1:]]


def test_a_stage_the_record_does_not_expect_is_refused(recorded: Path) -> None:
    written = _written(recorded)
    with pytest.raises(InvalidInputError, match="does not expect a plan stage"):
        _add_plan({**_started(written), "expected_stages": ["pre_deploy"]}, written)


def test_a_stage_record_or_event_of_another_stage_is_refused(recorded: Path) -> None:
    written = _written(recorded)
    elsewhere = copy.deepcopy(written["events"])
    elsewhere[0]["evaluation"]["stage"] = Stage.POST_DEPLOY.value
    renamed = {**written["stages"]["plan"], "stage": "post_deploy"}
    for changes in ({"events": elsewhere}, {"stage_record": renamed}):
        with pytest.raises(InvalidInputError, match="are not all of the plan stage"):
            _add_plan(_started(written), written, **changes)


def test_a_stage_record_that_miscounts_its_events_is_refused(recorded: Path) -> None:
    written = _written(recorded)
    with pytest.raises(InvalidInputError, match="counts another number of events"):
        _add_plan(_started(written), written, events=written["events"][1:])


def test_events_are_grouped_by_stage_in_the_order_the_stages_run(recorded: Path) -> None:
    written = _written(recorded)
    later = copy.deepcopy(written["events"][0])
    later["evaluation"]["stage"] = Stage.POST_DEPLOY.value
    record = _add_plan({**_started(written), "events": [later]}, written)
    assert [event["evaluation"]["stage"] for event in record["events"]] == [
        *(["plan"] * len(written["events"])),
        "post_deploy",
    ]


def test_a_record_the_contract_accepts_is_written_as_it_reads_back(recorded: Path) -> None:
    written = _written(recorded)
    assert checked_record(written, recorded) == written


@pytest.mark.parametrize(
    "vector",
    # Every record the contract lists, by its path from the records folder, such as ``image/local_run_build.json``. The
    # packaged record is left out: it cites the paths of its audit package, and the CLI never writes one.
    [
        _RECORD_VECTORS / name
        for name in sorted(json.loads((_RECORD_VECTORS / "digests.json").read_bytes()))
        if name != PACKAGED_RECORD
    ],
)
def test_each_contract_record_vector_is_written_as_it_reads_back(vector: Path) -> None:
    document = json.loads(vector.read_text(encoding="utf-8"))
    assert checked_record(document, vector) == document


def test_a_record_that_would_not_read_back_as_written_is_refused(recorded: Path) -> None:
    written = _written(recorded)
    del written["subject"]["source"]["repository"]
    with pytest.raises(EvaluatorError, match="differs from the standard form of a record"):
        checked_record(written, recorded)
