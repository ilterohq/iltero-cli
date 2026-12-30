"""The environment facts of a record's report: production, the allowed pipeline definitions, and the pre-deploy
job's."""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.iac.scanner_evaluator import ScannerEvaluator

from iltero.assurance.car.kept_files import decided_by_scanner
from iltero.assurance.car.loaded_record import Record, load_record
from iltero.assurance.car.report.environment import (
    JOB_LABEL,
    NO_DEFINITION_LISTED,
    NOT_KEPT,
    NOT_READABLE,
    SAME_AS_THE_JOB,
    STARTED_LABEL,
    UNKNOWN_NO_SERVER_OPENED_THE_RUN,
    UNKNOWN_THE_SERVER_DID_NOT_SUPPLY_IT,
)
from iltero.assurance.car.report.model import Facts
from iltero.assurance.car.report.sections import change_section
from tests.unit.assurance.car.conftest import sample_record_folder

TRACKED = "iac/tracked_run_deployed.json"
WITHOUT_SERVER_REPLY = "iac/tracked_run_deployed_without_server_reply.json"
# A run the tool opened has no pre-deploy stage, because only the server supplies what that stage reads.
LOCAL = "iac/local_run_deployed.json"
IMAGE_BUILD = "image/tracked_run_build.json"
IMAGE_DEPLOY = "image/tracked_run_deploy_rolled_out.json"
COMMIT = "c84e7a1000000000000000000000000000000000"
DEFINITION = f"example/payments .github/workflows/deploy.yml at refs/heads/main (commit {COMMIT})"


def _facts(record: Record) -> dict[str, str]:
    section = change_section(record)
    return dict(row for block in section.blocks if isinstance(block, Facts) for row in block.rows)


def _rows(name: str, tmp_path: Path) -> dict[str, str]:
    return _facts(load_record(sample_record_folder(name, tmp_path)))


def _tracked(tmp_path: Path) -> Record:
    return load_record(sample_record_folder(TRACKED, tmp_path))


def _decided_inputs(record: Record) -> dict[str, Path]:
    """The kept file of each distinct input the decided pre-deploy evaluations name, by digest, in event order."""
    paths = {ref.digest: record.root / ref.path for ref in record.car.evidence_refs}
    named: dict[str, Path] = {}
    for event in record.car.events:
        named_digest = event.provenance.input_digest
        if event.evaluation.stage == "pre_deploy" and named_digest in paths and not decided_by_scanner(event):
            named[named_digest] = paths[named_digest]
    return named


def _with_inputs(record: Record, change: Callable[[dict[str, Any]], None]) -> Record:
    """The record with each pre-deploy input changed and kept again, and its events and files naming the new digests."""
    renamed: dict[str, str] = {}
    for old, path in _decided_inputs(record).items():
        document = json.loads(path.read_text(encoding="utf-8"))
        change(document)
        data = canonical_bytes(document)
        path.write_bytes(data)
        renamed[old] = digest(data)
    events = [
        event.model_copy(
            update={
                "provenance": event.provenance.model_copy(
                    update={
                        "input_digest": renamed.get(event.provenance.input_digest or "", event.provenance.input_digest)
                    }
                )
            }
        )
        for event in record.car.events
    ]
    refs = [ref.model_copy(update={"digest": renamed.get(ref.digest, ref.digest)}) for ref in record.car.evidence_refs]
    return dataclasses.replace(record, car=record.car.model_copy(update={"events": events, "evidence_refs": refs}))


def _edited(folder: Path, change: Callable[[dict[str, Any]], None]) -> Record:
    document = json.loads(folder.read_text(encoding="utf-8"))
    change(document)
    folder.write_text(json.dumps(document), encoding="utf-8")
    return load_record(folder)


def test_a_production_environment_is_shown_as_yes(tmp_path: Path) -> None:
    assert _rows(TRACKED, tmp_path)["Production"] == "yes"


def test_an_environment_that_is_not_production_is_shown_as_no(tmp_path: Path) -> None:
    folder = sample_record_folder(TRACKED, tmp_path)
    record = _edited(folder, lambda document: document["subject"]["environment"].update(production=False))
    assert _facts(record)["Production"] == "no"


def test_production_is_unknown_when_no_server_opened_the_run(tmp_path: Path) -> None:
    assert _rows(LOCAL, tmp_path)["Production"] == UNKNOWN_NO_SERVER_OPENED_THE_RUN


def test_production_is_unknown_when_the_server_that_opened_the_run_did_not_supply_it(tmp_path: Path) -> None:
    record = load_record(sample_record_folder(LOCAL, tmp_path))
    run = record.car.run.model_copy(update={"opened_by": "server"})
    rows = _facts(dataclasses.replace(record, car=record.car.model_copy(update={"run": run})))
    assert rows["Production"] == UNKNOWN_THE_SERVER_DID_NOT_SUPPLY_IT
    assert rows["Allowed pipeline definitions"] == UNKNOWN_THE_SERVER_DID_NOT_SUPPLY_IT


def test_the_allowed_pipeline_definitions_are_listed(tmp_path: Path) -> None:
    assert _rows(TRACKED, tmp_path)["Allowed pipeline definitions"] == (
        "example/payments .github/workflows/deploy.yml at refs/heads/main"
    )


def test_allowed_definitions_name_a_commit_when_the_entry_has_one(tmp_path: Path) -> None:
    def change(document: dict[str, Any]) -> None:
        entries = document["subject"]["environment"]["allowed_pipeline_definitions"]
        entries[0].update(ref=None, commit="a" * 40)
        entries.append({"repository": "z/other", "path": "ci.yml", "ref": "main", "commit": None})

    record = _edited(sample_record_folder(TRACKED, tmp_path), change)
    assert _facts(record)["Allowed pipeline definitions"] == (
        f"example/payments .github/workflows/deploy.yml at commit {'a' * 40}, z/other ci.yml at main"
    )


def test_an_empty_allowed_list_reads_none_listed(tmp_path: Path) -> None:
    folder = sample_record_folder(TRACKED, tmp_path)
    record = _edited(
        folder, lambda document: document["subject"]["environment"].update(allowed_pipeline_definitions=[])
    )
    assert _facts(record)["Allowed pipeline definitions"] == NO_DEFINITION_LISTED


def test_the_allowed_definitions_are_unknown_when_no_server_opened_the_run(tmp_path: Path) -> None:
    assert _rows(LOCAL, tmp_path)["Allowed pipeline definitions"] == UNKNOWN_NO_SERVER_OPENED_THE_RUN


def test_a_record_with_no_environment_has_no_environment_rows(tmp_path: Path) -> None:
    rows = _rows(IMAGE_BUILD, tmp_path)
    assert not {"Production", "Allowed pipeline definitions", JOB_LABEL, STARTED_LABEL} & rows.keys()


def test_a_record_with_a_pre_deploy_stage_and_no_environment_still_shows_the_job_rows(tmp_path: Path) -> None:
    record = _tracked(tmp_path)
    subject = record.car.subject.model_copy(update={"environment": None})
    rows = _facts(dataclasses.replace(record, car=record.car.model_copy(update={"subject": subject})))
    assert rows[JOB_LABEL] == DEFINITION
    assert not {"Production", "Allowed pipeline definitions"} & rows.keys()


def test_the_pre_deploy_jobs_pipeline_definition_is_shown(tmp_path: Path) -> None:
    assert _rows(TRACKED, tmp_path)[JOB_LABEL] == DEFINITION


def test_a_run_started_from_the_same_definition_as_the_job_says_so(tmp_path: Path) -> None:
    assert _rows(TRACKED, tmp_path)[STARTED_LABEL] == SAME_AS_THE_JOB


def test_a_ref_that_is_null_is_left_out_of_a_definition(tmp_path: Path) -> None:
    def change(document: dict[str, Any]) -> None:
        document["verified_source"]["job_definition"]["ref"] = None
        document["verified_source"]["pipeline_definition"]["ref"] = None

    rows = _facts(_with_inputs(_tracked(tmp_path), change))
    assert rows[JOB_LABEL] == f"example/payments .github/workflows/deploy.yml (commit {COMMIT})"


def test_a_pipeline_the_run_started_from_is_shown_when_it_differs_from_the_jobs(tmp_path: Path) -> None:
    def change(document: dict[str, Any]) -> None:
        document["verified_source"]["job_definition"].update(repository="example/shared", path="deploy.yml")

    rows = _facts(_with_inputs(_tracked(tmp_path), change))
    assert rows[JOB_LABEL] == DEFINITION.replace(
        "example/payments .github/workflows/deploy.yml", "example/shared deploy.yml"
    )
    assert rows[STARTED_LABEL] == DEFINITION


def test_an_unsupplied_verified_source_in_a_server_run_says_the_server_did_not_supply_it(tmp_path: Path) -> None:
    rows = _rows(WITHOUT_SERVER_REPLY, tmp_path)
    assert rows[JOB_LABEL] == UNKNOWN_THE_SERVER_DID_NOT_SUPPLY_IT
    assert STARTED_LABEL not in rows


def test_an_unsupplied_verified_source_in_a_local_run_says_no_server_opened_the_run(tmp_path: Path) -> None:
    record = load_record(sample_record_folder(WITHOUT_SERVER_REPLY, tmp_path))
    run = record.car.run.model_copy(update={"opened_by": "local"})
    rows = _facts(dataclasses.replace(record, car=record.car.model_copy(update={"run": run})))
    assert rows[JOB_LABEL] == UNKNOWN_NO_SERVER_OPENED_THE_RUN


def test_a_record_with_no_pre_deploy_stage_has_no_job_rows(tmp_path: Path) -> None:
    rows = _rows(LOCAL, tmp_path)
    assert JOB_LABEL not in rows and STARTED_LABEL not in rows


def test_a_pre_deploy_input_that_was_not_kept_is_shown_as_not_kept(tmp_path: Path) -> None:
    record = _tracked(tmp_path)
    for path in _decided_inputs(record).values():
        path.unlink()
    assert _facts(record)[JOB_LABEL] == NOT_KEPT


def test_a_pre_deploy_event_decided_by_a_scanner_is_skipped(tmp_path: Path) -> None:
    record = _tracked(tmp_path)
    scanner = ScannerEvaluator.model_construct()
    events = [
        event.model_copy(update={"provenance": event.provenance.model_copy(update={"evaluator": scanner})})
        if event.evaluation.stage == "pre_deploy"
        else event
        for event in record.car.events
    ]
    rows = _facts(dataclasses.replace(record, car=record.car.model_copy(update={"events": events})))
    assert rows[JOB_LABEL] == NOT_KEPT


@pytest.mark.parametrize("damage", [b"not json", b"[]", b'{"verified_source": 7}', b'{"other": 1}'])
def test_a_damaged_pre_deploy_input_is_shown_as_not_readable(tmp_path: Path, damage: bytes) -> None:
    record = _tracked(tmp_path)
    for path in _decided_inputs(record).values():
        path.write_bytes(damage)
    assert _facts(record)[JOB_LABEL] == NOT_READABLE


def test_a_pre_deploy_input_whose_bytes_no_longer_match_its_digest_is_not_readable(tmp_path: Path) -> None:
    record = _tracked(tmp_path)
    for path in _decided_inputs(record).values():
        path.write_bytes(path.read_bytes().replace(b"deploy.yml", b"other.yml"))
    assert _facts(record)[JOB_LABEL] == NOT_READABLE


def test_when_only_the_first_pre_deploy_input_is_damaged_the_second_is_shown(tmp_path: Path) -> None:
    record = _tracked(tmp_path)
    paths = list(_decided_inputs(record).values())
    assert len(paths) >= 2
    paths[0].write_bytes(b"not json")
    assert _facts(record)[JOB_LABEL] == DEFINITION


def test_an_image_deployment_record_shows_its_environment_rows(tmp_path: Path) -> None:
    rows = _rows(IMAGE_DEPLOY, tmp_path)
    assert rows["Production"] == "yes"
    assert rows["Allowed pipeline definitions"] == "acme/app .github/workflows/deploy.yml at refs/heads/main"
    assert JOB_LABEL in rows and STARTED_LABEL in rows
