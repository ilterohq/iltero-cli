"""A run the server opened, with the real evaluator: the served bundle is evaluated and ``record replay`` repeats it."""

from __future__ import annotations

import dataclasses
import json
import sys
from pathlib import Path

import pytest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.kept_bundles import BUNDLE_NOT_IN_THE_REGISTER, SIGNATURE_NOT_COVERING_THE_FILES

from iltero import cli
from iltero.assurance.car.loaded_record import Record, load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.verified import verify_record
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import signing_keys_source
from tests.smoke.conftest import OVERRIDE, SCANNER_ONLY, requires_opa
from tests.unit.cloud.signing import DESCRIPTOR, KEY_ID
from tests.unit.commands.iac.test_iac_check_tracked import Tracked

pytestmark = requires_opa


def test_the_served_bundle_is_evaluated_and_replayed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    if OVERRIDE:  # the root fixtures clear it; the command reads it as a setting
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    job = Tracked(tmp_path, monkeypatch, capsys, evaluator=True)
    code, output = job.tracked()
    car = job.record()
    reasons = {(e.evaluation.status, e.evaluation.status_reason) for e in car.events}
    stage = next(iter(car.stages.values()))
    # The served starter that only scanners decide reaches no resource of this plan, and it still counts as evaluated.
    # Every other check ran. A check that could not be decided outranks the failed ones, so the run exits 3. Nothing may
    # end in an error.
    coverage = stage.coverage
    assert code == ExitCode.INDETERMINATE, (output, reasons)
    assert ("unknown", "known_after_deploy") in reasons and ("fail", None) in reasons, (output, reasons)
    assert not [event for event in car.events if event.evaluation.status == "not_evaluated"], (output, reasons)
    assert coverage.status_counts["error"] == 0, (output, reasons)
    assert stage.execution.bundle is not None and stage.execution.bundle.kind == "server"
    names = (DESCRIPTOR.tarball_digest, DESCRIPTOR.content_digest, KEY_ID)
    ran = stage.execution.bundle
    assert (ran.tarball_digest, ran.content_digest, ran.key_id) == names
    evaluated = [event.provenance.bundle for event in car.events if event.provenance.evaluator is not None]
    assert evaluated and all(
        bundle is not None and (bundle.tarball_digest, bundle.content_digest, bundle.key_id) == names
        for bundle in evaluated
    )
    monkeypatch.setattr(sys, "argv", ["iltero", "record", "replay", str(tmp_path / "out" / "units" / "root")])
    replayed = cli._run()
    captured = capsys.readouterr()
    # The starter that only scanners decide ran no evaluator, and a check that reached no resource has no input. Replay
    # cannot run either again, so it is partial. A mismatch would exit 10 and outrank this.
    unrun = {event.assertion.id for event in car.events if event.provenance.evaluator is None}
    assert unrun == SCANNER_ONLY, captured.out
    assert replayed == ExitCode.COVERAGE_GAP and "PARTIAL" in captured.out, captured.out + captured.err
    # Partial, never empty: replay ran again every check the served bundle's evaluator decided about a resource.
    argv = ["iltero", "record", "replay", str(tmp_path / "out" / "units" / "root"), "--format", "json"]
    monkeypatch.setattr(sys, "argv", argv)
    cli._run()
    report = json.loads(capsys.readouterr().out)
    decided = sum(
        1
        for event in car.events
        if event.provenance.evaluator is not None and event.evaluation.status_reason != "no_subject_in_scope"
    )
    assert decided and report["replayed"] == decided, report
    assert report["not_replayable"] == len(car.events) - decided, report


def test_car_verify_requires_the_served_bundle_a_stage_ran(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    if OVERRIDE:
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    job = Tracked(tmp_path, monkeypatch, capsys, evaluator=True)
    job.tracked()
    record = load_record(tmp_path / "out" / "units" / "root")
    kept = [ref for ref in record.car.evidence_refs if ref.ref_id != "plan/bundle.tar.gz"]
    stripped = dataclasses.replace(record, car=record.car.model_copy(update={"evidence_refs": kept}))
    found = [
        (problem.where, problem.message)
        for problem in verify_record(
            stripped, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
    ]
    assert ("stages.plan.execution.bundle", BUNDLE_NOT_IN_THE_REGISTER) in found, found


def test_car_verify_names_the_key_that_signed_the_kept_bundle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    if OVERRIDE:
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    job = Tracked(tmp_path, monkeypatch, capsys, evaluator=True)
    job.tracked()
    report = verify_record(
        load_record(tmp_path / "out" / "units" / "root"),
        signing_keys_source(),
        None,
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    )
    assert report.problems == () and any("signed with key" in note for note in report.notes)


def _tracked_record(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Record:
    if OVERRIDE:
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    Tracked(tmp_path, monkeypatch, capsys, evaluator=True).tracked()
    return load_record(tmp_path / "out" / "units" / "root")


def test_car_verify_refuses_a_stage_that_names_another_signing_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    record = _tracked_record(tmp_path, monkeypatch, capsys)
    stage = record.car.stages[Stage.PLAN]
    assert stage.execution.bundle is not None
    bundle = stage.execution.bundle.model_copy(update={"key_id": "another-key"})
    execution = stage.execution.model_copy(update={"bundle": bundle})
    stages = {**record.car.stages, Stage.PLAN: stage.model_copy(update={"execution": execution})}
    changed = dataclasses.replace(record, car=record.car.model_copy(update={"stages": stages}))
    problems = verify_record(
        changed, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    ).problems
    assert any(p.message == SIGNATURE_NOT_COVERING_THE_FILES for p in problems), problems


def test_car_verify_refuses_an_evaluation_that_names_another_bundle_than_its_stage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    record = _tracked_record(tmp_path, monkeypatch, capsys)
    index, event = next((i, e) for i, e in enumerate(record.car.events) if e.provenance.bundle is not None)
    assert event.provenance.bundle is not None
    bundle = event.provenance.bundle.model_copy(update={"key_id": "another-key"})
    provenance = event.provenance.model_copy(update={"bundle": bundle})
    events = [
        *record.car.events[:index],
        event.model_copy(update={"provenance": provenance}),
        *record.car.events[index + 1 :],
    ]
    changed = dataclasses.replace(record, car=record.car.model_copy(update={"events": events}))
    problems = verify_record(
        changed, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    ).problems
    assert any(p.where == f"events.{index}.provenance.bundle" for p in problems)
