"""A plan-stage check postponed until after the deployment, and checked again at post-verify, with the real evaluator.

The fixture plan knows a file's ``id`` only after the apply: the id is a digest of what the file holds, and the file
holds a random suffix the apply makes. A project assertion about that value comes out unknown at the plan stage. The
project postpones such checks, so the plan stage lists it and its gate lets it through. Post-verify then reads the
value from the state after the apply and settles the check.
"""

from __future__ import annotations

import copy
import dataclasses
import json
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.evidence_status import OPEN_CHECKS_REASON
from iltero_schemas.models.iac.postponed_checks import settles_a_postponed_check

from iltero import cli
from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.report.collect import build_report
from iltero.assurance.car.report.display import status_word
from iltero.assurance.car.report.model import FindingList, Items, Table
from iltero.assurance.car.scope import cited_inputs
from iltero.assurance.car.session import replay_record
from iltero.assurance.car.stage_inputs import _settled_values_differences, stage_inputs
from iltero.assurance.car.verified import verify_record
from iltero.assurance.iac.run import plan_stage, post_deploy_stage, post_verify_stage
from iltero.core.exit_codes import ExitCode
from tests.conftest import git_project
from tests.signing_keys_helper import signing_keys_source
from tests.smoke.conftest import OVERRIDE, requires_opa
from tests.unit.commands.iac.test_iac_check_post_verify import (
    AFTER_THE_READINGS,
    BEFORE_THE_APPLY,
    POST_DEPLOY,
    QUIET,
    REFRESH,
    RIGHT_AFTER_THE_APPLY,
    post_verify,
)

pytestmark = requires_opa
Run = Callable[..., int]
OWN_ID = "ACME.IAC.RESOURCE.LOCAL.FILE.ID_SET"
# The id the manifest file has after the apply ("v1"), and an id it never has ("v2").
CONTENTS = {"v1": "631d2e4018226c254b97ce95f661d3a53b578cd5", "v2": "0" * 40}

# A check of a value the plan knows only after the apply: the id of ``local_file.manifest``.
OUTPUT_CHECK = """\
apiVersion: iltero.com/v1
kind: TechnicalAssertion
metadata:
  id: ACME.IAC.RESOURCE.LOCAL.FILE.ID_SET
  version: "1.0.0"
  title: The manifest file has the id of what the apply wrote
spec:
  change_type: iac_change
  stage: plan
  target:
    kind: resource
    resources:
      - tool: terraform
        provider: local
        resource_types: [local_file]
  when:
    path: resource.name
    equal: manifest
  assert:
    path: resource.after.id
    equal: "{expected}"
"""
STATE = ("--state", str(REFRESH / "verified.state.json"))


def _project(tmp_path: Path, expected: str) -> Path:
    project = git_project(tmp_path / "project")
    (project / "assertions" / "output.yaml").write_text(
        OUTPUT_CHECK.format(expected=CONTENTS[expected]), encoding="utf-8"
    )
    return project


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Run:
    monkeypatch.setattr(plan_stage, "now_rfc3339_milliseconds", lambda: BEFORE_THE_APPLY)
    monkeypatch.setattr(post_deploy_stage, "now_rfc3339_milliseconds", lambda: RIGHT_AFTER_THE_APPLY)
    monkeypatch.setattr(post_verify_stage, "now_rfc3339_milliseconds", lambda: AFTER_THE_READINGS)
    if OVERRIDE:
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)

    def _run(*argv: str) -> int:
        out = str(tmp_path / "out")
        monkeypatch.setattr(sys, "argv", ["iltero", "--scratch-dir", str(tmp_path / "state"), *argv, "--out", out])
        code = cli._run()
        capsys.readouterr()
        return code

    return _run


def _car(tmp_path: Path) -> CAR:
    return load_record(tmp_path / "out" / "units" / "root").car


def _planned(run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, expected: str) -> None:
    monkeypatch.chdir(_project(tmp_path, expected))
    assert run("iac", "check", "--stage", "plan", "--plan", str(REFRESH / "verified.plan.json")) == ExitCode.OK
    assert run("iac", "check", *POST_DEPLOY) in (ExitCode.OK, ExitCode.COVERAGE_GAP)


def test_the_plan_stage_postpones_the_check_and_its_gate_lets_it_through(
    run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(_project(tmp_path, "v1"))
    assert run("iac", "check", "--stage", "plan", "--plan", str(REFRESH / "verified.plan.json")) == ExitCode.OK
    car = _car(tmp_path)
    plan = car.stages[Stage.PLAN]
    assert plan.values_known_after_deployment == "postpone"
    assert [check.path for check in plan.postponed_checks or []] == ["resource.after.id"]
    assert OPEN_CHECKS_REASON in {gap.reason for gap in car.evidence_status.reasons}
    assert (
        verify_record(
            load_record(tmp_path / "out" / "units" / "root"),
            signing_keys_source(),
            None,
            cited_files_hold=True,
            compare_with=NO_RECORDS_TO_COMPARE,
        ).problems
        == ()
    )


def test_post_verify_settles_the_check_over_the_state_after_the_apply(
    run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _planned(run, tmp_path, monkeypatch, "v1")
    assert run("iac", "check", *post_verify(*QUIET), *STATE) == ExitCode.OK
    car = _car(tmp_path)
    (settled,) = [e for e in car.events if e.evaluation.stage is Stage.POST_VERIFY and e.assertion.id == OWN_ID]
    assert settled.evaluation.status == "pass"
    assert car.stages[Stage.POST_VERIFY].resource_redaction is not None
    unit = tmp_path / "out" / "units" / "root"
    assert (
        verify_record(
            load_record(unit), signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
        == ()
    )
    report = replay_record(
        unit,
        scratch_dir=tmp_path / "state",
        allow_scratch_in_working_tree=False,
        allow_different_evaluator=False,
        signing_keys_source=signing_keys_source(),
    )
    assert report.problems == () and report.differences == ()


def test_a_settled_check_that_fails_fails_post_verify(
    run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _planned(run, tmp_path, monkeypatch, "v2")
    assert run("iac", "check", *post_verify(*QUIET), *STATE) == ExitCode.ASSERTION_FAILED
    (settled,) = [
        e for e in _car(tmp_path).events if e.evaluation.stage is Stage.POST_VERIFY and e.assertion.id == OWN_ID
    ]
    assert settled.evaluation.status == "fail"


def test_without_an_evaluator_post_verify_records_the_check_as_not_evaluated(
    run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The plan stage postponed the check with the evaluator. Post-verify has none, so the check stays undecided."""
    _planned(run, tmp_path, monkeypatch, "v1")
    monkeypatch.setattr(post_verify_stage, "resolve_opa", lambda _path: None)
    assert run("iac", "check", *post_verify(*QUIET), *STATE) == ExitCode.COVERAGE_GAP
    car = _car(tmp_path)
    (settled,) = [e for e in car.events if settles_a_postponed_check(e)]
    assert (settled.evaluation.status, settled.provenance.evaluator) == ("not_evaluated", None)
    # The stage still reports what it hid of the values after the apply that it was given for the check.
    assert car.stages[Stage.POST_VERIFY].resource_redaction is not None
    assert OPEN_CHECKS_REASON not in {gap.reason for gap in car.evidence_status.reasons}
    record = load_record(tmp_path / "out" / "units" / "root")
    verified = verify_record(
        record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    assert verified.problems == ()
    # The report gives the result alone, so a check that never ran does not read as checked.
    report = build_report(record, verified, list_names=False)
    assert (
        "1 check was postponed until after the deployment. "
        f"At post-verify: 1 {status_word('not_evaluated', in_sentence=True)}." in report.status
    )
    assert "checked it again" not in report.status


def test_post_verify_without_the_state_is_refused_when_checks_wait_for_it(
    run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _planned(run, tmp_path, monkeypatch, "v1")
    assert run("iac", "check", *post_verify(*QUIET)) == ExitCode.INVALID_INPUT
    assert Stage.POST_VERIFY not in _car(tmp_path).stages


def test_a_state_of_other_resources_is_refused(run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A local run records no digest of the state, so the postponed checks are settled only over a state that
    names the resources post-deploy recorded."""
    _planned(run, tmp_path, monkeypatch, "v1")
    other = REFRESH.parent / "apply" / "change.state.json"
    assert run("iac", "check", *post_verify(*QUIET), "--state", str(other)) == ExitCode.INVALID_INPUT


def test_a_state_with_another_value_for_a_postponed_resource_is_refused(
    run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A local run names the state by the digest of the state as its redaction policy leaves it, so a state
    with another value for a resource is not the state post-deploy read."""
    _planned(run, tmp_path, monkeypatch, "v1")
    document = json.loads((REFRESH / "verified.state.json").read_bytes())
    (manifest,) = [r for r in document["values"]["root_module"]["resources"] if r["address"] == "local_file.manifest"]
    manifest["values"]["id"] = "0" * 40
    other = tmp_path / "other.state.json"
    other.write_text(json.dumps(document), encoding="utf-8")
    assert run("iac", "check", *post_verify(*QUIET), "--state", str(other)) == ExitCode.INVALID_INPUT


def test_the_same_state_written_out_again_settles_the_checks(
    run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The digest is taken over the state's content, so the same state with other spacing and key order is the state
    post-deploy read."""
    _planned(run, tmp_path, monkeypatch, "v1")
    document = json.loads((REFRESH / "verified.state.json").read_bytes())
    other = tmp_path / "other.state.json"
    other.write_text(json.dumps(document, indent=4, sort_keys=True), encoding="utf-8")
    assert run("iac", "check", *post_verify(*QUIET), "--state", str(other)) == ExitCode.OK
    (settled,) = [
        e for e in _car(tmp_path).events if e.evaluation.stage is Stage.POST_VERIFY and e.assertion.id == OWN_ID
    ]
    assert settled.evaluation.status == "pass"


def test_settled_values_that_are_not_the_ones_the_stage_says_it_redacted_are_a_difference(
    run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _planned(run, tmp_path, monkeypatch, "v1")
    run("iac", "check", *post_verify(*QUIET), *STATE)
    record = load_record(tmp_path / "out" / "units" / "root")
    report = record.car.stages[Stage.POST_VERIFY].resource_redaction
    assert report is not None and stage_inputs(record) == []
    other = report.model_copy(update={"input": report.input.model_copy(update={"digest": "sha256:" + "0" * 64})})
    stage = record.car.stages[Stage.POST_VERIFY].model_copy(update={"resource_redaction": other})
    stages = {**record.car.stages, Stage.POST_VERIFY: stage}
    altered = dataclasses.replace(record, car=record.car.model_construct(**{**dict(record.car), "stages": stages}))
    assert [(d.stage, d.assertion_id, d.field) for d in stage_inputs(altered)] == [
        ("post_verify", "stages.post_verify.resource_redaction", "input")
    ]


def test_two_settling_inputs_about_one_resource_that_read_different_values_are_a_difference(
    run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = _project(tmp_path, "v1")
    second = OUTPUT_CHECK.format(expected=CONTENTS["v1"]).replace("ID_SET", "ID_KEPT")
    (project / "assertions" / "kept.yaml").write_text(second, encoding="utf-8")
    monkeypatch.chdir(project)
    assert run("iac", "check", "--stage", "plan", "--plan", str(REFRESH / "verified.plan.json")) == ExitCode.OK
    assert run("iac", "check", *POST_DEPLOY) in (ExitCode.OK, ExitCode.COVERAGE_GAP)
    assert run("iac", "check", *post_verify(*QUIET), *STATE) == ExitCode.OK
    record = load_record(tmp_path / "out" / "units" / "root")
    settling = [event for event in record.car.events if settles_a_postponed_check(event)]
    inputs = cited_inputs(record, {event.provenance.input_digest or "" for event in settling})
    assert len(settling) == 2 and _settled_values_differences(record.car, settling, inputs) == []
    first = settling[0].provenance.input_digest or ""
    edited = copy.deepcopy(inputs[first])
    edited["resource"]["after"]["id"] = CONTENTS["v2"]
    changed = _settled_values_differences(record.car, settling, {**inputs, first: edited})
    assert [d.field for d in changed] == ["resource.after"]


def test_a_settling_input_whose_resource_is_not_an_object_is_a_difference_not_a_crash(
    run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _planned(run, tmp_path, monkeypatch, "v1")
    run("iac", "check", *post_verify(*QUIET), *STATE)
    record = load_record(tmp_path / "out" / "units" / "root")
    settling = [event for event in record.car.events if settles_a_postponed_check(event)]
    inputs = cited_inputs(record, {event.provenance.input_digest or "" for event in settling})
    first = settling[0].provenance.input_digest or ""
    broken = {**inputs, first: {**inputs[first], "resource": "not an object"}}
    assert [d.field for d in _settled_values_differences(record.car, settling, broken)] == ["input"]


def test_the_report_of_a_settled_record_tells_one_story(
    run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _planned(run, tmp_path, monkeypatch, "v1")
    run("iac", "check", *post_verify(*QUIET), *STATE)
    record = load_record(tmp_path / "out" / "units" / "root")
    report = build_report(
        record,
        verify_record(record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE),
        list_names=False,
    )
    assert (
        "1 check was postponed until after the deployment. "
        f"At post-verify: 1 {status_word('pass', in_sentence=True)}." in report.status
    )
    checked = next(section for section in report.sections if section.question == "What was checked?")
    rows = [row for block in checked.blocks if isinstance(block, Table) for row in block.rows]
    assert any(row[0] == "Post-verify" and row[1] == OWN_ID for row in rows)
    # The postponed check is no finding of the plan stage: its own section says it passed at post-verify.
    assert not any(isinstance(block, FindingList) and block.stage == "Plan" for block in checked.blocks)
    uncertain = next(section for section in report.sections if section.question == "What remains uncertain?")
    items = [item for block in uncertain.blocks if isinstance(block, Items) for item in block.items]
    assert not any("could not be decided" in item or "checked again at post-verify" in item for item in items)
    postponed = next(
        s for s in report.sections if s.question == "Which checks were postponed until after the deployment?"
    )
    (row,) = [row for block in postponed.blocks if isinstance(block, Table) for row in block.rows]
    (event,) = [e for e in record.car.events if e.evaluation.stage is Stage.POST_VERIFY and e.assertion.id == OWN_ID]
    assert (row[3], row[4]) == (status_word("pass"), event.provenance.input_digest)


# A check of a resource type that is in scope only because an assertion names it. No post-verify assertion does.
HELPER_CHECK = (
    OUTPUT_CHECK.replace("provider: local", "provider: terraform")
    .replace("resource_types: [local_file]", "resource_types: [terraform_data]")
    .replace("equal: manifest", "equal: config")
    .replace(OWN_ID, "ACME.IAC.RESOURCE.TERRAFORM.DATA.ID_SET")
)


# A check of another such type, which the plan stage decides.
OTHER_HELPER_CHECK = """\
apiVersion: iltero.com/v1
kind: TechnicalAssertion
metadata:
  id: ACME.IAC.RESOURCE.RANDOM.ID.IS_A_RANDOM_ID
  version: "1.0.0"
  title: The resource is a random id
spec:
  change_type: iac_change
  stage: plan
  target:
    kind: resource
    resources:
      - tool: terraform
        provider: random
        resource_types: [random_id]
  assert:
    path: resource.type
    equal: random_id
"""


def test_post_verify_settles_a_check_of_a_type_only_the_postponed_assertion_names(
    run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (after_apply,) = [
        item
        for item in json.loads((REFRESH / "verified.state.json").read_bytes())["values"]["root_module"]["resources"]
        if item["address"] == "terraform_data.config"
    ]
    project = git_project(tmp_path / "project")
    (project / "assertions" / "helper.yaml").write_text(
        HELPER_CHECK.format(expected=after_apply["values"]["id"]), encoding="utf-8"
    )
    (project / "assertions" / "other.yaml").write_text(OTHER_HELPER_CHECK, encoding="utf-8")
    monkeypatch.chdir(project)
    assert run("iac", "check", "--stage", "plan", "--plan", str(REFRESH / "verified.plan.json")) == ExitCode.OK
    assert len(_car(tmp_path).stages[Stage.PLAN].postponed_checks or []) == 1
    assert run("iac", "check", *POST_DEPLOY) in (ExitCode.OK, ExitCode.COVERAGE_GAP)
    assert run("iac", "check", *post_verify(*QUIET), *STATE) == ExitCode.OK
    (settled,) = [e for e in _car(tmp_path).events if settles_a_postponed_check(e)]
    assert settled.evaluation.status == "pass"
    # The settled check reads the plan with the scope it had when it was postponed.
    postponed = [
        e
        for e in _car(tmp_path).events
        if e.evaluation.stage is Stage.PLAN and e.assertion.id == settled.assertion.id and e.subject == settled.subject
    ]
    record = load_record(tmp_path / "out" / "units" / "root")
    digests = [event.provenance.input_digest or "" for event in (*postponed, settled)]
    (planned, settling) = (cited_inputs(record, set(digests))[digest]["plan"] for digest in digests)
    assert {entry["type"] for entry in settling["resources"]} >= {"terraform_data", "random_id"}
    assert settling == planned
    unit = tmp_path / "out" / "units" / "root"
    verified = verify_record(
        load_record(unit), signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    assert verified.problems == ()
    report = replay_record(
        unit,
        scratch_dir=tmp_path / "state",
        allow_scratch_in_working_tree=False,
        allow_different_evaluator=False,
        signing_keys_source=signing_keys_source(),
    )
    assert report.problems == () and report.differences == ()
