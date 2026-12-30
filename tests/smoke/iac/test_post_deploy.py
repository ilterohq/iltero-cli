"""``iltero iac check --stage post_deploy`` end to end, with the real pinned evaluator.

The plan stage runs first, then the post-deploy stage on a real apply. The
binding check passes when the checked plan was applied, and fails when
another plan was. Either way the extended record still verifies.
"""

from __future__ import annotations

import dataclasses
import json
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from iltero_schemas.assertions import APPLIED_PLAN_MATCHES_ID
from iltero_schemas.models.common.assertion import Stage

from iltero import cli
from iltero.assurance.bundle.build import EvaluatorBundle
from iltero.assurance.car import replay as replay_module
from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.rederive import rederive
from iltero.assurance.car.session import replay_record
from iltero.assurance.car.verified import VerifyReport, verify_record
from iltero.assurance.iac.car.binding import BINDING_OTHER, BINDING_SAME_KEPT_VALUES, binding_problems
from iltero.assurance.iac.run import plan_stage
from iltero.core.exit_codes import ExitCode
from tests.conftest import TERRAFORM_FIXTURES, git_project
from tests.signing_keys_helper import signing_keys_source
from tests.smoke.conftest import OVERRIDE, requires_opa

pytestmark = requires_opa
APPLY = TERRAFORM_FIXTURES / "apply"
# The fixture applies ran on 2026-09-22. A plan stage has to be observed before its apply started.
BEFORE_THE_APPLY = "2026-09-22T00:00:00.000Z"
Run = Callable[..., int]


def _verify(target: Path) -> VerifyReport:
    return verify_record(
        load_record(target), signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Run:
    project = git_project(tmp_path / "project", "ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED")
    monkeypatch.chdir(project)
    monkeypatch.setattr(plan_stage, "now_rfc3339_milliseconds", lambda: BEFORE_THE_APPLY)
    if OVERRIDE:  # the root fixtures clear it; the command reads it as a setting
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)

    def _run(*argv: str) -> int:
        monkeypatch.setattr(sys, "argv", ["iltero", "--scratch-dir", str(tmp_path / "state"), *argv])
        code = cli._run()
        capsys.readouterr()
        return code

    return _run


def _stages(run: Run, out: Path, evaluated: str, applied: str) -> int:
    run("iac", "check", "--stage", "plan", "--plan", str(APPLY / f"{evaluated}.plan.json"), "--out", str(out))
    files = ("--apply-log", str(APPLY / f"{applied}.apply.ndjson"), "--state", str(APPLY / f"{applied}.state.json"))
    plan = ("--plan", str(APPLY / f"{applied}.plan.json"))
    return run("iac", "check", "--stage", "post_deploy", *plan, *files, "--out", str(out))


def _binding_event(out: Path) -> dict[str, object]:
    car = json.loads((out / "units" / "root" / "car.json").read_bytes())
    (event,) = [e for e in car["events"] if e["evaluation"]["stage"] == "post_deploy"]
    evaluation: dict[str, object] = event["evaluation"]
    return evaluation


@pytest.mark.parametrize("name", ["create", "change", "errored", "deposed-cleared", "deposed-left", "deposed-lone"])
def test_the_evaluated_plan_applied_passes_the_binding_check(run: Run, tmp_path: Path, name: str) -> None:
    out = tmp_path / "out"
    assert _stages(run, out, name, name) == ExitCode.OK
    assert _binding_event(out)["status"] == "pass"
    assert run("record", "verify", str(out / "units" / "root")) == ExitCode.OK


def test_another_plan_applied_fails_the_binding_check(run: Run, tmp_path: Path) -> None:
    out = tmp_path / "out"
    assert _stages(run, out, "create", "change") == ExitCode.ASSERTION_FAILED
    event = _binding_event(out)
    assert (event["status"], event["status_reason"]) == ("fail", None)
    assert run("record", "verify", str(out / "units" / "root")) == ExitCode.OK


def test_a_record_with_both_stages_bundles_and_the_bundle_verifies(run: Run, tmp_path: Path) -> None:
    """Each stage keeps its own assertion index in the bundle, so neither replaces the other."""
    out = tmp_path / "out"
    _stages(run, out, "create", "create")
    assert run("record", "build", "--out", str(out), "--allow-missing-stages") == ExitCode.OK
    (bundle,) = (out / "units" / "root").glob("car-*")
    assert (bundle / "assertions" / "plan" / "compiled.json").is_file()
    assert (bundle / "assertions" / "post_deploy" / "compiled.json").is_file()
    assert run("record", "verify", str(bundle)) == ExitCode.OK


@pytest.mark.parametrize(
    ("applied", "binding", "match"),
    [
        ("create", BINDING_SAME_KEPT_VALUES, ("claimed_by_record", "redacted_plan_only")),
        ("change", BINDING_OTHER, ("failed", "plan_digests_compared")),
    ],
    ids=["the checked plan applied", "another plan applied"],
)
def test_a_record_with_both_stages_replays_and_verify_says_what_the_binding_check_found(
    run: Run, tmp_path: Path, applied: str, binding: str, match: tuple[str, str]
) -> None:
    """A local run with no saved plan file compares the redacted plans, and says so when they match."""
    out = tmp_path / "out"
    _stages(run, out, "create", applied)
    unit = out / "units" / "root"
    record = load_record(unit)
    verified = verify_record(
        record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    claims = {claim.key: claim.value for claim in verified.claims}
    assert claims["plan_binding"] == binding
    result = verified.verification.properties.plan_apply_match
    assert (result.state, result.reason) == match
    report = replay_record(
        unit,
        scratch_dir=tmp_path / "state",
        allow_scratch_in_working_tree=False,
        allow_different_evaluator=False,
        signing_keys_source=signing_keys_source(),
    )
    assert report.problems == () and report.differences == ()
    assert report.replayed >= 1  # at least the binding check ran again and came out the same


def test_a_tool_run_s_applied_plan_that_differs_only_in_a_hidden_value_binds_as_the_same_plan(
    run: Run, tmp_path: Path
) -> None:
    """In a local run, a plan is named by the digest of its redacted copy. A value the tool marks sensitive
    is hidden in both copies, so it takes no part in the comparison, and verify says only kept values were compared."""
    out = tmp_path / "out"
    evaluated, applied = tmp_path / "evaluated.plan.json", tmp_path / "applied.plan.json"
    for path, value in ((evaluated, "a-hidden-value"), (applied, "another-hidden-value")):
        document = json.loads((APPLY / "create.plan.json").read_bytes())
        (manifest,) = [entry for entry in document["resource_changes"] if entry["address"] == "local_file.manifest"]
        assert manifest["change"]["after_sensitive"] == {"sensitive_content": True}
        manifest["change"]["after"]["sensitive_content"] = value
        path.write_text(json.dumps(document), encoding="utf-8")
    run("iac", "check", "--stage", "plan", "--plan", str(evaluated), "--out", str(out))
    files = ("--apply-log", str(APPLY / "create.apply.ndjson"), "--state", str(APPLY / "create.state.json"))
    code = run("iac", "check", "--stage", "post_deploy", "--plan", str(applied), *files, "--out", str(out))
    assert _binding_event(out)["status"] == "pass"
    assert code == ExitCode.OK
    record = load_record(out / "units" / "root")
    verified = verify_record(
        record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    assert verified.problems == ()
    assert {claim.key: claim.value for claim in verified.claims}["plan_binding"] == BINDING_SAME_KEPT_VALUES
    match = verified.verification.properties.plan_apply_match
    assert (match.state, match.reason) == ("claimed_by_record", "redacted_plan_only")


def test_every_stage_s_bundle_is_checked_before_any_check_runs(
    run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A later stage whose programs do not pack to its recorded bundle stops the replay before anything runs."""
    out = tmp_path / "out"
    _stages(run, out, "create", "create")
    record = load_record(out / "units" / "root")
    rules = rederive(record, lambda path: ("unused",))

    def packed(modules: object, binary: object, *, work_dir: Path, base: Path) -> EvaluatorBundle:
        stage = record.car.stages[Stage(work_dir.name)]
        assert stage.execution.bundle is not None
        digest = stage.execution.bundle.tarball_digest if stage.stage is Stage.PLAN else "sha256:" + "d" * 64
        return EvaluatorBundle(tmp_path / "unused.tar.gz", digest, "", "local_bundle", None, None, None)

    monkeypatch.setattr(replay_module, "build_bundle_of", packed)
    found = replay_module._bundles(record, rules, None, {}, work_dir=tmp_path / "bundle", base=tmp_path, compare=True)
    assert not isinstance(found, dict) and found.where == "stages.post_deploy.bundle"


def test_a_check_filed_under_a_stage_whose_rules_do_not_include_it_is_the_record_s_fault(
    run: Run, tmp_path: Path
) -> None:
    """Such a check is never sent to the evaluator, and is not blamed on this machine."""
    out = tmp_path / "out"
    _stages(run, out, "create", "create")
    record = load_record(out / "units" / "root")
    rules = rederive(record, lambda path: ("unused",))
    moved = dataclasses.replace(rules, stages={**rules.stages, Stage.POST_DEPLOY: ()})

    class NeverCalled:
        def evaluate(self, *args: object) -> object:
            raise AssertionError("a check outside its stage's rules must not run")

        def configured_limits(self) -> dict[str, object]:
            return {}

    bundle = EvaluatorBundle(tmp_path / "unused.tar.gz", "", "", "local_bundle", None, None, None)
    _, problems, replayed = replay_module._replay_events(record, Stage.POST_DEPLOY, moved, bundle, NeverCalled())
    assert replayed == 0 and [problem.where for problem in problems] == [APPLIED_PLAN_MATCHES_ID]
    assert "that stage's assertions do not include it" in problems[0].message


def test_a_binding_pass_the_plan_digests_contradict_fails_verification(run: Run, tmp_path: Path) -> None:
    """Another plan was applied; a record edited to say the binding check passed does not verify."""
    out = tmp_path / "out"
    _stages(run, out, "create", "change")
    car = load_record(out / "units" / "root").car
    events = [
        e.model_copy(update={"evaluation": e.evaluation.model_copy(update={"status": "pass", "status_reason": None})})
        if e.assertion.id == APPLIED_PLAN_MATCHES_ID
        else e
        for e in car.events
    ]
    problems = binding_problems(car.model_copy(update={"events": events}))
    assert problems == [
        (APPLIED_PLAN_MATCHES_ID, "the check says pass, but the record's own plan digests say otherwise")
    ]
    assert binding_problems(car) == []


def test_a_stage_with_checks_to_re_run_and_no_rule_is_refused(run: Run, tmp_path: Path) -> None:
    out = tmp_path / "out"
    _stages(run, out, "create", "create")
    record = load_record(out / "units" / "root")
    rules = rederive(record, lambda path: ("unused",))
    emptied = dataclasses.replace(rules, stages={**rules.stages, Stage.POST_DEPLOY: ()})
    found = replay_module._bundles(record, emptied, None, {}, work_dir=tmp_path / "bundle", base=tmp_path, compare=True)
    assert not isinstance(found, dict) and found.where == "stages.post_deploy.bundle"
    assert "lists no assertion" in found.message


def test_an_evaluated_plan_edited_before_it_was_applied_fails_the_binding_check(run: Run, tmp_path: Path) -> None:
    """One value changed after the plan stage: the files still agree with each other, and the check fails."""
    tampered = tmp_path / "tampered.plan.json"
    plan = json.loads((APPLY / "create.plan.json").read_bytes())
    for change in plan["resource_changes"]:
        if change["address"] == "local_file.manifest":
            change["change"]["after"]["file_permission"] = "0600"
    tampered.write_text(json.dumps(plan), encoding="utf-8")
    out = tmp_path / "out"
    run("iac", "check", "--stage", "plan", "--plan", str(APPLY / "create.plan.json"), "--out", str(out))
    files = ("--apply-log", str(APPLY / "create.apply.ndjson"), "--state", str(APPLY / "create.state.json"))
    code = run("iac", "check", "--stage", "post_deploy", "--plan", str(tampered), *files, "--out", str(out))
    assert code == ExitCode.ASSERTION_FAILED
    event = _binding_event(out)
    assert (event["status"], event["status_reason"]) == ("fail", None)


def test_a_different_saved_plan_file_applied_fails_the_binding_check(run: Run, tmp_path: Path) -> None:
    """The plan is the same, but the saved plan file given after the apply is not the one the plan stage hashed."""
    out = tmp_path / "out"
    evaluated, applied = tmp_path / "evaluated.bin", tmp_path / "applied.bin"
    evaluated.write_bytes(b"the saved plan file the plan stage was given")
    applied.write_bytes(b"another saved plan file")
    plan = ("--plan", str(APPLY / "create.plan.json"))
    code = run("iac", "check", "--stage", "plan", *plan, "--saved-plan", str(evaluated), "--out", str(out))
    assert code == ExitCode.OK
    files = ("--apply-log", str(APPLY / "create.apply.ndjson"), "--state", str(APPLY / "create.state.json"))
    code = run("iac", "check", "--stage", "post_deploy", *plan, "--saved-plan", str(applied), *files, "--out", str(out))
    assert code == ExitCode.ASSERTION_FAILED
    assert _binding_event(out)["status"] == "fail"
