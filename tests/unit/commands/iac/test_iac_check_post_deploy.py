"""``iltero iac check --stage post_deploy`` without an evaluator.

These tests cover when post-deploy refuses to add to a record, and what it
leaves behind when it refuses. The verdicts themselves need the real
evaluator. They are in ``tests/smoke/iac/test_post_deploy.py``.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.assertions import APPLIED_PLAN_MATCHES_ID
from iltero_schemas.canonical import digest

from iltero import cli
from iltero.assurance.car.pack import build_record_package
from iltero.assurance.iac.adapters.terraform.state import load_state
from iltero.assurance.iac.run import notes as notes_module
from iltero.assurance.iac.run import plan_stage, post_deploy_stage
from iltero.core.exceptions import RecordNotSavedError
from iltero.core.exit_codes import ExitCode
from iltero.version import __version__
from tests.conftest import TERRAFORM_FIXTURES, git_project
from tests.plan_digests import tool_run_state

APPLY = TERRAFORM_FIXTURES / "apply"
# The fixture applies started on 2026-09-23 (UTC). A plan stage has to run before its apply starts.
BEFORE_THE_APPLY = "2026-09-22T00:00:00.000Z"
AFTER_THE_APPLY = "2026-09-24T00:00:00.000Z"
# A post-deploy assertion of the project's own, beside the built-in binding check.
PROJECT_CHECK = """\
apiVersion: iltero.com/v1
kind: TechnicalAssertion
metadata:
  id: ACME.IAC.DEPLOYMENT.CONTENT.SAME_PLAN
  version: "1.0.0"
  title: The applied plan is the evaluated one
spec:
  change_type: iac_change
  stage: post_deploy
  target:
    kind: deployment
  assert:
    path: deployment.plan.digest
    equal:
      path: plan.digest
"""
Run = Callable[..., tuple[int, str]]


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Run:
    """Run the real entry point with no evaluator. Errors become exit codes there."""
    project = git_project(tmp_path / "project", "ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED")
    monkeypatch.chdir(project)
    monkeypatch.setattr(plan_stage, "resolve_opa", lambda override: None)
    monkeypatch.setattr(post_deploy_stage, "resolve_opa", lambda override: None)
    monkeypatch.setattr(plan_stage, "now_rfc3339_milliseconds", lambda: BEFORE_THE_APPLY)

    def _run(*argv: str) -> tuple[int, str]:
        full = [
            "iltero",
            "--scratch-dir",
            str(tmp_path / "state"),
            "iac",
            "check",
            *argv,
            "--out",
            str(tmp_path / "out"),
        ]
        monkeypatch.setattr(sys, "argv", full)
        code = cli._run()
        captured = capsys.readouterr()
        return code, captured.out + captured.err

    return _run


def plan(name: str, *extra: str) -> tuple[str, ...]:
    return ("--stage", "plan", "--plan", str(APPLY / f"{name}.plan.json"), *extra)


def post_deploy(name: str, *extra: str, log: str | None = None, state: str | None = None) -> tuple[str, ...]:
    files = (
        "--apply-log",
        str(APPLY / f"{log or name}.apply.ndjson"),
        "--state",
        str(APPLY / f"{state or name}.state.json"),
    )
    return ("--stage", "post_deploy", "--plan", str(APPLY / f"{name}.plan.json"), *files, *extra)


def snapshot(out: Path) -> dict[str, bytes]:
    """Every file under ``out`` with its content, to show what changed."""
    return {str(path.relative_to(out)): path.read_bytes() for path in sorted(out.rglob("*")) if path.is_file()}


def unit_dir(tmp_path: Path) -> Path:
    return tmp_path / "out" / "units" / "root"


def record(tmp_path: Path) -> dict[str, Any]:
    document: dict[str, Any] = json.loads((unit_dir(tmp_path) / "car.json").read_bytes())
    return document


def notes(tmp_path: Path, prefix: str) -> list[dict[str, Any]]:
    folder = unit_dir(tmp_path) / "refused-attempts"
    return [json.loads(path.read_bytes()) for path in sorted(folder.glob(f"{prefix}-*.json"))]


# The record the stage writes.


def test_the_record_gets_its_post_deploy_stage_the_deployment_and_the_identities(run: Run, tmp_path: Path) -> None:
    run(*plan("create"))
    code, output = run(*post_deploy("create"))
    # No evaluator: the binding check is owed and not evaluated, so the stage has a coverage gap.
    assert code == ExitCode.COVERAGE_GAP, output
    car = record(tmp_path)
    assert list(car["stages"]) == ["plan", "post_deploy"]
    change = car["change"]
    assert change["deployment"]["plan"]["digest"] == change["plan"]["digest"]
    assert change["identity"]["sources"]["state"] == change["deployment"]["apply"]["state"]
    post = [e for e in car["events"] if e["evaluation"]["stage"] == "post_deploy"]
    assert [e["assertion"]["id"] for e in post] == ["ILT.IAC.DEPLOYMENT.CONTENT.APPLIED_PLAN_MATCHES"]
    assert post[0]["provenance"]["checked_content"]["digest"] == change["plan"]["digest"]
    collectors = {ref["collector"]["tool"] for ref in car["evidence_refs"]}
    assert {"terraform_plan", "terraform_apply"} <= collectors
    unit = json.loads((unit_dir(tmp_path) / "unit.json").read_bytes())
    assert unit["stages"] == ["plan", "post_deploy"]


def test_each_stage_s_index_and_events_have_their_own_names_in_the_evidence_list(run: Run, tmp_path: Path) -> None:
    run(*plan("create"))
    run(*post_deploy("create"))
    names = {ref["ref_id"] for ref in record(tmp_path)["evidence_refs"]}
    expected = {"plan/events.json", "plan/compiled.json", "post_deploy/events.json", "post_deploy/compiled.json"}
    assert expected <= names


def test_the_project_s_own_post_deploy_assertions_run_beside_the_binding_check(run: Run, tmp_path: Path) -> None:
    run(*plan("create"))
    checks = tmp_path / "post-deploy-checks"
    checks.mkdir()
    (checks / "ACME.IAC.DEPLOYMENT.CONTENT.SAME_PLAN.yaml").write_text(PROJECT_CHECK, encoding="utf-8")
    run(*post_deploy("create", "--assertions", str(checks)))
    events = record(tmp_path)["events"]
    post = sorted(e["assertion"]["id"] for e in events if e["evaluation"]["stage"] == "post_deploy")
    assert post == ["ACME.IAC.DEPLOYMENT.CONTENT.SAME_PLAN", APPLIED_PLAN_MATCHES_ID]


def test_the_state_itself_is_never_kept(run: Run, tmp_path: Path) -> None:
    run(*plan("create"))
    run(*post_deploy("create"))
    state = (APPLY / "create.state.json").read_bytes()
    assert all(content != state for content in snapshot(tmp_path / "out").values())


@pytest.mark.parametrize(
    ("name", "deposed", "destroyed"),
    [("deposed-cleared", ["bb9fd791"], 1), ("deposed-left", [], 0), ("deposed-lone", ["49d4dc32"], 1)],
    ids=["the old copy deleted", "the old copy set aside", "the old copy deleted alone"],
)
def test_the_record_counts_the_old_copies_the_apply_destroyed(
    run: Run, tmp_path: Path, name: str, deposed: list[str], destroyed: int
) -> None:
    run(*plan(name))
    code, output = run(*post_deploy(name))
    assert code == ExitCode.COVERAGE_GAP, output
    car = record(tmp_path)
    assert [entry["key"] for entry in car["change"]["deployment"]["apply"]["tool_data"]["deposed"]] == deposed
    assert car["change"]["identity"]["tool_data"]["deposed_deleted"] == destroyed
    # The new object's id is in the apply log and the state, never in the plan: nothing kept names it.
    kept = snapshot(tmp_path / "out")
    assert not any(b"5c5ce482-a125-773b-23cb-c342609e6ee8" in content for content in kept.values())


# Refusals that change nothing.


def test_a_second_post_deploy_run_is_refused_and_changes_nothing(run: Run, tmp_path: Path) -> None:
    run(*plan("create"))
    run(*post_deploy("create"))
    before = snapshot(tmp_path / "out")
    code, output = run(*post_deploy("create"))
    assert code == ExitCode.INVALID_INPUT and "already has its post-deploy stage" in output
    assert snapshot(tmp_path / "out") == before


def test_a_plan_run_over_a_record_with_later_stages_is_refused_and_changes_nothing(run: Run, tmp_path: Path) -> None:
    run(*plan("create"))
    run(*post_deploy("create"))
    before = snapshot(tmp_path / "out")
    code, output = run(*plan("create"))
    assert code == ExitCode.INVALID_INPUT and "already has its post-deploy stage" in output
    assert snapshot(tmp_path / "out") == before


def test_a_record_that_no_longer_verifies_is_not_extended(run: Run, tmp_path: Path) -> None:
    run(*plan("create"))
    events = unit_dir(tmp_path) / "plan" / "events.json"
    events.write_bytes(events.read_bytes() + b" ")
    before = snapshot(tmp_path / "out")
    code, output = run(*post_deploy("create"))
    assert code == ExitCode.INTEGRITY_FAILED and "does not verify" in output
    assert snapshot(tmp_path / "out") == before


def test_a_run_record_that_names_another_run_is_refused(run: Run, tmp_path: Path) -> None:
    run(*plan("create"))
    run_file = tmp_path / "out" / "run.json"
    document = json.loads(run_file.read_bytes())
    document["run"]["id"] = "11111111-2222-4333-8444-5555666677ab"
    run_file.write_text(json.dumps(document), encoding="utf-8")
    code, output = run(*post_deploy("create"))
    assert code == ExitCode.INTEGRITY_FAILED and "names a different run" in output


def test_a_record_being_written_by_another_run_is_left_alone(run: Run, tmp_path: Path) -> None:
    run(*plan("create"))
    (unit_dir(tmp_path) / "car.json.lock").write_bytes(b"")
    before = snapshot(tmp_path / "out")
    code, output = run(*post_deploy("create"))
    assert code == ExitCode.RECORD_NOT_SAVED and "being written by another run" in output
    assert snapshot(tmp_path / "out") == before


@pytest.mark.parametrize(
    ("at_plan", "at_post_deploy", "expected"),
    [
        ((), ("--saved-plan", str(APPLY / "create.plan.json")), "The plan stage was not given --saved-plan"),
        (("--saved-plan", str(APPLY / "create.plan.json")), (), "The plan stage was given --saved-plan"),
    ],
    ids=["a binary at post-deploy only", "a binary at the plan stage only"],
)
def test_the_saved_plan_file_is_given_at_both_stages_or_at_neither(
    run: Run, at_plan: tuple[str, ...], at_post_deploy: tuple[str, ...], expected: str
) -> None:
    run(*plan("create", *at_plan))
    code, output = run(*post_deploy("create", *at_post_deploy))
    assert code == ExitCode.INVALID_INPUT and expected in " ".join(output.split())


def test_the_record_names_the_saved_plan_file_by_its_name_only(run: Run, tmp_path: Path) -> None:
    run(*plan("create", "--saved-plan", str(APPLY / "create.plan.json")))
    named = json.loads((unit_dir(tmp_path) / "car.json").read_bytes())["change"]["plan"]
    assert (named["artifact_digest_source"], named["artifact_file_name"]) == ("saved_plan", "create.plan.json")


def test_a_saved_plan_file_whose_name_a_record_cannot_hold_is_refused(run: Run, tmp_path: Path) -> None:
    saved = tmp_path / "plan\u22151.bin"
    saved.write_bytes((APPLY / "create.plan.json").read_bytes())
    code, output = run(*plan("create", "--saved-plan", str(saved)))
    assert code == ExitCode.USAGE_ERROR and "A record cannot name this file" in output
    assert not (tmp_path / "out").exists()


def test_a_plan_file_whose_name_a_record_cannot_hold_is_refused_before_any_work(run: Run, tmp_path: Path) -> None:
    given = tmp_path / "plan\u200b.json"
    given.write_bytes((APPLY / "create.plan.json").read_bytes())
    code, output = run("--stage", "plan", "--plan", str(given))
    assert code == ExitCode.USAGE_ERROR and "--plan" in output and "A record cannot name this file" in output
    assert not (tmp_path / "out").exists()


def test_an_apply_log_whose_name_a_record_cannot_hold_is_refused_before_any_work(run: Run, tmp_path: Path) -> None:
    run(*plan("create"))
    before = snapshot(tmp_path / "out")
    log = tmp_path / "apply\u2215log.ndjson"
    log.write_bytes((APPLY / "create.apply.ndjson").read_bytes())
    code, output = run(*post_deploy("create", log=None)[:-4], "--apply-log", str(log), *post_deploy("create")[-2:])
    assert code == ExitCode.USAGE_ERROR and "--apply-log" in output and "A record cannot name this file" in output
    assert snapshot(tmp_path / "out") == before


def test_another_environment_than_the_record_names_is_refused(run: Run) -> None:
    run(*plan("create"))
    code, output = run(*post_deploy("create", "--environment", "staging"))
    assert code == ExitCode.INVALID_INPUT and "This record is for environment 'production'" in output


def test_a_changed_redaction_policy_is_refused(run: Run, tmp_path: Path) -> None:
    run(*plan("create"))
    config = tmp_path / "project" / ".iltero" / "config.yml"
    config.write_text(config.read_text().replace("additional_paths: []", "additional_paths: [input]"), encoding="utf-8")
    code, output = run(*post_deploy("create"))
    assert code == ExitCode.INVALID_INPUT and "redaction policy changed" in output


def test_an_attempt_under_another_redaction_policy_leaves_no_note_for_the_record(run: Run, tmp_path: Path) -> None:
    """The policy is checked before the files are compared, so no note masked under another policy names the run."""
    run(*plan("create"))
    config = tmp_path / "project" / ".iltero" / "config.yml"
    config.write_text(config.read_text().replace("additional_paths: []", "additional_paths: [input]"), encoding="utf-8")
    code, output = run(*post_deploy("create", log="change"))
    assert code == ExitCode.INVALID_INPUT and "redaction policy changed" in output
    assert not notes(tmp_path, "post-deploy-refused")


# Refusals that leave a note.


def test_without_a_plan_stage_record_the_apply_is_unbound(run: Run, tmp_path: Path) -> None:
    code, output = run(*post_deploy("create"))
    assert code == ExitCode.SOURCE_NOT_IDENTIFIED, output
    assert not (unit_dir(tmp_path) / "car.json").exists()
    (note,) = notes(tmp_path, "unbound-apply")
    assert note["check"] == {"id": "plan_unbound", "message": "no plan-stage record for this unit"}
    assert note["binding"] == {
        "assertion": "ILT.IAC.DEPLOYMENT.CONTENT.APPLIED_PLAN_MATCHES",
        "status": "fail",
        "status_reason": "plan_unbound",
    }
    assert note["record"] is None and note["executor"] and note["apply_timing"]
    assert set(note["inputs"]) == {"applied_plan", "apply_log", "state"}


def test_without_a_record_files_of_different_applies_are_refused_not_unbound(run: Run, tmp_path: Path) -> None:
    code, _ = run(*post_deploy("create", log="change"))
    assert code == ExitCode.INVALID_INPUT
    assert [note["check"]["id"] for note in notes(tmp_path, "post-deploy-refused")] == ["files_disagree"]
    assert notes(tmp_path, "unbound-apply") == []


def test_files_of_different_applies_are_refused_with_a_note_and_the_record_is_unchanged(
    run: Run, tmp_path: Path
) -> None:
    run(*plan("create"))
    car = (unit_dir(tmp_path) / "car.json").read_bytes()
    code, output = run(*post_deploy("create", log="change"))
    assert code == ExitCode.INVALID_INPUT, output
    assert (unit_dir(tmp_path) / "car.json").read_bytes() == car
    (note,) = notes(tmp_path, "post-deploy-refused")
    assert note["check"]["id"] == "files_disagree"
    assert note["inputs"]["apply_log"]["name"] == "change.apply.ndjson"
    assert note["record"]["run_id"] == json.loads(car)["run"]["id"]
    said = " ".join(output.split())
    assert "The CLI added nothing to the record. The refusal note is " in said
    # The advice is for the person at the console. The note keeps the finding only.
    advice = "Check that the plan, the log and the state are from one apply."
    assert advice in said and "find out what else changed the resources." in said
    assert advice not in note["check"]["message"]


def test_every_refused_attempt_keeps_its_own_note(run: Run, tmp_path: Path) -> None:
    run(*plan("create"))
    run(*post_deploy("create", log="change"))
    run(*post_deploy("create", state="change"))
    kept = notes(tmp_path, "post-deploy-refused")
    assert len(kept) == 2
    assert all(note["written_by"] == {"tool": "iltero", "version": __version__} for note in kept)


def test_a_later_successful_run_lists_the_earlier_notes_as_evidence(run: Run, tmp_path: Path) -> None:
    run(*plan("create"))
    run(*post_deploy("create", log="change"))
    run(*post_deploy("create"))
    car = record(tmp_path)
    notes_kept = [
        ref for ref in car["evidence_refs"] if ref["ref_id"].startswith("refused-attempts/post-deploy-refused-")
    ]
    assert notes_kept
    # A note's text is masked under the record's redaction policy, so its line names that policy.
    assert all(ref["redaction_policy"] == car["stages"]["plan"]["redaction"]["policy"] for ref in notes_kept)


def test_only_this_record_s_own_refusal_notes_become_evidence(run: Run, tmp_path: Path) -> None:
    """An unbound-apply note from before the record, and a file the CLI did not write, are left out."""
    run(*post_deploy("create"))  # no record yet: an unbound-apply note
    run(*plan("create"))
    run(*post_deploy("create", log="change"))  # refused: a note that names this record's run
    stray = unit_dir(tmp_path) / "refused-attempts" / "post-deploy-refused-sha256-0000.json"
    stray.write_text('{"apiVersion": "iltero.com/v1", "kind": "PostDeployRefusal"}', encoding="utf-8")
    run(*post_deploy("create"))
    names = [
        ref["ref_id"] for ref in record(tmp_path)["evidence_refs"] if ref["ref_id"].startswith("refused-attempts/")
    ]
    assert len(names) == 1 and names[0].startswith("refused-attempts/post-deploy-refused-sha256-")
    assert names[0] != f"refused-attempts/{stray.name}"


def test_a_note_that_cannot_be_written_does_not_change_the_answer(
    run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def cannot_write(path: Path, data: bytes, *, mode: int) -> None:
        raise RecordNotSavedError(f"cannot write {path.name}")

    monkeypatch.setattr(notes_module, "create_new", cannot_write)
    run(*plan("create"))
    code, output = run(*post_deploy("create", log="change"))
    assert code == ExitCode.INVALID_INPUT and "The CLI could not write the refusal note: cannot write" in output
    assert "Check that the plan, the log and the state are from one apply." in " ".join(output.split())


def test_a_plan_stage_that_ran_after_the_apply_started_could_not_stop_it(
    run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(plan_stage, "now_rfc3339_milliseconds", lambda: AFTER_THE_APPLY)
    run(*plan("create"))
    car = (unit_dir(tmp_path) / "car.json").read_bytes()
    code, output = run(*post_deploy("create"))
    assert code == ExitCode.INVALID_INPUT and "could not have stopped the apply" in output
    assert f"ran at {AFTER_THE_APPLY}" in output
    assert (unit_dir(tmp_path) / "car.json").read_bytes() == car
    assert [note["check"]["id"] for note in notes(tmp_path, "post-deploy-refused")] == ["plan_after_apply"]


# Options.


@pytest.mark.parametrize("extra", [("--advisory",)], ids=["--advisory"])
def test_a_plan_stage_option_is_refused_at_post_deploy(run: Run, extra: tuple[str, ...]) -> None:
    code, output = run(*post_deploy("create", *extra))
    assert code == ExitCode.USAGE_ERROR and "The post-deploy stage does not accept" in output


def test_post_deploy_needs_the_apply_log(run: Run) -> None:
    code, output = run("--stage", "post_deploy", "--plan", str(APPLY / "create.plan.json"))
    assert code == ExitCode.USAGE_ERROR and "The post-deploy stage requires --apply-log." in output


@pytest.mark.parametrize(
    "extra",
    [("--apply-log", str(APPLY / "create.apply.ndjson")), ("--state", str(APPLY / "create.state.json"))],
    ids=["--apply-log", "--state"],
)
def test_the_post_deploy_files_are_refused_at_the_plan_stage(run: Run, extra: tuple[str, ...]) -> None:
    code, output = run(*plan("create", *extra))
    assert code == ExitCode.USAGE_ERROR and "The plan stage does not accept" in output


def _values_only_in_the_state(name: str) -> set[str]:
    """Every value of the state after the apply that neither the applied plan nor the apply log carries."""
    elsewhere = (APPLY / f"{name}.plan.json").read_text() + (APPLY / f"{name}.apply.ndjson").read_text()
    found: set[str] = set()

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            for item in value.values():
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)
        elif isinstance(value, str) and len(value) >= 8 and value not in elsewhere:
            found.add(value)

    state = json.loads((APPLY / f"{name}.state.json").read_bytes())
    for resource in state["values"]["root_module"]["resources"]:
        walk(resource["values"])
    return found


def test_no_value_only_the_state_holds_reaches_the_record_or_its_bundle(run: Run, tmp_path: Path) -> None:
    """The state holds secrets (a generated password, its hash) that the plan and the log never show."""
    secrets = _values_only_in_the_state("create")
    assert secrets  # the fixture has some, or this test proves nothing
    run(*plan("create"))
    run(*post_deploy("create"))
    build_record_package(tmp_path / "out", "root", partial=True)
    written = b"".join(snapshot(tmp_path / "out").values()).decode("utf-8", "replace")
    assert [secret for secret in secrets if secret in written] == []


def _plain_digests(*names: str) -> list[bytes]:
    return [digest((APPLY / name).read_bytes()).encode() for name in names]


def test_a_run_of_the_cli_s_own_names_no_digest_of_a_given_file_it_keeps_redacted_or_never_keeps(
    run: Run, tmp_path: Path
) -> None:
    """The apply log and every file the record keeps redacted are named by no digest. The state is named by the digest
    of the state as the record's redaction policy leaves it. No file under --out holds the plain digest of their
    bytes, because the record keeps them only redacted or not at all."""
    run(*plan("create"))
    assert run(*post_deploy("create"))[0] == ExitCode.COVERAGE_GAP
    car = record(tmp_path)
    apply = car["change"]["deployment"]["apply"]
    named = [apply["source"]["digest"]]
    named += [ref["source"]["digest"] for ref in car["evidence_refs"] if ref["redaction_policy"] and ref["source"]]
    assert named and all(value is None for value in named), named
    expected = tool_run_state(load_state(APPLY / "create.state.json")).digest
    states = [apply["state"], car["change"]["identity"]["sources"]["state"]]
    assert all((s["digest"], s["digest_version"]) == (expected.value, expected.version) for s in states), states
    written = b"".join(path.read_bytes() for path in (tmp_path / "out").rglob("*") if path.is_file())
    assert not [
        p for p in _plain_digests("create.plan.json", "create.apply.ndjson", "create.state.json") if p in written
    ]
