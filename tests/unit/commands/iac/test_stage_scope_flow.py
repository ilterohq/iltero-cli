"""A project that declares its stages, from ``iac check`` to ``record verify`` and ``record build``, no evaluator."""

from __future__ import annotations

import dataclasses
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.display import DISPLAY_WORDS
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import OutOfScope
from iltero_schemas.vectors import kept_files_of

from iltero import cli
from iltero.assurance.car import verify as verify_module
from iltero.assurance.car.attribution import NO_CI_JOB
from iltero.assurance.car.commit_review import COMMIT_REVIEW_OUT_OF_SCOPE
from iltero.assurance.car.completeness import AUTHORIZATION_OUT_OF_SCOPE
from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.report.words import LEFT_OUT_BECAUSE
from iltero.assurance.car.verified import verify_record
from iltero.assurance.iac.run import plan_stage, post_deploy_stage
from iltero.assurance.run import attribution, stage
from iltero.core.exit_codes import ExitCode
from tests.conftest import TERRAFORM_FIXTURES, git_project, own, own_copy
from tests.signing_keys_helper import signing_keys_source
from tests.written_vectors import assert_reproduced, named_contract, sample_record

APPLY = TERRAFORM_FIXTURES / "apply"
# The fixture applies started on 2026-09-23 (UTC). A plan stage has to run before its apply starts.
BEFORE_THE_APPLY = "2026-09-22T00:00:00.000Z"
# When the post-deploy stage of the contract's sample record below was checked.
WHEN_THE_SAMPLE_DEPLOYMENT_WAS_CHECKED = "2026-11-20T02:34:47.039Z"
# The platform that sample record was written on. With no evaluator, each stage says it has none for that platform.
WHERE_THE_SAMPLE_WAS_WRITTEN = "darwin-aarch64"
Run = Callable[..., tuple[int, str]]
# A project whose pipeline does not read the resources back after the apply: the one stage a project can leave out.
NO_READING = "post_verify"

# Why a run the CLI opened leaves the pre-deploy stage out, in words.
NEEDS_THE_SERVER = LEFT_OUT_BECAUSE["needs_the_server"]


@pytest.fixture
def project(tmp_path: Path) -> Path:
    return git_project(tmp_path / "project", "ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED")


def leave_out(project: Path, stages: str) -> None:
    """Rewrite the project's configuration to leave ``stages`` out of its records' scope."""
    config = project / ".iltero" / "config.yml"
    text = config.read_text(encoding="utf-8").replace(
        "stages: {out_of_scope: []}", f"stages: {{out_of_scope: [{stages}]}}"
    )
    config.write_text(text, encoding="utf-8")


@pytest.fixture
def run(project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Run:
    monkeypatch.chdir(project)
    monkeypatch.setattr(plan_stage, "resolve_opa", lambda override: None)
    monkeypatch.setattr(post_deploy_stage, "resolve_opa", lambda override: None)
    monkeypatch.setattr(plan_stage, "now_rfc3339_milliseconds", lambda: BEFORE_THE_APPLY)

    def _run(*argv: str) -> tuple[int, str]:
        monkeypatch.setattr(sys, "argv", ["iltero", "--scratch-dir", str(tmp_path / "state"), *argv])
        code = cli._run()
        captured = capsys.readouterr()
        return code, captured.out + captured.err

    return _run


def both_stages(run: Run, out: Path) -> tuple[int, int]:
    plan, _ = run("iac", "check", "--stage", "plan", "--plan", str(APPLY / "create.plan.json"), "--out", str(out))
    files = ("--apply-log", str(APPLY / "create.apply.ndjson"), "--state", str(APPLY / "create.state.json"))
    post, _ = run(
        "iac", "check", "--stage", "post_deploy", "--plan", str(APPLY / "create.plan.json"), *files, "--out", str(out)
    )
    return plan, post


def claims(out: Path) -> dict[str, str]:
    return {
        claim.key: claim.value
        for claim in verify_record(
            load_record(out / "units" / "root"),
            signing_keys_source(),
            None,
            cited_files_hold=True,
            compare_with=NO_RECORDS_TO_COMPARE,
        ).claims
    }


def record(out: Path) -> dict[str, Any]:
    document: dict[str, Any] = json.loads((out / "units" / "root" / "car.json").read_bytes())
    return document


def test_a_project_that_reads_nothing_back_gets_a_complete_record(run: Run, project: Path, tmp_path: Path) -> None:
    leave_out(project, NO_READING)
    out = tmp_path / "out"
    both_stages(run, out)
    car = record(out)
    assert car["all_expected_stages_reported"] is True and car["expected_stages"] == ["plan", "post_deploy"]
    # A run the CLI opened leaves the pre-deploy stage out because only the server supplies what it reads.
    (left_out, no_reading) = car["out_of_scope"]
    assert left_out == {"stage": "pre_deploy", "reason": "needs_the_server", "declared_in": None}
    assert (no_reading["stage"], no_reading["reason"]) == ("post_verify", "project_config")
    assert no_reading["declared_in"]["path"] == ".iltero/config.yml"
    said = claims(out)
    assert said["completeness"].startswith("ALL STAGES REPORTED — every stage in scope ran")
    assert said["scope"].startswith(
        f"in scope: plan, post_deploy; pre_deploy left out: {NEEDS_THE_SERVER}; "
        "post_verify left out by the project (.iltero/config.yml"
    )
    assert said["authorization"] == AUTHORIZATION_OUT_OF_SCOPE.format(why=NEEDS_THE_SERVER)
    assert said["commit_review"] == COMMIT_REVIEW_OUT_OF_SCOPE.format(why=NEEDS_THE_SERVER)
    code, output = run("record", "build", "--out", str(out))
    assert code == ExitCode.OK, output


def test_a_run_the_cli_opened_leaves_the_approval_gate_out_and_keeps_the_reading_pending(
    run: Run, tmp_path: Path
) -> None:
    out = tmp_path / "out"
    both_stages(run, out)
    car = record(out)
    assert car["all_expected_stages_reported"] is False
    assert car["expected_stages"] == ["plan", "post_deploy", "post_verify"]
    assert car["out_of_scope"] == [{"stage": "pre_deploy", "reason": "needs_the_server", "declared_in": None}]
    said = claims(out)
    missing = "STAGES MISSING — the record holds no run of these expected stages: post_verify"
    assert said["completeness"].startswith(missing)
    assert said["scope"] == f"in scope: plan, post_deploy, post_verify; pre_deploy left out: {NEEDS_THE_SERVER}"
    assert said["authorization"] == AUTHORIZATION_OUT_OF_SCOPE.format(why=NEEDS_THE_SERVER)
    assert said["commit_review"] == COMMIT_REVIEW_OUT_OF_SCOPE.format(why=NEEDS_THE_SERVER)
    code, _ = run("record", "build", "--out", str(out))
    assert code == ExitCode.USAGE_ERROR


def test_a_run_the_cli_opened_says_its_approval_assertions_run_only_in_a_run_the_server_opens(
    run: Run, project: Path, tmp_path: Path
) -> None:
    approval = "ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED"
    (project / "assertions" / f"{own(approval)}.yaml").write_bytes(own_copy(approval))
    code, output = run(
        "iac", "check", "--stage", "plan", "--plan", str(APPLY / "create.plan.json"), "--out", str(tmp_path / "out")
    )
    assert code not in (ExitCode.USAGE_ERROR, ExitCode.EVALUATOR_ERROR), output
    assert "The assertions for pre_deploy run only in a run Iltero Platform opens." in " ".join(output.split())


def test_a_project_that_leaves_out_the_approval_stage_is_refused_and_nothing_is_written(
    run: Run, project: Path, tmp_path: Path
) -> None:
    """Only the environment's policy, which the server holds, can leave out the pre-deploy stage."""
    leave_out(project, "pre_deploy")
    out = tmp_path / "out"
    code, output = run("iac", "check", "--stage", "plan", "--plan", str(APPLY / "create.plan.json"), "--out", str(out))
    assert code == ExitCode.USAGE_ERROR and "only post_verify can be left out by the project" in output
    assert not out.exists()


def test_reading_assertions_with_the_reading_declared_out_are_refused(run: Run, project: Path, tmp_path: Path) -> None:
    leave_out(project, "post_verify")
    drift = "ILT.IAC.DEPLOYMENT.DRIFT.NO_DRIFT"
    (project / "assertions" / f"{own(drift)}.yaml").write_bytes(own_copy(drift))
    code, output = run(
        "iac", "check", "--stage", "plan", "--plan", str(APPLY / "create.plan.json"), "--out", str(tmp_path / "out")
    )
    assert code == ExitCode.USAGE_ERROR and "assertions for post_verify" in output


def test_a_project_cannot_leave_out_the_stage_that_observes_the_deployment(
    run: Run, project: Path, tmp_path: Path
) -> None:
    leave_out(project, "post_deploy")
    code, output = run(
        "iac", "check", "--stage", "plan", "--plan", str(APPLY / "create.plan.json"), "--out", str(tmp_path / "out")
    )
    assert code == ExitCode.USAGE_ERROR and "stages.out_of_scope" in output


def test_every_check_s_result_is_on_the_verdict_line(run: Run, tmp_path: Path) -> None:
    out = tmp_path / "out"
    both_stages(run, out)
    incomplete = DISPLAY_WORDS.verdicts["incomplete"]
    why = incomplete.reasons["not_evaluated"].text.rstrip(".")
    assert claims(out)["verdict"].startswith(f"{incomplete.word.upper()} ({why[:1].lower()}{why[1:]}). ")


def test_a_project_whose_declaration_changed_since_the_plan_stage_is_refused(
    run: Run, project: Path, tmp_path: Path
) -> None:
    out = tmp_path / "out"
    run("iac", "check", "--stage", "plan", "--plan", str(APPLY / "create.plan.json"), "--out", str(out))
    leave_out(project, "post_verify")
    files = ("--apply-log", str(APPLY / "create.apply.ndjson"), "--state", str(APPLY / "create.state.json"))
    code, output = run(
        "iac", "check", "--stage", "post_deploy", "--plan", str(APPLY / "create.plan.json"), *files, "--out", str(out)
    )
    assert code == ExitCode.INVALID_INPUT and "Give a new folder with --out" in output


def test_a_record_whose_scope_disagrees_with_the_run_beside_it_does_not_verify(run: Run, tmp_path: Path) -> None:
    out = tmp_path / "out"
    both_stages(run, out)
    run_file = out / "run.json"
    document = json.loads(run_file.read_bytes())
    document["expected_stages"] = ["plan", "post_deploy"]
    run_file.write_text(json.dumps(document), encoding="utf-8")
    wheres = [
        problem.where
        for problem in verify_record(
            load_record(out / "units" / "root"),
            signing_keys_source(),
            None,
            cited_files_hold=True,
            compare_with=NO_RECORDS_TO_COMPARE,
        ).problems
    ]
    assert "out_of_scope" in wheres


def test_a_record_that_calls_a_stage_this_version_runs_not_supported_does_not_verify(run: Run, tmp_path: Path) -> None:
    out = tmp_path / "out"
    both_stages(run, out)
    record = load_record(out / "units" / "root")
    pre_deploy = OutOfScope(stage=Stage.PRE_DEPLOY, reason="not_supported", declared_in=None)
    other = dataclasses.replace(record, car=record.car.model_copy(update={"out_of_scope": [pre_deploy]}), manifest={})
    wheres = [problem.where for problem in verify_module._scope(other)]
    assert wheres == ["out_of_scope.pre_deploy"]


def test_the_bundle_s_readme_says_the_scope_and_that_approval_is_not_evidenced(
    run: Run, project: Path, tmp_path: Path
) -> None:
    leave_out(project, NO_READING)
    out = tmp_path / "out"
    both_stages(run, out)
    run("record", "build", "--out", str(out))
    (bundle,) = (out / "units" / "root").glob("car-*")
    readme = (bundle / "README.txt").read_text(encoding="utf-8")
    assert f"Authorization:  {AUTHORIZATION_OUT_OF_SCOPE.format(why=NEEDS_THE_SERVER)}" in readme
    assert f"Commit review:  {COMMIT_REVIEW_OUT_OF_SCOPE.format(why=NEEDS_THE_SERVER)}" in readme
    assert "Scope:          in scope: plan, post_deploy" in readme
    assert "Verdict:        " in readme
    assert f"CI job:         {NO_CI_JOB}" in readme


def test_a_relative_config_path_names_the_project_s_configuration_file(run: Run, project: Path, tmp_path: Path) -> None:
    leave_out(project, "post_verify")
    out = tmp_path / "out"
    code, output = run(
        "iac", "check", "--stage", "plan", "--plan", str(APPLY / "create.plan.json"),
        "--config", ".iltero/config.yml", "--out", str(out),
    )  # fmt: skip
    assert code not in (ExitCode.USAGE_ERROR, ExitCode.EVALUATOR_ERROR), output
    (_, left_out) = record(out)["out_of_scope"]
    assert left_out["declared_in"]["path"] == ".iltero/config.yml"


def test_a_complete_record_that_says_it_is_not_complete_cannot_be_read(run: Run, project: Path, tmp_path: Path) -> None:
    leave_out(project, NO_READING)
    out = tmp_path / "out"
    both_stages(run, out)
    car_file = out / "units" / "root" / "car.json"
    car_file.write_bytes(
        car_file.read_bytes().replace(b'"all_expected_stages_reported":true', b'"all_expected_stages_reported":false')
    )
    code, output = run("record", "verify", str(out / "units" / "root"))
    assert (
        code == ExitCode.INVALID_INPUT
        and "all_expected_stages_reported is true exactly when every expected stage has reported" in output
    )


def test_another_plan_applied_after_a_scanning_plan_stage_is_still_recorded(run: Run, tmp_path: Path) -> None:
    """A different plan applied is what the binding check records as failed. The stage must still write that record."""
    out = tmp_path / "out"
    report = TERRAFORM_FIXTURES.parent / "scanners" / "checkov-terraform-plan.json"
    scanned = ("--scanner", "checkov", "--scanner-report", str(report))
    run(
        "iac",
        "check",
        "--stage",
        "plan",
        "--plan",
        str(TERRAFORM_FIXTURES / "plan-create.json"),
        *scanned,
        "--out",
        str(out),
    )
    files = ("--apply-log", str(APPLY / "create.apply.ndjson"), "--state", str(APPLY / "create.state.json"))
    code, said = run(
        "iac", "check", "--stage", "post_deploy", "--plan", str(APPLY / "create.plan.json"), *files, "--out", str(out)
    )
    # With no evaluator, the binding check is not evaluated: a gap, never a stop.
    assert code == ExitCode.COVERAGE_GAP, said
    car = record(out)
    plans = {
        ref["path"]: ref["source"]["name"]
        for ref in car["evidence_refs"]
        if ref["collector"]["tool"] == "terraform_plan"
    }
    assert sorted(plans.values()) == ["create.plan.json", "plan-create.json"]
    redacted_plan = car["stages"]["plan"]["scanners"]["redacted_plan"]
    assert plans[redacted_plan] == "plan-create.json"
    assert run("record", "verify", str(out / "units" / "root"))[0] == ExitCode.OK


# The contract's sample record of the run the test above makes. The CLI's writer wrote it, so it must write the same
# record again, with the digest the contract lists, and the same kept files byte for byte.
SAMPLE_RECORD_ANOTHER_PLAN_APPLIED = "iac/local_run_scanned_then_another_plan_applied.json"


@pytest.mark.usefixtures("written_as_the_samples")
def test_the_writer_reproduces_the_record_whose_deployment_applied_another_plan(
    run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    vector = sample_record(SAMPLE_RECORD_ANOTHER_PLAN_APPLIED)
    named_contract(monkeypatch, vector)
    # The record names a commit and a project tree that a fresh test repository cannot reproduce.
    commit = vector["subject"]["source"]["commit"]["sha"]
    tree = vector["subject"]["project_tree"]["id"]
    monkeypatch.setattr(attribution, "head_commit", lambda repo, *, scratch: commit)
    monkeypatch.setattr(attribution, "folder_tree", lambda repo, commit, directory, *, scratch: tree)
    monkeypatch.setattr(post_deploy_stage, "now_rfc3339_milliseconds", lambda: WHEN_THE_SAMPLE_DEPLOYMENT_WAS_CHECKED)
    monkeypatch.setattr(stage, "host_platform", lambda: WHERE_THE_SAMPLE_WAS_WRITTEN)
    out = tmp_path / "out"
    report = TERRAFORM_FIXTURES.parent / "scanners" / "checkov-terraform-plan.json"
    plan = ("--plan", str(TERRAFORM_FIXTURES / "plan-create.json"), "--scanner", "checkov", "--scanner-report")
    # With no evaluator, each stage leaves its assertions not evaluated: a gap, never a stop.
    assert run("iac", "check", "--stage", "plan", *plan, str(report), "--out", str(out))[0] == ExitCode.COVERAGE_GAP
    files = ("--apply-log", str(APPLY / "create.apply.ndjson"), "--state", str(APPLY / "create.state.json"))
    deploy = ("--stage", "post_deploy", "--plan", str(APPLY / "create.plan.json"), *files, "--out", str(out))
    assert run("iac", "check", *deploy)[0] == ExitCode.COVERAGE_GAP
    assert_reproduced(out / "units" / "root", SAMPLE_RECORD_ANOTHER_PLAN_APPLIED, vector)
    kept = kept_files_of(SAMPLE_RECORD_ANOTHER_PLAN_APPLIED)
    assert kept
    for path, content in kept.items():
        assert (out / path).read_bytes() == content, path
