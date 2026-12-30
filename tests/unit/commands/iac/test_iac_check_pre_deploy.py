"""``iltero iac check --stage pre_deploy`` without an evaluator, in a tracked run.

These tests cover what pre-deploy adds to a record, how it fixes the run's
change, and when it refuses. The pre-deploy stage reads reply only a server
holds, so it runs only in a run the server opened. The fake server here
serves every fact as unknown. The verdicts themselves need the real
evaluator. They are in ``tests/smoke/iac/test_pre_deploy.py``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import canonical_bytes, change_digest
from iltero_schemas.models.common.checked_content import checked_plan

from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.verified import verify_record
from iltero.assurance.context.subjects import named_in
from iltero.assurance.iac.run import plan_stage
from iltero.core.exit_codes import ExitCode
from tests.conftest import git_project
from tests.signing_keys_helper import signing_keys_source
from tests.unit.commands.iac.test_iac_check_post_deploy import (
    APPLY,
    BEFORE_THE_APPLY,
    Run,
    plan,
    post_deploy,
    record,
    snapshot,
    unit_dir,
)
from tests.unit.commands.iac.test_iac_check_tracked import NOT_PRODUCTION, Tracked

STARTERS = ("ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED", "ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED")
# The served bundle's check of a production approval, which only the pre-deploy stage runs.
APPROVAL = "ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED"
PRE_DEPLOY = ("--stage", "pre_deploy", "--plan", str(APPLY / "create.plan.json"))


@pytest.fixture
def job(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Tracked:
    """A CI job of a linked project, whose server keeps one run per environment. No evaluator runs."""
    tracked = Tracked(tmp_path, monkeypatch, capsys)
    monkeypatch.setattr(plan_stage, "now_rfc3339_milliseconds", lambda: BEFORE_THE_APPLY)
    tracked.follow_requests()
    return tracked


@pytest.fixture
def run(job: Tracked) -> Run:
    """Run the real entry point in the job, for production unless the arguments name another environment."""

    def _run(*argv: str) -> tuple[int, str]:
        return job.run("--environment", "production", *argv, stage=())

    return _run


def _run_file(tmp_path: Path) -> dict[str, Any]:
    document: dict[str, Any] = json.loads((tmp_path / "out" / "run.json").read_bytes())
    return document


def _change_of(car: dict[str, Any]) -> str:
    """The change digest a record's change should have: its unit's plan in its environment."""
    return change_digest(
        "iac_change", car["unit"], car["subject"]["environment"]["name"], _checked(car["change"]["plan"]["digest"])
    )


def test_the_record_gets_its_pre_deploy_stage_and_the_run_s_change(run: Run, tmp_path: Path) -> None:
    run(*plan("create"))
    code, output = run(*PRE_DEPLOY)
    # No evaluator: the two pre-deploy checks are owed and not evaluated, so the stage has a coverage gap.
    assert code == ExitCode.COVERAGE_GAP, output
    car = record(tmp_path)
    assert list(car["stages"]) == ["plan", "pre_deploy"]
    expected = _change_of(car)
    assert (car["change"]["activity"], car["change"]["digest"]) == ("iac_change", expected)
    assert _run_file(tmp_path)["units"]["root"]["change_digest"] == expected
    pre = [e for e in car["events"] if e["evaluation"]["stage"] == "pre_deploy"]
    assert APPROVAL in [e["assertion"]["id"] for e in pre]
    assert {e["provenance"]["served_by"] for e in pre} == {"server"}
    assert {e["provenance"]["served_by"] for e in car["events"] if e not in pre} == {None}
    coverage = car["stages"]["pre_deploy"]["coverage"]["subjects_in_scope"]
    assert (coverage["value"], coverage["counted_from"], coverage["source_digest"]) == (1, "change_unit", expected)
    assert not verify_record(
        load_record(unit_dir(tmp_path) / "car.json"),
        signing_keys_source(),
        None,
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    ).problems


def test_every_input_reads_the_change_and_unknown_reply(run: Run, tmp_path: Path) -> None:
    run(*plan("create"))
    run(*PRE_DEPLOY)
    contexts = list((unit_dir(tmp_path) / "pre_deploy" / "contexts").iterdir())
    assert contexts
    unknown = {"__unknown": True, "reason": "not_supplied_by_the_server"}
    for path in contexts:
        document = json.loads(path.read_bytes())
        assert document["subject"]["kind"] == "change" and named_in(document["subject"]) == "root"
        assert document["change"]["digest"] == record(tmp_path)["change"]["digest"]
        assert (document["approvals"], document["evaluations"]) == (unknown,) * 2
        assert "exceptions" not in document
        # The server's run settings say whether the environment is production.
        assert document["organization_scope"]["environment"] == {
            "name": "production",
            "production": True,
            "allowed_pipeline_definitions": [],
        }


def test_units_are_planned_and_approved_one_after_another_each_with_its_own_change(run: Run, tmp_path: Path) -> None:
    """A downstream unit can only be planned once the unit it depends on is applied, so each unit has its change."""
    run(*plan("create", "--unit", "network"))
    assert run(*PRE_DEPLOY, "--unit", "network")[0] == ExitCode.COVERAGE_GAP
    assert run(*plan("change", "--unit", "database"))[0] != ExitCode.INVALID_INPUT
    assert run("--stage", "pre_deploy", "--plan", str(APPLY / "change.plan.json"), "--unit", "database")[0] == (
        ExitCode.COVERAGE_GAP
    )
    out = tmp_path / "out" / "units"
    for unit in ("network", "database"):
        car = json.loads((out / unit / "car.json").read_bytes())
        assert (car["unit"], car["change"]["digest"]) == (unit, _change_of(car))


def test_a_record_whose_pre_deploy_stage_counted_another_change_fails_its_integrity_check(
    run: Run, tmp_path: Path
) -> None:
    """The contract holds the rule, and verify reports a record that breaks it as an integrity failure."""
    run(*plan("create"))
    run(*PRE_DEPLOY)

    car = record(tmp_path)
    car["stages"]["pre_deploy"]["coverage"]["subjects_in_scope"]["source_digest"] = "sha256:" + "f" * 64
    (unit_dir(tmp_path) / "car.json").write_bytes(canonical_bytes(car))
    report = verify_record(
        load_record(unit_dir(tmp_path) / "car.json"),
        signing_keys_source(),
        None,
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    )
    assert report.exit_code is ExitCode.INTEGRITY_FAILED
    assert ("stages.pre_deploy.coverage.subjects_in_scope.source_digest", "is not change.digest") in [
        (problem.where, problem.message) for problem in report.problems
    ]


# Refusals that change nothing.


def test_without_a_plan_stage_record_nothing_is_written(run: Run, tmp_path: Path) -> None:
    code, output = run(*PRE_DEPLOY)
    assert code == ExitCode.INVALID_INPUT and "Run the plan stage first" in output, output
    assert not unit_dir(tmp_path).exists()


@pytest.mark.parametrize(
    "option",
    [
        ("--apply-log", "a.ndjson"),
        ("--state", "s.json"),
        ("--state-unreadable",),
    ],
    ids=["apply-log", "state", "state-unreadable"],
)
def test_a_file_option_is_refused(run: Run, tmp_path: Path, option: tuple[str, ...]) -> None:
    run(*plan("create"))
    before = snapshot(tmp_path / "out")
    code, output = run(*PRE_DEPLOY, *option)
    assert code == ExitCode.USAGE_ERROR and f"The pre-deploy stage does not accept {option[0]}" in output
    assert snapshot(tmp_path / "out") == before


def test_a_second_pre_deploy_run_is_refused_and_changes_nothing(run: Run, tmp_path: Path) -> None:
    run(*plan("create"))
    run(*PRE_DEPLOY)
    before = snapshot(tmp_path / "out")
    code, output = run(*PRE_DEPLOY)
    assert code == ExitCode.INVALID_INPUT and "already has its pre-deploy stage" in output
    assert snapshot(tmp_path / "out") == before


def test_pre_deploy_after_the_apply_is_refused_and_changes_nothing(run: Run, tmp_path: Path) -> None:
    run(*plan("create"))
    run(*post_deploy("create"))
    before = snapshot(tmp_path / "out")
    code, output = run(*PRE_DEPLOY)
    assert code == ExitCode.INVALID_INPUT and "post-deploy stage, which runs after the pre-deploy stage" in output
    assert snapshot(tmp_path / "out") == before


def test_a_new_plan_for_a_unit_whose_change_is_fixed_is_refused_and_changes_nothing(run: Run, tmp_path: Path) -> None:
    run(*plan("create"))
    run(*PRE_DEPLOY)
    before = snapshot(tmp_path / "out")
    code, output = run(*plan("change"))
    assert code == ExitCode.INVALID_INPUT and "Give a new folder with --out" in output
    assert snapshot(tmp_path / "out") == before


def test_a_run_being_written_by_another_stage_is_left_alone(run: Run, tmp_path: Path) -> None:
    """Every stage of every unit writes the run's record, so the stage locks it while it runs."""
    run(*plan("create"))
    (tmp_path / "out" / "run.json.lock").write_bytes(b"")
    before = snapshot(tmp_path / "out")
    code, output = run(*PRE_DEPLOY)
    assert code == ExitCode.RECORD_NOT_SAVED and "being written by another run" in output
    assert snapshot(tmp_path / "out") == before


def test_another_environment_than_the_record_names_is_refused(run: Run) -> None:
    """The server keeps a run per environment, so a stage for another environment cannot extend this record."""
    run(*plan("create"))
    code, output = run(*PRE_DEPLOY, "--environment", "staging")
    assert code == ExitCode.INTEGRITY_FAILED, output
    assert "The record is for environment production, not staging" in output


def test_a_run_token_for_an_approval_stage_the_environment_policy_left_out_is_refused(
    job: Tracked, run: Run, tmp_path: Path
) -> None:
    """The environment's policy may leave the approval stage out. A server that still issues a token for it is
    refused, because its own run settings say the run does not expect the stage."""
    job.follow_requests(**NOT_PRODUCTION, expected_stages=["plan", "post_deploy", "post_verify"])
    run(*plan("create"))
    code, output = run(*PRE_DEPLOY)
    assert code == ExitCode.INTEGRITY_FAILED and "which its run does not expect" in output


@pytest.mark.parametrize(
    ("stage", "files"),
    [("plan", ()), ("post_deploy", ("--apply-log", "a.ndjson", "--state", "s.json"))],
    ids=["plan", "post_deploy"],
)
def test_the_plan_and_post_deploy_stages_still_need_a_plan(run: Run, stage: str, files: tuple[str, ...]) -> None:
    code, output = run("--stage", stage, *files)
    assert code == ExitCode.USAGE_ERROR and f"The {stage.replace('_', '-')} stage requires --plan." in output


def test_the_plan_stage_names_the_change_but_leaves_it_open_in_the_run(run: Run, tmp_path: Path) -> None:
    run(*plan("create"))
    car = record(tmp_path)
    assert car["change"]["digest"] == _change_of(car)
    assert _run_file(tmp_path)["units"]["root"]["change_digest"] is None


def test_a_record_whose_change_digest_was_edited_is_refused_and_left_as_it_was(run: Run, tmp_path: Path) -> None:
    run(*plan("create"))
    car_file = tmp_path / "out" / "units" / "root" / "car.json"
    document = json.loads(car_file.read_bytes())
    car_file.write_bytes(
        canonical_bytes({**document, "change": {**document["change"], "digest": "sha256:" + "c" * 64}})
    )
    edited = car_file.read_bytes()
    code, output = run(*PRE_DEPLOY)
    assert (
        code == ExitCode.INTEGRITY_FAILED
        and "change.digest: is not the digest of the change type, unit, environment and plan" in output
    )
    assert car_file.read_bytes() == edited


def test_a_changed_redaction_policy_is_refused_and_nothing_is_added(run: Run, tmp_path: Path) -> None:
    """A record names one redaction policy for all its stages, so a stage that would redact otherwise stops first."""
    run(*plan("create"))
    before = snapshot(tmp_path / "out")
    config = tmp_path / "project" / ".iltero" / "config.yml"
    config.write_text(config.read_text().replace("additional_paths: []", "additional_paths: [input]"), encoding="utf-8")
    code, output = run(*PRE_DEPLOY)
    assert code == ExitCode.INVALID_INPUT and "redaction policy changed" in output
    assert snapshot(tmp_path / "out") == before


def test_every_redacted_file_of_every_stage_names_the_record_s_redaction_policy(run: Run, tmp_path: Path) -> None:
    """Inputs, kept tool outputs and refusal notes of every stage name the policy; no other file names one."""
    run(*plan("create"))
    run(*PRE_DEPLOY)
    run(*post_deploy("create", log="change"))  # refused: leaves a note
    run(*post_deploy("create"))
    car = record(tmp_path)
    policy = car["stages"]["plan"]["redaction"]["policy"]
    redacted = ("/contexts/", "/artifacts/", "/refused-attempts/", "units/root/plan/sha256-")
    named = {ref["path"]: ref["redaction_policy"] for ref in car["evidence_refs"]}
    stages = {path.split("/")[2] for path in named if "/contexts/" in path}
    assert {"pre_deploy", "post_deploy"} <= stages and any("/refused-attempts/" in path for path in named)
    for path, named_policy in named.items():
        assert named_policy == (policy if any(part in path for part in redacted) else None), path


def _list_units(tmp_path: Path, *names: str) -> None:
    project = tmp_path / "project"
    units = [{"name": n, "depends_on": [], "working_directory": f"units/{n}"} for n in names]
    for name in names:
        (project / "units" / name).mkdir(parents=True, exist_ok=True)
    (project / ".iltero" / "units.json").write_text(json.dumps({"version": 1, "units": units}), encoding="utf-8")


def test_a_later_stage_refuses_a_units_file_changed_since_the_run_started(run: Run, tmp_path: Path) -> None:
    _list_units(tmp_path, "network")
    run(*plan("create", "--unit", "network"))
    _list_units(tmp_path, "network", "compute")
    before = snapshot(tmp_path / "out")
    code, output = run(*PRE_DEPLOY, "--unit", "network")
    assert code == ExitCode.INVALID_INPUT and "units file differs from the one this run started with" in output, output
    assert snapshot(tmp_path / "out") == before


def test_a_unit_whose_record_went_missing_after_its_change_was_fixed_cannot_be_planned_again(
    run: Run, tmp_path: Path
) -> None:
    run(*plan("create"))
    run(*PRE_DEPLOY)
    (unit_dir(tmp_path) / "car.json").unlink()
    code, output = run(*plan("create"))
    assert (
        code == ExitCode.INVALID_INPUT and "already holds a change for unit 'root', but its record is missing" in output
    ), output


def test_an_unlinked_project_has_no_pre_deploy_stage(run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The stage reads reply only a server holds, so a project with no link cannot run it."""
    monkeypatch.chdir(git_project(tmp_path / "unlinked", *STARTERS))
    run(*plan("create"))
    code, output = run(*PRE_DEPLOY)
    assert code == ExitCode.USAGE_ERROR and "The pre-deploy stage requires a server" in output, output


def test_an_unlinked_project_is_refused_the_pre_deploy_stage_whatever_files_it_gives(
    run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The rendered plan and the saved plan file are never read or accepted without a server: the stage is refused."""
    monkeypatch.chdir(git_project(tmp_path / "unlinked", *STARTERS))
    run(*plan("create"))
    saved = tmp_path / "tfplan"
    saved.write_bytes(b"a saved plan")
    before = snapshot(tmp_path / "out")
    code, output = run(*PRE_DEPLOY, "--plan", str(APPLY / "create.plan.json"), "--saved-plan", str(saved))
    assert code == ExitCode.USAGE_ERROR and "The pre-deploy stage requires a server" in output, output
    assert snapshot(tmp_path / "out") == before


def _checked(plan_digest: str) -> dict[str, str]:
    """The checked content a Terraform plan with ``plan_digest`` names, as the change digest takes it."""
    content: dict[str, str] = checked_plan(plan_digest, "1", "terraform").model_dump(mode="json")
    return content
