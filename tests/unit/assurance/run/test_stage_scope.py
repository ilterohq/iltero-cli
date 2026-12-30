"""Which stages a record expects, and which it leaves out and why, one rule at a time."""

from __future__ import annotations

from pathlib import Path
from typing import get_args

import pytest
from iltero_schemas.canonical import local_run_id
from iltero_schemas.change_types import IAC_CHANGE, IMAGE_DEPLOY
from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.run import stage_scope as stage_scope_module
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.origin import local_origin
from iltero.assurance.run.record import open_run, record_stage
from iltero.assurance.run.stage_scope import (
    LeftOut,
    StageScope,
    check_rules_in_scope,
    note_rules_for_stages_left_out,
    served_scope,
    stage_scope_of,
    tool_opened_scope,
)
from iltero.config.load import load
from iltero.config.schema import LeavableStage
from iltero.core.exceptions import IntegrityError, InvalidInputError, UsageError
from iltero.core.exit_codes import ExitCode
from tests.conftest import git_project

DIGEST = "sha256:" + "a" * 64
STARTED = "2026-09-22T12:00:00.000Z"
CONFIG = {"path": ".iltero/config.yml", "digest": "sha256:" + "c" * 64}
# A project whose pipeline does not read the deployed resources back: the one stage a project can leave out.
NO_READING = StageScope(
    IAC_CHANGE,
    (Stage.PLAN, Stage.PRE_DEPLOY, Stage.POST_DEPLOY),
    (LeftOut(Stage.POST_VERIFY, "project_config", CONFIG),),
)


def _leaving_out(tmp_path: Path, stages: str) -> tuple[StageScope, str]:
    root = git_project(tmp_path / "project")
    config = root / ".iltero" / "config.yml"
    text = config.read_text(encoding="utf-8").replace("out_of_scope: []", f"out_of_scope: [{stages}]")
    config.write_text(text, encoding="utf-8")
    loaded = load(root)
    return stage_scope_of(loaded, "terraform"), loaded.digest


def test_a_project_that_declares_nothing_expects_every_stage() -> None:
    scope = stage_scope_of(None, "terraform")
    assert scope.expected == (Stage.PLAN, Stage.PRE_DEPLOY, Stage.POST_DEPLOY, Stage.POST_VERIFY)
    assert scope.out_of_scope == ()


def test_a_tool_whose_resources_cannot_be_read_back_has_no_post_verify_stage(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(stage_scope_module, "not_supported_by", lambda tool: frozenset({Stage.POST_VERIFY}))
    scope = stage_scope_of(None, "terraform")
    assert scope.expected == (Stage.PLAN, Stage.PRE_DEPLOY, Stage.POST_DEPLOY)
    assert scope.out_of_scope == (LeftOut(Stage.POST_VERIFY, "not_supported", None),)


def test_a_project_cannot_leave_out_the_approval_stage(tmp_path: Path) -> None:
    """Only the environment's policy, which the server holds, can leave out the pre-deploy stage."""
    with pytest.raises(UsageError, match="stages.out_of_scope: only post_verify can be left out by the project"):
        _leaving_out(tmp_path, "pre_deploy")


def test_a_project_that_leaves_nothing_out_expects_every_stage(tmp_path: Path) -> None:
    scope, _ = _leaving_out(tmp_path, "")
    assert scope.expected == (Stage.PLAN, Stage.PRE_DEPLOY, Stage.POST_DEPLOY, Stage.POST_VERIFY)


def test_a_stage_the_project_leaves_out_is_recorded_with_the_file_that_says_so(tmp_path: Path) -> None:
    scope, digest = _leaving_out(tmp_path, "post_verify")
    assert scope.expected == (Stage.PLAN, Stage.PRE_DEPLOY, Stage.POST_DEPLOY)
    assert scope.out_of_scope == (
        LeftOut(Stage.POST_VERIFY, "project_config", {"path": ".iltero/config.yml", "digest": digest}),
    )


def test_rules_for_a_stage_the_project_declared_out_of_scope_are_refused() -> None:
    with pytest.raises(UsageError, match="assertions for post_verify") as info:
        check_rules_in_scope(NO_READING, frozenset({Stage.PLAN, Stage.POST_VERIFY}))
    assert info.value.code is ExitCode.USAGE_ERROR


def test_rules_for_a_stage_the_project_cannot_leave_out_are_not_a_contradiction() -> None:
    check_rules_in_scope(NO_READING, frozenset({Stage.PLAN, Stage.PRE_DEPLOY, Stage.POST_DEPLOY, Stage.RUNTIME}))


def test_rules_for_a_stage_the_environment_s_policy_left_out_are_not_a_contradiction() -> None:
    """The project did not leave the stage out, so its rules for it are no mistake of its own."""
    served = served_scope(EVERY_STAGE, (Stage.PLAN, Stage.POST_DEPLOY, Stage.POST_VERIFY))
    check_rules_in_scope(served, frozenset({Stage.PLAN, Stage.PRE_DEPLOY}))


def test_the_first_stage_fixes_the_scope_and_a_later_one_with_another_is_refused(tmp_path: Path) -> None:
    layout = OutLayout(tmp_path / "out", "root")
    run = open_run(
        layout,
        run_identity=local_origin(advisory=False).terms.run_identity(local_run_id(DIGEST)),
        content_digest=DIGEST,
        environment="production",
        started_at=STARTED,
        stages=NO_READING,
        units_file=None,
    )
    assert run["expected_stages"] == ["plan", "pre_deploy", "post_deploy"]
    assert run["out_of_scope"] == [{"stage": "post_verify", "reason": "project_config", "declared_in": CONFIG}]
    record_stage(run, layout, Stage.PLAN, content_digest=DIGEST, exit_code=ExitCode.OK, enforcement_mode="enforcing")
    edited = LeftOut(Stage.POST_VERIFY, "project_config", {**CONFIG, "digest": "sha256:" + "e" * 64})
    same_scope_other_file = StageScope(IAC_CHANGE, NO_READING.expected, (edited,))
    open_run(
        layout,
        run_identity=local_origin(advisory=False).terms.run_identity(local_run_id(DIGEST)),
        content_digest=DIGEST,
        environment="production",
        started_at=STARTED,
        stages=same_scope_other_file,
        units_file=None,
    )
    with pytest.raises(InvalidInputError, match="Give a new folder with --out"):
        open_run(
            layout,
            run_identity=local_origin(advisory=False).terms.run_identity(local_run_id(DIGEST)),
            content_digest=DIGEST,
            environment="production",
            started_at=STARTED,
            stages=stage_scope_of(None, "terraform"),
            units_file=None,
        )


# The stages a run the server opened expects, with and without the reading after the deployment.
SERVER_EXPECTS = (Stage.PLAN, Stage.PRE_DEPLOY, Stage.POST_DEPLOY)
SERVER_EXPECTS_ALL = (*SERVER_EXPECTS, Stage.POST_VERIFY)
EVERY_STAGE = stage_scope_of(None, "terraform")
# The stages a run the server opened expects when the environment's policy needs no approval step.
SERVER_EXPECTS_NO_APPROVAL = (Stage.PLAN, Stage.POST_DEPLOY, Stage.POST_VERIFY)


def test_a_run_the_server_opened_expects_the_stages_the_server_lists() -> None:
    scope = served_scope(EVERY_STAGE, SERVER_EXPECTS_ALL)
    assert scope == StageScope(IAC_CHANGE, SERVER_EXPECTS_ALL, ())


def test_a_stage_the_server_does_not_expect_is_left_out_by_the_environment_policy() -> None:
    scope = served_scope(EVERY_STAGE, SERVER_EXPECTS)
    assert scope.expected == SERVER_EXPECTS
    assert scope.out_of_scope == (LeftOut(Stage.POST_VERIFY, "environment_policy", None),)


def test_the_environment_policy_may_leave_out_the_approval_stage() -> None:
    scope = served_scope(EVERY_STAGE, SERVER_EXPECTS_NO_APPROVAL)
    assert scope.expected == SERVER_EXPECTS_NO_APPROVAL
    assert scope.out_of_scope == (LeftOut(Stage.PRE_DEPLOY, "environment_policy", None),)


def test_the_environment_policy_decides_even_when_the_project_also_leaves_the_stage_out() -> None:
    scope = served_scope(NO_READING, SERVER_EXPECTS)
    assert scope.out_of_scope == (LeftOut(Stage.POST_VERIFY, "environment_policy", None),)


def test_a_project_that_leaves_out_the_reading_the_server_expects_is_refused() -> None:
    with pytest.raises(UsageError, match="The server expects the post-verify stage"):
        served_scope(NO_READING, SERVER_EXPECTS_ALL)


def test_a_tool_that_cannot_read_its_resources_back_is_refused_when_the_server_expects_the_reading() -> None:
    project = StageScope(IAC_CHANGE, SERVER_EXPECTS, (LeftOut(Stage.POST_VERIFY, "not_supported", None),))
    with pytest.raises(UsageError, match="cannot read its resources back"):
        served_scope(project, SERVER_EXPECTS_ALL)


def test_a_tool_that_cannot_read_its_resources_back_is_left_out_by_the_policy_when_the_server_does_not_expect_it() -> (
    None
):
    project = StageScope(IAC_CHANGE, SERVER_EXPECTS, (LeftOut(Stage.POST_VERIFY, "not_supported", None),))
    scope = served_scope(project, SERVER_EXPECTS)
    assert scope.out_of_scope == (LeftOut(Stage.POST_VERIFY, "environment_policy", None),)


def test_a_project_may_leave_out_exactly_the_stages_the_contract_lets_it() -> None:
    assert {Stage(stage) for stage in get_args(LeavableStage)} == IAC_CHANGE.project_may_leave_out


def test_a_served_scope_takes_its_stages_from_the_project_s_scope_not_from_the_iac_change() -> None:
    deployment = StageScope(IMAGE_DEPLOY, tuple(IMAGE_DEPLOY.stages), ())
    scope = served_scope(deployment, (Stage.PRE_DEPLOY, Stage.POST_DEPLOY))
    assert scope.expected == (Stage.PRE_DEPLOY, Stage.POST_DEPLOY)
    assert scope.out_of_scope == (LeftOut(Stage.POST_VERIFY, "environment_policy", None),)


def test_a_server_expecting_a_stage_the_change_does_not_have_is_an_integrity_failure() -> None:
    deployment = StageScope(IMAGE_DEPLOY, tuple(IMAGE_DEPLOY.stages), ())
    with pytest.raises(IntegrityError, match="does not have: plan"):
        served_scope(deployment, (Stage.PLAN, Stage.PRE_DEPLOY, Stage.POST_DEPLOY))


def test_a_run_the_cli_opened_leaves_the_pre_deploy_stage_out_as_needing_the_server() -> None:
    scope = tool_opened_scope(EVERY_STAGE)
    assert scope.expected == (Stage.PLAN, Stage.POST_DEPLOY, Stage.POST_VERIFY)
    assert scope.out_of_scope == (LeftOut(Stage.PRE_DEPLOY, "needs_the_server", None),)


def test_a_run_the_cli_opened_keeps_the_stage_the_project_leaves_out() -> None:
    scope = tool_opened_scope(NO_READING)
    assert scope.expected == (Stage.PLAN, Stage.POST_DEPLOY)
    assert scope.out_of_scope == (
        LeftOut(Stage.PRE_DEPLOY, "needs_the_server", None),
        LeftOut(Stage.POST_VERIFY, "project_config", CONFIG),
    )


def test_a_run_the_cli_opened_keeps_every_stage_of_an_image_deployment() -> None:
    deployment = StageScope(IMAGE_DEPLOY, tuple(IMAGE_DEPLOY.stages), ())
    assert tool_opened_scope(deployment) == deployment


def test_a_run_the_cli_opened_leaves_out_as_needing_the_server_exactly_the_stages_the_contract_names() -> None:
    scope = tool_opened_scope(EVERY_STAGE)
    needing = {item.stage for item in scope.out_of_scope if item.reason == "needs_the_server"}
    assert needing == IAC_CHANGE.stages_that_need_the_server


def test_rules_for_a_stage_that_needs_the_server_are_named_in_a_note(capsys: pytest.CaptureFixture[str]) -> None:
    rules = frozenset({Stage.PLAN, Stage.PRE_DEPLOY})
    note_rules_for_stages_left_out(tool_opened_scope(EVERY_STAGE), rules, rules)
    said = capsys.readouterr().err
    assert "The assertions for pre_deploy run only in a run Iltero Platform opens." in said


def test_no_note_is_given_when_only_shipped_assertions_are_for_a_stage_that_needs_the_server(
    capsys: pytest.CaptureFixture[str],
) -> None:
    rules = frozenset({Stage.PLAN, Stage.PRE_DEPLOY})
    note_rules_for_stages_left_out(tool_opened_scope(EVERY_STAGE), rules, frozenset({Stage.PLAN}))
    assert capsys.readouterr().err == ""


def test_no_note_is_given_without_rules_for_a_stage_that_needs_the_server(capsys: pytest.CaptureFixture[str]) -> None:
    rules = frozenset({Stage.PLAN, Stage.POST_DEPLOY})
    note_rules_for_stages_left_out(tool_opened_scope(EVERY_STAGE), rules, rules)
    rules = frozenset({Stage.PLAN, Stage.PRE_DEPLOY})
    note_rules_for_stages_left_out(EVERY_STAGE, rules, rules)
    assert capsys.readouterr().err == ""


def test_rules_for_a_stage_the_environment_s_policy_left_out_are_named_in_a_note(
    capsys: pytest.CaptureFixture[str],
) -> None:
    served = served_scope(EVERY_STAGE, (Stage.PLAN, Stage.POST_DEPLOY, Stage.POST_VERIFY))
    rules = frozenset({Stage.PLAN, Stage.PRE_DEPLOY})
    note_rules_for_stages_left_out(served, rules, frozenset())
    said = " ".join(capsys.readouterr().err.split())
    assert "The assertions for pre_deploy are not evaluated in this run." in said
    assert "The environment's policy on the server leaves pre_deploy out of scope." in said
