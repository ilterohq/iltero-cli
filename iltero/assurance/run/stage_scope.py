"""Which stages a unit's record expects, and which it leaves out and why.

A record accounts for every stage of a deployment's lifecycle: plan,
pre-deploy (the approval gate before the apply), post-deploy and
post-verify. Each stage is either expected or not in scope, and a stage left
out says why:

- ``project_config``: the project left it out on purpose, in
  ``.iltero/config.yml`` (``stages: {out_of_scope: [post_verify]}``). Only the
  post-verify stage can be left out this way, by a team whose pipeline does not
  read the deployed resources back. The record names the file and its digest.
- ``not_supported``: the IaC tool has no way to read its deployed resources
  back, so no post-verify stage can run for it.
- ``environment_policy``: in a run the server opened, the server does not
  expect the stage. Its policy for the environment decides. Only this policy can
  leave out the approval gate before the apply.
- ``needs_the_server``: in a local run, the stage needs
  a reply that only the server gives, so it cannot run. The pre-deploy stage is
  one. It reads the change's approvals and commit review. The contract names
  these stages for each kind of change.

Every other stage this version knows is expected. So a stage a later version
learns to run becomes expected, never quietly "left out by the project".

In a run the server opened, the server's list of stages decides. A stage the
server expects and the project leaves out is a mistake, and the CLI refuses it.

The first stage of a run fixes the scope in the run's record; a later stage
refuses a project whose scope changed since.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from iltero_schemas.change_types import IAC_CHANGE, IMAGE_BUILD, not_supported_by
from iltero_schemas.change_types.common.activity import Activity
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import OutOfScopeReason
from iltero_schemas.models.iac.tool_names import IacTool as IacToolName

from iltero.assurance.run.explain import stage_word
from iltero.config.load import LoadedConfig
from iltero.config.sources import project_file_declared_in
from iltero.core.console import print_note
from iltero.core.exceptions import IntegrityError, InvalidInputError, UsageError

PROJECT_CONFIG: OutOfScopeReason = "project_config"
NOT_SUPPORTED: OutOfScopeReason = "not_supported"
ENVIRONMENT_POLICY: OutOfScopeReason = "environment_policy"
NEEDS_THE_SERVER: OutOfScopeReason = "needs_the_server"
# The activity whose stages a record of an IaC change passes through, as the contract declares them.
ACTIVITY = IAC_CHANGE
# The two fields of a run's record and of a unit's record that hold the scope.
SCOPE_KEYS = ("expected_stages", "out_of_scope")


@dataclass(frozen=True)
class LeftOut:
    """A stage of the lifecycle the record does not expect, why, and the project file that said so."""

    stage: Stage
    reason: OutOfScopeReason
    # The project file that left the stage out, by its path and digest; only for ``project_config``.
    declared_in: dict[str, str] | None

    def as_record(self) -> dict[str, Any]:
        return {"stage": self.stage.value, "reason": self.reason, "declared_in": self.declared_in}


@dataclass(frozen=True)
class StageScope:
    """The stages a record expects, and each stage of the lifecycle it leaves out."""

    # The kind of work the record is of, which names the stages of its lifecycle.
    activity: Activity
    expected: tuple[Stage, ...]
    out_of_scope: tuple[LeftOut, ...]

    def as_record(self) -> dict[str, Any]:
        """The two fields of the run's record and of the unit's record that hold the scope."""
        return {
            "expected_stages": [stage.value for stage in self.expected],
            "out_of_scope": [item.as_record() for item in self.out_of_scope],
        }

    @property
    def left_out_by_project(self) -> frozenset[Stage]:
        return frozenset(item.stage for item in self.out_of_scope if item.reason == PROJECT_CONFIG)


def stage_scope_of(config: LoadedConfig | None, tool: IacToolName) -> StageScope:
    """The scope a project's configuration gives for a unit of ``tool``. With no configuration file, every stage.

    A tool whose deployed resources cannot be read back has no post-verify stage, so its records leave that stage
    out as not supported.
    """
    left_out: frozenset[Stage] = frozenset()
    declared_in = project_file_declared_in(config)
    if config is not None:
        left_out = frozenset(Stage(name) for name in config.config.stages.out_of_scope)
    unsupported = not_supported_by(tool)
    expected = tuple(stage for stage in ACTIVITY.stages if stage not in left_out | unsupported)
    out_of_scope = tuple(
        LeftOut(stage, PROJECT_CONFIG, declared_in) if stage in left_out else LeftOut(stage, NOT_SUPPORTED, None)
        for stage in ACTIVITY.stages
        if stage not in expected
    )
    return StageScope(ACTIVITY, expected, out_of_scope)


def check_rules_in_scope(scope: StageScope, stages_with_rules: frozenset[Stage]) -> None:
    """Refuse a project that has rules for a stage it left out on purpose: one of the two is a mistake.

    Rules for a stage the project cannot leave out (runtime) are not a contradiction.
    """
    unexpected = sorted(stages_with_rules & scope.left_out_by_project, key=list(Stage).index)
    if unexpected:
        names = ", ".join(stage.value for stage in unexpected)
        raise UsageError(
            f"The project has assertions for {names}, and its configuration leaves {names} out of scope. "
            f"Remove {names} from `stages.out_of_scope`, or remove those assertions."
        )


def note_rules_for_stages_left_out(
    scope: StageScope, stages_with_rules: frozenset[Stage], stages_with_project_rules: frozenset[Stage]
) -> None:
    """Tell the user when the run has rules for a stage it leaves out, because it needs the server or because the
    environment's policy leaves it out. Those rules are not evaluated in this run.

    A stage that needs the server is named only when the project has rules of its own for it. The assertions Iltero
    ships cover such a stage in every project that includes them, linked to a server or not. The record already says
    that the stage is out of scope and why.
    """
    for reason, with_rules, say in (
        (NEEDS_THE_SERVER, stages_with_project_rules, _need_the_server),
        (ENVIRONMENT_POLICY, stages_with_rules, _left_out_by_the_policy),
    ):
        left_out = {item.stage for item in scope.out_of_scope if item.reason == reason}
        waiting = sorted(with_rules & left_out, key=list(Stage).index)
        if waiting:
            print_note(say(", ".join(stage.value for stage in waiting)))


def _need_the_server(names: str) -> str:
    return f"The assertions for {names} run only in a run Iltero Platform opens. This run leaves {names} out of scope."


def _left_out_by_the_policy(names: str) -> str:
    return (
        f"The assertions for {names} are not evaluated in this run. "
        f"The environment's policy on the server leaves {names} out of scope."
    )


def served_scope(project: StageScope, expected: tuple[Stage, ...]) -> StageScope:
    """The scope of a run the server opened, which expects ``expected``. ``project`` is the scope the project declares.

    A stage the server does not expect is left out because of the environment's policy, whatever the project says.
    Raise when the project leaves out a stage the server expects. The stages of the change's activity are the ones
    ``project`` names, expected or left out. Raise when the server expects a stage outside them.
    """
    left_out = {item.stage: item for item in project.out_of_scope}
    lifecycle = sorted({*project.expected, *left_out}, key=list(Stage).index)
    foreign = [stage.value for stage in expected if stage not in lifecycle]
    if foreign:
        raise IntegrityError(f"The server expects stages that this kind of change does not have: {', '.join(foreign)}.")
    for stage in expected:
        item = left_out.get(stage)
        if item is not None:
            raise UsageError(_expected_but_left_out(item))
    # No stage the server expects is left out by the project, so the server's list decides the whole scope.
    return StageScope(
        project.activity,
        expected,
        tuple(LeftOut(stage, ENVIRONMENT_POLICY, None) for stage in lifecycle if stage not in expected),
    )


def tool_opened_scope(project: StageScope) -> StageScope:
    """The scope of a local run. ``project`` is the scope the project declares.

    A stage that needs a reply only the server gives cannot run, so the record leaves it out as needing the server,
    whatever the project says about it.
    """
    needing = project.activity.stages_that_need_the_server
    left_out = {item.stage: item for item in project.out_of_scope}
    return StageScope(
        project.activity,
        tuple(stage for stage in project.expected if stage not in needing),
        tuple(
            LeftOut(stage, NEEDS_THE_SERVER, None) if stage in needing else left_out[stage]
            for stage in project.activity.stages
            if stage in needing or stage in left_out
        ),
    )


def _expected_but_left_out(item: LeftOut) -> str:
    """Why the CLI refuses a project that leaves out ``item.stage``, which the server expects, and what to do."""
    stage = item.stage.value
    if item.reason == NOT_SUPPORTED:
        return (
            f"The server expects the {stage_word(stage)} stage in this run, "
            "but this IaC tool cannot read its resources back."
        )
    return (
        f"The server expects the {stage_word(stage)} stage in this run, but the project's configuration leaves it "
        f"out. Remove {stage} from `stages.out_of_scope`."
    )


def _stages_and_reasons(scope: dict[str, Any]) -> tuple[list[str], list[tuple[str, str]]]:
    """What the scope says, without the file digest: a later edit of the file is not a change of scope."""
    return list(scope["expected_stages"]), [(item["stage"], item["reason"]) for item in scope["out_of_scope"]]


def check_same_scope(recorded: dict[str, Any], scope: StageScope, where: str) -> None:
    """Refuse when the scope recorded at the run's first stage is not the one the project declares now."""
    now = scope.as_record()
    if _stages_and_reasons(recorded) != _stages_and_reasons(now):
        # Only an image build's run expects its plan stage alone, so that tells an image check from an IaC check.
        build = [stage.value for stage in IMAGE_BUILD.stages]
        mixed = (recorded["expected_stages"] == build) != (now["expected_stages"] == build)
        hint = " An IaC check and an image check each require their own --out." if mixed else ""
        raise InvalidInputError(
            f"{where}: This run started with stages {', '.join(recorded['expected_stages'])}, but the project now "
            f"declares {', '.join(now['expected_stages'])}. Give a new folder with --out.{hint}"
        )


def same_scope(run: dict[str, Any], record: dict[str, Any]) -> bool:
    """Whether the run's record and a unit's record name the same scope, file digests included."""
    # Unlike ``check_same_scope``, the file digests count here: both records were written from the same scope.
    return {key: run[key] for key in SCOPE_KEYS} == {key: record[key] for key in SCOPE_KEYS}
