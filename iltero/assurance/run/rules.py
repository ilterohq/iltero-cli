"""Which rules a stage will evaluate, from every place a rule can come from.

A rule is written in the assertion language, or by hand as a custom policy
source. Both end up in one set; this module is where the two are gathered
and where the rules about having both are kept.

Two of them matter. A rule and a policy may not claim the same assertion,
and two policies may not claim one either: a record says one thing per
check, and two rules for one id would be two answers with nothing to choose
between them. The third is the plain one — a problem in any file stops the
run before anything is evaluated, rather than producing a record that
quietly covers less than it was asked to.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from iltero_schemas.change_types import evaluates_assertion, evaluates_assertion_at
from iltero_schemas.change_types.common.activity import Activity
from iltero_schemas.models.common.assertion import Stage, TargetKind
from iltero_schemas.models.common.assertion_id import change_type_of_id
from iltero_schemas.models.common.excluded_from_stage import ExcludedFromStage

from iltero.assurance.assertions.activity import evaluates
from iltero.assurance.assertions.built_in import DOCUMENTS, built_in
from iltero.assurance.assertions.loader import LoadedAssertion, LoadResult, load_assertions
from iltero.assurance.assertions.outside_the_activity import excluded_assertions
from iltero.assurance.assertions.validate import check_set, in_iltero_namespace
from iltero.assurance.evaluation.compile import CompiledSet, compile_all
from iltero.assurance.evaluation.custom_policy import CustomPolicy, PackageReader, load_custom_policy
from iltero.assurance.run.explain import plural
from iltero.core.console import print_note
from iltero.core.exceptions import InvalidInputError, UsageError

# How many left-out assertions a note names before it counts the rest. The console cuts a long line, and this many of
# the longest ids leave room for the reason after them.
_LEFT_OUT_NAMED: Final = 4


def _with_built_in(result: LoadResult, activity: Activity, stage: Stage) -> LoadResult:
    """The loaded set, held to the built-in checks, and with the built-in checks ``activity`` evaluates at ``stage``.

    Each activity evaluates its built-in checks whatever the project's assertions are. A project that copied one
    unchanged has the same check, evaluated once. A project file that uses a built-in check's id for anything else is
    refused at every stage, so the check can never be changed under its name.
    """
    assertions = result.assertions
    own = activity.always_evaluated.get(stage, frozenset())
    for assertion_id in DOCUMENTS:
        reference = built_in(assertion_id)
        copies = [item for item in assertions if item.assertion.id == assertion_id]
        changed = [item for item in copies if item.document_digest != reference.document_digest]
        if changed:
            raise InvalidInputError(f"{changed[0].file}: {assertion_id} is built in and cannot be changed.")
        if assertion_id in own and not copies:
            assertions = (*assertions, reference)
    return LoadResult(assertions, result.problems)


@dataclass(frozen=True)
class RuleSet:
    """The rules a stage will evaluate, and every stage the project has any rule for."""

    compiled: CompiledSet
    # Read from the same files, in the same pass: a stage's rules and this set never disagree.
    stages_with_rules: frozenset[Stage]
    # The same, for the rules that are not the ones Iltero ships.
    stages_with_project_rules: frozenset[Stage]


def load_rules(
    paths: list[Path],
    custom_policy_paths: list[Path],
    *,
    activity: Activity,
    stage: Stage,
    read: PackageReader | None,
) -> RuleSet:
    """Every rule of ``activity`` at ``stage`` the run will evaluate, and every stage with a rule; any problem stops
    the run.

    Each file is read once. An assertion or a hand-written policy about another change type is left out, because runs
    of that type evaluate it. A policy names its change type in its id. A rule
    the activity has no input for is left out too, and a note says so. The rules always include the built-in check
    ``activity`` evaluates at ``stage``.

    A rule written by hand and a rule written in the assertion language may
    not both claim the same assertion: a record says one thing per check, and
    two rules for one id is two answers with nothing to choose between them.
    """
    result = check_set(_with_built_in(load_assertions(paths), activity, stage))
    if not result.ok:
        problems = "; ".join(str(problem).rstrip(".") for problem in result.problems)
        raise InvalidInputError(
            f"{plural(len(result.problems), 'problem', 'problems')} in the assertion files: {problems}."
        )
    policies_read = _policies(custom_policy_paths, read)
    every_policy = [
        p for p in policies_read if evaluates(activity, change_type_of_id(p.id), p.stage, TargetKind(p.target.kind))
    ]
    mine = [item for item in result.assertions if evaluates_assertion(activity.name, item.assertion)]
    excluded = excluded_assertions(activity, result.assertions)
    _name_left_out(activity, excluded, policies_read, every_policy)
    from_policies = {policy.stage for policy in every_policy}
    from_the_project = [item for item in mine if not in_iltero_namespace(item.assertion.id)]
    loaded = [item for item in mine if evaluates_assertion_at(activity.name, item.assertion, stage)]
    policies = [policy for policy in every_policy if policy.stage is stage]
    written = {item.assertion.id for item in loaded}
    claimed = sorted({policy.id for policy in policies} & written)
    if claimed:
        raise UsageError(
            f"An assertion and a hand-written policy both use {', '.join(claimed)}. A record holds one result for each "
            "check, so remove one of the two."
        )
    counted = Counter(policy.id for policy in policies)
    repeated = sorted(name for name, seen in counted.items() if seen > 1)
    if repeated:
        raise UsageError(f"More than one hand-written policy decides {', '.join(repeated)}. Keep only one for each.")
    return RuleSet(
        compile_all(loaded, policies, excluded),
        _stages_of(activity, mine) | from_policies,
        _stages_of(activity, from_the_project) | from_policies,
    )


def _stages_of(activity: Activity, assertions: list[LoadedAssertion]) -> frozenset[Stage]:
    """Every stage at which ``activity`` evaluates one of ``assertions``."""
    return frozenset(
        stage
        for item in assertions
        for stage in item.assertion.stages
        if evaluates_assertion_at(activity.name, item.assertion, stage)
    )


def _name_left_out(
    activity: Activity,
    excluded: list[ExcludedFromStage],
    policies_read: list[CustomPolicy],
    policies_kept: list[CustomPolicy],
) -> None:
    """Say which assertions this activity leaves out, so nobody takes them for evaluated.

    The assertions Iltero ships are only counted, because a project that includes them leaves out many in every run, and
    a note that names them all is cut short. Every other assertion the stage record lists as left out is named, and so
    is every hand-written policy about any change, or about this kind of change, that this activity leaves out. The
    note names the first few of them and counts the rest. A hand-written policy about another kind of change is left
    out without a note.
    """
    kept = {policy.id for policy in policies_kept}
    about_this_change = {
        policy.id for policy in policies_read if change_type_of_id(policy.id) in (None, activity.change_type)
    }
    shipped = {each.id for each in excluded if in_iltero_namespace(each.id)}
    named = sorted(({each.id for each in excluded} - shipped) | (about_this_change - kept))
    if named:
        more = len(named) - _LEFT_OUT_NAMED
        listed = ", ".join(named[:_LEFT_OUT_NAMED]) + (f" and {more} more" if more > 0 else "")
        why = (
            "The run has no input for it, or it is about another kind of change."
            if len(named) == 1
            else "The run has no input for them, or they are about another kind of change."
        )
        print_note(f"This run does not evaluate {listed}. {why}")
    if shipped:
        how_many = plural(len(shipped), "assertion", "assertions")
        subject = "It" if len(shipped) == 1 else "Each one"
        print_note(
            f"This run does not evaluate {how_many} that Iltero ships. "
            f"{subject} is about another kind of change, or requires an input that this run does not have."
        )


def _policies(custom_policy_paths: list[Path], read: PackageReader | None) -> list[CustomPolicy]:
    """Every hand-written rule, of every stage; reading one needs the evaluator, and says so when there is none.

    Hand-written policy is always the project's own, so it may not claim an id kept for the shipped assertions.
    """
    if not custom_policy_paths:
        return []
    if read is None:
        raise UsageError(
            "--custom-policy: The CLI requires the policy evaluator to read hand-written policy, and this installation "
            "has none. Install the platform wheel, or set ILTERO_OPA_PATH."
        )
    policies = [
        policy
        for directory in _distinct(custom_policy_paths)
        for policy in load_custom_policy(directory, read).policies
    ]
    # The contract refuses a policy source that claims an id in Iltero's namespace, so none reaches here.
    return policies


def _distinct(paths: list[Path]) -> list[Path]:
    """The same directory named twice is one source, not two claiming the same assertions."""
    seen: set[Path] = set()
    unique: list[Path] = []
    for path in paths:
        resolved = path.resolve()
        if resolved not in seen:
            seen.add(resolved)
            unique.append(path)
    return unique
