"""Which plan-stage checks are postponed until after the deployment, and what the plan stage records about them.

A plan does not know every value a resource will have. Some, such as an
encryption setting a module fills in, are known only after the apply. A
check that reads such a value comes out unknown at the plan stage. The
project chooses what the plan stage's gate does with it:

* ``block``: the check stays unknown, and the gate stops on it;
* ``postpone``: the gate lets it through, and the post-verify stage checks it
  again over the values the state holds after the apply.

The shared contract decides which checks may be postponed. A check is
postponed only in a run that includes post-verify, because only post-verify
settles it. A check left off the list stays unknown and holds the gate.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from iltero_schemas.change_types.common.activity import Activity
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.checked_content import content_digest
from iltero_schemas.models.common.coverage_gaps import CHECKED_AFTER_DEPLOYMENT
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.iac.postponed_checks import postponable, postponable_checks

from iltero.assurance.evaluation.compile import CompiledAssertion
from iltero.assurance.run.explain import plural
from iltero.config.schema import BLOCK, POSTPONE, ValuesKnownAfterDeployment
from iltero.core.console import print_warning


@dataclass(frozen=True)
class Postponement:
    """What the plan stage's gate does with checks that read a value known only after the deployment, and the
    checks it postpones."""

    setting: ValuesKnownAfterDeployment
    checks: list[dict[str, Any]]

    @property
    def listed(self) -> list[dict[str, Any]] | None:
        """The postponed checks as the stage lists them: a list when the stage postpones, otherwise none."""
        return self.checks if self.setting == POSTPONE else None

    @property
    def gap(self) -> list[dict[str, Any]]:
        """The coverage gap that counts the postponed checks, so the gate treats them as decided later."""
        return [{"kind": CHECKED_AFTER_DEPLOYMENT, "count": len(self.checks)}] if self.checks else []


def postponement(
    wanted: ValuesKnownAfterDeployment,
    *,
    activity: Activity,
    compiled: tuple[CompiledAssertion, ...],
    events: list[dict[str, Any]],
    expected_stages: frozenset[Stage],
) -> Postponement:
    """What the plan stage records. ``wanted`` is the project's setting.

    A run that leaves out post-verify could never settle a postponed check, so it records ``block``. When a check
    would have been postponed, the CLI says why it was not. A check is postponed only when the contract says it may
    be, and its assertion may be.
    """
    if wanted == BLOCK:
        return Postponement(BLOCK, [])
    rules = {(rule.id, rule.version, rule.document_digest): rule for rule in compiled}
    found = postponable_checks(AssuranceEvent.model_validate(event) for event in events)
    checks: list[dict[str, Any]] = []
    for key in sorted(found):
        event, path = found[key]
        rule = rules.get(key[:3])
        if rule is None or rule.parsed is None or not postponable(rule.parsed, activity.name):
            continue
        checks.append(
            {
                "assertion": event.assertion.model_dump(mode="json"),
                "subject_key": event.subject.key,
                "path": path,
                "plan_digest": content_digest(event.provenance.checked_content),
            }
        )
    if Stage.POST_VERIFY not in expected_stages:
        # The CLI says so only when a check would have been postponed, so a project without post-verify is not
        # warned on every run.
        if checks:
            print_warning(
                f"{plural(len(checks), 'check reads', 'checks read')} a value that is known only after the "
                "deployment. The project postpones such checks, but this run does not include the post-verify stage "
                "that would check them again, so they stay unknown here."
            )
        return Postponement(BLOCK, [])
    if checks:
        # The gate lets these through, so the person is told the deployment is not yet checked in full.
        them = "it" if len(checks) == 1 else "them"
        print_warning(
            f"{plural(len(checks), 'check reads', 'checks read')} a value that is known only after the deployment, "
            f"so the plan stage postponed {them} until after the deployment. Post-verify checks {them} again. Give "
            "it --state, the state after the apply."
        )
    return Postponement(POSTPONE, checks)
