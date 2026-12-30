"""The words a report uses for the codes a record holds, so a reader never meets a raw code.

Each table maps a code the contract defines to words. A code this build does
not know is shown as it is, with its underscores read as spaces. The module also
puts a record's stages in the order they run.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Final

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.coverage import Verdict
from iltero_schemas.models.common.coverage_gaps import (
    CountGap,
    EvaluatorDidNotDecideGap,
    Gap,
    PlanFlagGap,
    ProviderSourceGap,
)
from iltero_schemas.models.common.unknown_markers import NotReported

from iltero.assurance.car.report.display import verdict_reason, verdict_word
from iltero.assurance.run.explain import plural, reason_sentence

# The engine a record names when no evaluator ran.
NO_ENGINE = "none"
# How the report names each evaluator a record names. A scanner not listed here is named with a capital letter.
ENGINE_NAMES = {"opa": "OPA", "checkov": "Checkov", "trivy": "Trivy"}


def engine_name(engine: str) -> str:
    """How the report names an evaluator: by the table, or with a capital letter when the table has no entry."""
    return ENGINE_NAMES.get(engine, engine.capitalize())


def scanner_group_words(tools: Iterable[str]) -> str:
    """A group of scanners a run requires, in words: "Checkov" for a group of one, "one of Checkov and Trivy"."""
    names = [engine_name(tool) for tool in sorted(tools)]
    return names[0] if len(names) == 1 else f"one of {' and '.join(names)}"


# Why the CLI hid a value, in words, as the report names each reason a record gives.
REDACTION_REASONS: dict[str, str] = {
    "declared_sensitive": "the tool that wrote it marked it sensitive",
    "provider_configuration": "it is provider configuration",
    "provisioner_configuration": "it is provisioner configuration",
    "unplanned_configuration": (
        "it configures a resource the plan has no instance of, so the plan cannot say whether it is sensitive"
    ),
    "configuration_value": (
        "it is a fixed value the plan repeats from the configuration, hidden whether or not it is a secret"
    ),
    "field_not_read": "the reading does not use it, and it can hold secrets",
    "sensitive_value_reuse": "it repeats a sensitive value",
    "configured_path": "the project's policy names its path",
    "deny_key": "its key, the name written beside it, or a name it sets with an equals sign is one that holds secrets",
    "value_shape": "it looks like a secret",
    "sensitivity_unknown": "nothing says whether it holds a sensitive value",
}

STAGE_NAMES = {
    Stage.PLAN: "Plan",
    Stage.PRE_DEPLOY: "Pre-deploy",
    Stage.POST_DEPLOY: "Post-deploy",
    Stage.POST_VERIFY: "Post-verify",
    Stage.RUNTIME: "Runtime",
}
# Why a stage is not in a record's scope, in words, by the reason the record gives.
LEFT_OUT_BECAUSE: Final[dict[str, str]] = {
    "project_config": "the project's configuration leaves it out",
    "environment_policy": "the environment's policy leaves it out",
    "not_supported": "the tool that made the change cannot run this stage",
    "needs_the_server": "this stage runs only in a run the server opens, and this is a local run",
}

# How a count of checks names each way a check can end, read after its number, as in "3 passed". A check is one
# assertion about one subject.
CHECK_ENDED: Final = {
    "pass": "passed",
    "fail": "failed",
    "unknown": "could not be decided",
    "not_applicable": "did not apply",
    "not_evaluated": "not run",
    "error": "ended in an evaluator error",
}
# How the report names each evidence status.
EVIDENCE_WORDS = {"whole": "whole", "has_gaps": "has gaps"}
SUBJECTS_COUNTED_FROM = {
    "plan_resource_enumeration": "counted from the resources the plan lists",
    "change_unit": "the change to the unit",
    "deployment_unit": "the deployment of the unit",
    "artifact_unit": "the image the unit built",
    "runtime_reading": "counted from the resources the runtime reading lists",
}
RUN_OPENED_BY = {
    "server": "issued by the server that opened the run",
    "local": "derived on the machine that ran it, not issued by a server",
}
OUT_OF_SCOPE_REASONS = LEFT_OUT_BECAUSE
EXCLUSIONS = {
    "not_managed": "not managed by the tool",
    "deposed": "an older copy of a resource the tool is replacing",
    "identity_redacted": "its identity was redacted",
    "identity_unnameable": "its identity cannot be named",
    "makes_no_outside_object": "its type, from the provider source the plan names, creates nothing outside the tool",
}
# What each planned action does to a resource, read after "to", as in "3 to create".
PLANNED_ACTIONS = {
    "create": "create",
    "update": "update in place",
    "delete": "delete",
    "replace": "replace",
    "forget": "stop managing, without deleting",
    "no-op": "leave as it is",
}
EXECUTOR_TYPES = {"human": "a person", "workload": "an automated job"}
EXECUTOR_PROVIDERS = {"local": "the machine that ran it"}


def ordered(car: CAR) -> list[Stage]:
    """The record's stages in the order they run. The record itself keeps them sorted by name."""
    return [stage for stage in Stage if stage in car.stages]


def stage_name(stage: Stage) -> str:
    return STAGE_NAMES[stage]


def words(table: dict[str, str], code: str) -> str:
    """The words for ``code``, or the code itself with its underscores read as spaces."""
    return table.get(code, code.replace("_", " "))


def verdict_words(verdict: Verdict) -> str:
    """The contract's words for a verdict as they read inside a sentence, with an incomplete verdict's reason."""
    word = verdict_word(verdict.value, in_sentence=True)
    return word if verdict.reason is None else f"{word} ({verdict_reason(verdict.value, verdict.reason)})"


# The sentence for a plan flag the tool did not report. The record keeps such a flag as the not-reported marker.
PLAN_FLAGS_NOT_REPORTED = {
    "plan_incomplete": "The plan does not say whether it is complete.",
    "plan_not_applyable": "The plan does not say whether it can be applied.",
}
# The tool's version, when the plan does not say it.
TOOL_VERSION_NOT_REPORTED = "version not reported by the tool"
# One sentence for each kind of plan gap a record names. A gap named after a reason uses that reason's sentence.
PLAN_GAPS = {
    "plan_incomplete": "The plan says it is not complete.",
    "plan_not_applyable": "The plan says it cannot be applied.",
    "deferred_changes": "The plan deferred some changes to a later run.",
    "related_copies_omitted": "Some related resources were left out of the evaluation input.",
    "unresolved_references": "Some references in the plan could not be resolved.",
    "settings_matched_by_inference": (
        "The plan does not show which resource some settings belong to. Each was paired with a resource by its index "
        "or key. A pairing can be wrong, so a check that reads one can have read a setting of another resource."
    ),
    "scanner_result_not_required": (
        "Some checks were not evaluated, because only a scanner can decide them. No scanner did, and the run did not "
        "require a scanner result for them."
    ),
    "value_only_a_server_supplies": (
        "Some checks could not be decided, because they require a value that only a server supplies, and no server "
        "opened this run."
    ),
    "checked_after_deployment": (
        "Some checks read a value that is known only after the deployment. They are checked again at post-verify."
    ),
}
# What a provider source gap says: why the list of resource categories may not cover some resources in scope.
PROVIDER_SOURCE_GAPS = {
    "provider_has_no_resource_categories": (
        "No check that selects resources by category can reach some resources, because their provider has no list of "
        "resource categories."
    ),
    "provider_source_not_reviewed": (
        "The list of resource categories may not describe some resources, because it was not reviewed for the source "
        "their provider comes from."
    ),
}
# What the gaps of a runtime check's reading say.
RUNTIME_GAPS = {
    "not_in_the_reading": (
        "Some resources of the unit were not in the scanner's report. No check of this stage applies to their type."
    ),
    "read_before_the_applied_identities": (
        "The scanner's report was made before the unit's applied identities document was recorded. "
        "Some resources of the unit could not be compared with that report. No check of this stage applies to their "
        "type."
    ),
    "not_in_the_reading_of_a_selected_type": (
        "Some resources of the unit were not in the scanner's report. "
        "A check this stage required applies to their type, so it could not be made on them."
    ),
    "read_before_the_applied_identities_of_a_selected_type": (
        "The scanner's report was made before the unit's applied identities document was recorded. "
        "Some resources of the unit could not be compared with that report. "
        "A check this stage required applies to their type, so it could not be made on them."
    ),
    "without_a_cloud_identifier_of_a_selected_type": (
        "Some resources in the unit's applied identities document have no cloud identifier. "
        "A check this stage required applies to their type, so it could not be made on them."
    ),
    "withheld_by_the_server_of_a_selected_type": (
        "The server did not let this check use some resources in the unit's applied identities document, because "
        "another stack, environment or unit also claims them. "
        "A check this stage required applies to their type, so it could not be made on them."
    ),
    "no_applied_identities_for_the_unit": (
        "The server sent no applied identities document for this unit, so no resource of the unit could be checked."
    ),
    "applied_identities_older_than_the_latest_apply": (
        "The server accepted a later deployment record of this unit, but no applied identities document from that run. "
        "This check used the older document, so it may have missed resources that run added or changed."
    ),
}
# What a deployment gap says.
DEPLOYMENT_GAPS = {
    "state_not_read": "The state after the apply was not read, so no outcome of the apply was checked against it.",
}


# What the report shows for a resource the record left out of the evaluation when its address was redacted.
HIDDEN_ADDRESS = "A resource whose address is redacted"
# The most characters of an address the report shows, so the words that follow it are never cut off.
MAX_SHOWN_ADDRESS = 200


def _visible(char: str) -> str:
    if char == "\\":
        return "\\\\"
    if char.isprintable():
        return char
    return f"\\u{ord(char):04x}" if ord(char) <= 0xFFFF else f"\\U{ord(char):08x}"


def shown_address(address: str | None) -> str:
    """An address as the plan wrote it, in a form a reader can see and tell apart from any other.

    The record keeps an address exactly as written, so it may hold characters that do not show, such as a
    zero-width space. Each one is written as its code, for example ``\\u200b``, and a backslash is doubled. An
    address longer than ``MAX_SHOWN_ADDRESS`` characters is cut short and ends with an ellipsis.
    """
    if address is None:
        return HIDDEN_ADDRESS
    shown = "".join(map(_visible, address))
    return shown if len(shown) <= MAX_SHOWN_ADDRESS else f"{shown[:MAX_SHOWN_ADDRESS]}…"


# The gaps that say something about the plan or about where a verdict came from, while every resource in scope
# was still evaluated. They are not a reason to say the record did not re-check everything.
DESCRIPTIVE_GAPS = frozenset({"plan_not_applyable", "settings_matched_by_inference"})


# What a plan gap counts. Every other counted gap counts evaluations.
GAP_UNITS = {
    "deferred_changes": ("change", "changes"),
    "related_copies_omitted": ("resource", "resources"),
    "unresolved_references": ("reference", "references"),
    "settings_matched_by_inference": ("pairing", "pairings"),
    "scanner_result_not_required": ("check", "checks"),
    "value_only_a_server_supplies": ("check", "checks"),
    "checked_after_deployment": ("check", "checks"),
    "not_in_the_reading": ("resource", "resources"),
    "read_before_the_applied_identities": ("resource", "resources"),
    "not_in_the_reading_of_a_selected_type": ("resource", "resources"),
    "read_before_the_applied_identities_of_a_selected_type": ("resource", "resources"),
    "without_a_cloud_identifier_of_a_selected_type": ("resource", "resources"),
    "withheld_by_the_server_of_a_selected_type": ("resource", "resources"),
}


def gap_sentence(gap: Gap) -> str:
    """The sentence for one gap a stage's coverage names, with what it counts."""
    if isinstance(gap, PlanFlagGap) and isinstance(gap.value, NotReported):
        return PLAN_FLAGS_NOT_REPORTED[gap.kind]
    if isinstance(gap, EvaluatorDidNotDecideGap):
        times = "once" if gap.count == 1 else f"{gap.count} times"
        if gap.engine == NO_ENGINE:
            return f"No evaluator was available for an assertion about a resource {times}."
        engine = engine_name(gap.engine)
        return (
            f"{engine} could not decide an assertion about a resource {times}. The result shown does not say so, "
            f"because it came from another evaluator or records another outcome. {reason_sentence(gap.reason)}"
        )
    if isinstance(gap, ProviderSourceGap):
        resources = plural(gap.count, "resource", "resources")
        return f"{PROVIDER_SOURCE_GAPS[gap.kind]} ({resources} from {gap.provider_source})"
    sentence = (
        PLAN_GAPS.get(gap.kind)
        or DEPLOYMENT_GAPS.get(gap.kind)
        or RUNTIME_GAPS.get(gap.kind)
        or reason_sentence(gap.kind)
    )
    if not isinstance(gap, CountGap):
        return sentence
    one, many = GAP_UNITS.get(gap.kind, ("evaluation", "evaluations"))
    return f"{sentence} ({plural(gap.count, one, many)})"
