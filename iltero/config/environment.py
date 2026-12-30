"""Which environment the current git ref maps to.

``environments.<name>.git_ref`` in the project configuration names a branch,
a tag, or a pattern. A ``branch`` rule matches only a branch ref and a
``tag`` rule only a tag ref — a tag named like a protected branch must not
select the branch's environment. A pattern is matched against the bare
name, whatever its kind, and must match the whole of it, with a bounded
engine: one pattern may not run longer than its own budget and all patterns
together may not exceed a total budget, because patterns come from a file a
pull request can edit. Either budget running out is an error, never a
guess. Several rules may match one ref: a branch can deploy to several
environments, for example when it promotes a change from staging to
production. Exactly one match selects that environment. Several matches
are never resolved by order. The environment must then be named.

The ref comes from ``--current-git-ref`` when it is given. Otherwise it comes from the
CI system that runs the job, which knows which ref its event stands for.
The result carries the matched rule and where the ref came from, so a
record can say how the environment was chosen.
"""

from __future__ import annotations

import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal

from iltero.config.schema import PATTERN_TOTAL_BUDGET_SECONDS, EnvironmentConfig, GitRef, match_pattern
from iltero.core.ci import CiRef
from iltero.core.exceptions import UsageError
from iltero.core.validation import validate_branch_name

_BRANCH_PREFIX = "refs/heads/"
_TAG_PREFIX = "refs/tags/"

RefType = Literal["branch", "tag", "unknown"]
# The source of a ref given with ``--current-git-ref``. A CI system names its own sources.
OVERRIDE_SOURCE = "override"


@dataclass(frozen=True)
class RefName:
    """A bare branch or tag name, what type of ref it is, and where it was read from."""

    name: str
    type: RefType
    source: str


@dataclass(frozen=True)
class EnvironmentMatch:
    """The environment chosen, the rule that chose it and the ref it was chosen for."""

    name: str
    git_ref: GitRef
    ref: RefName


def resolve_ref_name(*, ref_override: str | None, ci_ref: CiRef | None) -> RefName | None:
    """The ref to match, or ``None`` if neither the override nor the CI system determines one.

    A bare override is of unknown type. The ``refs/heads/`` and ``refs/tags/``
    prefixes name the type.
    """
    if ref_override:
        return _classify(ref_override, OVERRIDE_SOURCE, bare_type="unknown")
    if ci_ref is None:
        return None
    return _classify(ci_ref.ref, ci_ref.source, bare_type=ci_ref.bare_type)


def _classify(ref: str, source: str, *, bare_type: RefType | None) -> RefName | None:
    ref_type: RefType
    if ref.startswith(_BRANCH_PREFIX):
        name, ref_type = ref[len(_BRANCH_PREFIX) :], "branch"
    elif ref.startswith(_TAG_PREFIX):
        name, ref_type = ref[len(_TAG_PREFIX) :], "tag"
    elif bare_type is None:
        return None
    else:
        name, ref_type = ref, bare_type
    return RefName(validate_branch_name(name, field="ref"), ref_type, source)


def resolve_environment(
    environments: Mapping[str, EnvironmentConfig], ref: RefName, *, remedy: str
) -> EnvironmentMatch | None:
    """The one environment whose rule matches ``ref``; ``None`` if none does.

    Raise a usage error when several do: the ref deploys to each of them, so the environment must be named.
    ``remedy`` says how the caller's user names it.
    """
    found = _matches(environments, ref)
    if len(found) > 1:
        names = ", ".join(match.name for match in found)
        kind = "ref" if ref.type == "unknown" else f"{ref.type} ref"
        raise UsageError(f"The {kind} {ref.name!r} matches several environments: {names}. {remedy}")
    return found[0] if found else None


def _matches(environments: Mapping[str, EnvironmentConfig], ref: RefName) -> list[EnvironmentMatch]:
    """Every environment whose rule matches ``ref``, in file order."""
    found: list[EnvironmentMatch] = []
    deadline = time.monotonic() + PATTERN_TOTAL_BUDGET_SECONDS
    for name, environment in environments.items():
        rule = environment.git_ref
        try:
            if rule.type == "pattern":
                matched = match_pattern(rule.name, ref.name, deadline)
            else:
                matched = rule.name == ref.name and ref.type in (rule.type, "unknown")
        except ValueError as exc:
            raise UsageError(str(exc)) from exc
        if matched:
            found.append(EnvironmentMatch(name, rule, ref))
    return found
