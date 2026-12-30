"""Environment detection from the git ref, with bounded pattern matching."""

from __future__ import annotations

import time
from collections.abc import Mapping
from unittest.mock import Mock

import pytest

from iltero.config import environment as env_mod
from iltero.config import schema as schema_mod
from iltero.config.environment import EnvironmentMatch, RefName, resolve_environment, resolve_ref_name
from iltero.config.schema import EnvironmentConfig
from iltero.core.ci import CiRef
from iltero.core.exceptions import UsageError


def _envs(**refs: tuple[str, str]) -> dict[str, EnvironmentConfig]:
    return {
        name: EnvironmentConfig.model_validate({"git_ref": {"type": kind, "name": value}})
        for name, (kind, value) in refs.items()
    }


def _name(*, ref_override: str | None = None, ci_ref: CiRef | None = None) -> RefName | None:
    return resolve_ref_name(ref_override=ref_override, ci_ref=ci_ref)


def _branch(name: str) -> RefName:
    return RefName(name, "branch", "push")


# What the caller says to do when several environments match; each command says its own.
REMEDY = "Name one."


def _resolve(environments: Mapping[str, EnvironmentConfig], ref: RefName) -> EnvironmentMatch | None:
    return resolve_environment(environments, ref, remedy=REMEDY)


class TestResolveRefName:
    def test_bare_override_is_of_unknown_kind(self) -> None:
        assert _name(ref_override="feature/x") == RefName("feature/x", "unknown", "override")

    @pytest.mark.parametrize(
        ("override", "expected"),
        [
            ("refs/heads/main", RefName("main", "branch", "override")),
            ("refs/tags/v1", RefName("v1", "tag", "override")),
        ],
    )
    def test_override_with_a_prefix_names_the_kind(self, override: str, expected: RefName) -> None:
        assert _name(ref_override=override) == expected

    def test_override_must_be_a_portable_name(self) -> None:
        with pytest.raises(UsageError):
            _name(ref_override="main\n::error::x")

    def test_the_override_wins_over_the_ci_ref(self) -> None:
        ci_ref = CiRef("refs/heads/dev", "push", bare_type=None)
        assert _name(ref_override="main", ci_ref=ci_ref) == RefName("main", "unknown", "override")

    def test_without_an_override_or_a_ci_ref_the_ref_is_undeterminable(self) -> None:
        assert _name() is None

    @pytest.mark.parametrize(
        ("ref", "expected"),
        [("refs/heads/main", RefName("main", "branch", "push")), ("refs/tags/v1.2", RefName("v1.2", "tag", "push"))],
    )
    def test_a_full_ci_ref_names_its_kind_and_keeps_its_source(self, ref: str, expected: RefName) -> None:
        assert _name(ci_ref=CiRef(ref, "push", bare_type=None)) == expected

    def test_a_bare_ci_ref_takes_the_kind_the_ci_system_gives(self) -> None:
        ci_ref = CiRef("main", "pull_request_base", bare_type="branch")
        assert _name(ci_ref=ci_ref) == RefName("main", "branch", "pull_request_base")

    def test_a_bare_ci_ref_without_a_kind_is_undeterminable(self) -> None:
        assert _name(ci_ref=CiRef("main", "push", bare_type=None)) is None

    def test_a_ci_ref_must_be_a_portable_name(self) -> None:
        with pytest.raises(UsageError):
            _name(ci_ref=CiRef("refs/heads/main\n::error::x", "push", bare_type=None))


class TestResolveEnvironment:
    def test_branch_match_returns_the_rule_and_the_ref(self) -> None:
        envs = _envs(prod=("branch", "main"))
        match = _resolve(envs, _branch("main"))
        assert match == EnvironmentMatch("prod", envs["prod"].git_ref, _branch("main"))

    def test_tag_match(self) -> None:
        assert _resolve(_envs(rel=("tag", "v1")), RefName("v1", "tag", "push")).name == "rel"  # type: ignore[union-attr]

    def test_a_tag_never_selects_a_branch_environment(self) -> None:
        """A tag can be pushed with fewer rights than a protected branch; the rule kinds are not interchangeable."""
        assert _resolve(_envs(prod=("branch", "main")), RefName("main", "tag", "push")) is None
        assert _resolve(_envs(rel=("tag", "v1")), RefName("v1", "branch", "push")) is None

    def test_an_override_of_unknown_kind_matches_either(self) -> None:
        assert _resolve(_envs(prod=("branch", "main")), RefName("main", "unknown", "override")) is not None
        assert _resolve(_envs(rel=("tag", "v1")), RefName("v1", "unknown", "override")) is not None

    def test_branch_is_an_exact_match_not_a_pattern(self) -> None:
        assert _resolve(_envs(prod=("branch", "main")), _branch("main2")) is None
        assert _resolve(_envs(prod=("branch", "ma.n")), _branch("main")) is None

    def test_pattern_must_match_the_whole_name(self) -> None:
        envs = _envs(rel=("pattern", "release/.*"))
        assert _resolve(envs, _branch("release/1.0")) is not None
        assert _resolve(envs, _branch("xrelease/1.0")) is None

    def test_pattern_matches_a_tag_as_well_as_a_branch(self) -> None:
        envs = _envs(rel=("pattern", "v[0-9.]+"))
        assert _resolve(envs, RefName("v1.2", "tag", "push")) is not None

    def test_alternation_must_still_match_the_whole_ref(self) -> None:
        envs = _envs(dev=("pattern", "dev|feature/.*"))
        assert _resolve(envs, _branch("dev")) is not None
        assert _resolve(envs, _branch("feature/x")) is not None
        assert _resolve(envs, _branch("devx")) is None

    def test_a_ref_several_rules_match_must_be_named_and_is_never_picked_by_order(self) -> None:
        """A branch that promotes a change deploys to each environment it maps to."""
        envs = _envs(staging=("branch", "main"), production=("branch", "main"))
        with pytest.raises(UsageError, match="matches several environments: staging, production"):
            _resolve(envs, _branch("main"))

    def test_two_patterns_that_both_match_are_several_matches(self) -> None:
        envs = _envs(a=("pattern", "release/.*"), b=("pattern", "release/1.*"))
        with pytest.raises(UsageError, match="several environments: a, b"):
            _resolve(envs, _branch("release/1"))

    def test_a_bare_ref_a_branch_rule_and_a_tag_rule_both_match_must_be_named(self) -> None:
        """A ref given without its kind matches either kind, so a branch and a tag rule of one name both match it."""
        envs = _envs(b=("branch", "v1"), t=("tag", "v1"))
        with pytest.raises(UsageError, match="ref 'v1' matches several environments: b, t. Name one."):
            _resolve(envs, RefName("v1", "unknown", "override"))
        assert _resolve(envs, RefName("v1", "tag", "push")).name == "t"  # type: ignore[union-attr]

    def test_the_one_rule_that_matches_selects_its_environment(self) -> None:
        envs = _envs(staging=("branch", "main"), production=("branch", "main"), dev=("pattern", "feature/.*"))
        assert _resolve(envs, _branch("feature/x")).name == "dev"  # type: ignore[union-attr]

    def test_no_match(self) -> None:
        assert _resolve(_envs(prod=("branch", "main")), _branch("feature/x")) is None

    def test_no_environments_is_no_match(self) -> None:
        assert _resolve({}, _branch("main")) is None

    def test_redos_shaped_pattern_resolves_fast_without_hanging(self) -> None:
        envs = _envs(bad=("pattern", "(a+)+$"))
        started = time.monotonic()
        assert _resolve(envs, _branch("a" * 40 + "!")) is None
        assert time.monotonic() - started < schema_mod.PATTERN_TOTAL_BUDGET_SECONDS + 1

    def test_a_single_slow_pattern_fails_closed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A rule that could not be evaluated must not let a later rule win instead."""
        monkeypatch.setattr(schema_mod.regex, "fullmatch", Mock(side_effect=TimeoutError))
        with pytest.raises(UsageError, match="took too long"):
            _resolve(_envs(slow=("pattern", "release/.*"), late=("pattern", ".*")), _branch("release/1"))

    def test_exhausted_total_budget_fails_closed(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(env_mod, "PATTERN_TOTAL_BUDGET_SECONDS", -1.0)
        with pytest.raises(UsageError, match="took too long"):
            _resolve(_envs(rel=("pattern", "release/.*")), _branch("release/1"))

    def test_budget_does_not_block_exact_matches(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(env_mod, "PATTERN_TOTAL_BUDGET_SECONDS", -1.0)
        assert _resolve(_envs(prod=("branch", "main")), _branch("main")) is not None
