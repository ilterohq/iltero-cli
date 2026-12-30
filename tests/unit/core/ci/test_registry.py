"""CI detection from generic indicator variables and from the registry of CI providers."""

from __future__ import annotations

from collections.abc import Mapping

import pytest

from iltero.core.ci.registry import (
    _CI_INDICATORS,
    _PROVIDERS,
    CI_PROVIDERS,
    CiProvider,
    CiRef,
    _registry,
    current_ref,
    detect_provider,
    is_ci,
)

# The variable GitHub Actions sets in every job. The registry detects it.
_GITHUB_MARKER = "GITHUB_ACTIONS"


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (*_CI_INDICATORS, _GITHUB_MARKER):
        monkeypatch.delenv(name, raising=False)


def test_no_indicator_means_not_ci() -> None:
    assert is_ci() is False


@pytest.mark.parametrize("name", _CI_INDICATORS)
def test_any_indicator_means_ci(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    monkeypatch.setenv(name, "true")
    assert is_ci() is True


def test_an_empty_indicator_does_not_count(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CI", "")
    assert is_ci() is False


def test_a_detected_provider_means_ci(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(_GITHUB_MARKER, "true")
    assert is_ci() is True


def test_is_ci_reads_the_environment_it_is_given() -> None:
    assert is_ci({"CI": "true"}) is True
    assert is_ci({_GITHUB_MARKER: "true"}) is True
    assert is_ci({}) is False


class TestRegistry:
    @pytest.mark.parametrize("key", CI_PROVIDERS)
    def test_every_entry_satisfies_the_protocol(self, key: str) -> None:
        assert isinstance(CI_PROVIDERS[key], CiProvider)

    def test_every_provider_is_registered_once_under_its_recorded_name(self) -> None:
        assert len(CI_PROVIDERS) == len(_PROVIDERS)
        assert all(key == provider.name for key, provider in CI_PROVIDERS.items())

    def test_format_values_are_unique(self) -> None:
        formats = [provider.cli_format for provider in CI_PROVIDERS.values()]
        assert len(set(formats)) == len(formats)

    def test_two_providers_with_one_name_are_refused(self) -> None:
        with pytest.raises(ValueError, match="two CI providers record the name 'fake'"):
            _registry((_Fake(detected=False), _Fake(detected=True)))

    def test_github_actions_is_registered(self) -> None:
        assert "github_actions" in CI_PROVIDERS


class _Fake:
    """A CI system that reports a fixed ref."""

    name = "fake"
    cli_format = "fake-format"
    display_name = "Fake CI"
    output_target = "nowhere"
    counts_attempts = False

    def __init__(self, detected: bool) -> None:
        self._detected = detected

    def detected(self, environ: Mapping[str, str]) -> bool:
        return self._detected

    def run_id(self, environ: Mapping[str, str]) -> str | None:
        return None

    def ref(self, environ: Mapping[str, str]) -> CiRef | None:
        return CiRef("refs/heads/main", "push", bare_type=None)

    def attempt(self, environ: Mapping[str, str]) -> int | None:
        return None

    def repository(self, environ: Mapping[str, str]) -> str | None:
        return None

    def pull_request(self, environ: Mapping[str, str]) -> str | None:
        return None

    def started_by_pull_request(self, environ: Mapping[str, str]) -> bool:
        return False

    def mask(self, value: str) -> None:
        return None

    def check_output(self, environ: Mapping[str, str]) -> None:
        return None

    def write_output(self, environ: Mapping[str, str], name: str, value: str) -> None:
        return None


class TestDetection:
    def test_no_provider_outside_ci(self) -> None:
        assert detect_provider({}) is None
        assert current_ref({}) is None

    def test_the_first_detected_provider_wins(self, monkeypatch: pytest.MonkeyPatch) -> None:
        first, second = _Fake(detected=False), _Fake(detected=True)
        monkeypatch.setattr("iltero.core.ci.registry.CI_PROVIDERS", {"a": first, "b": second})
        assert detect_provider({}) is second

    def test_the_current_ref_comes_from_the_detected_provider(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("iltero.core.ci.registry.CI_PROVIDERS", {"fake": _Fake(detected=True)})
        assert current_ref({}) == CiRef("refs/heads/main", "push", bare_type=None)
