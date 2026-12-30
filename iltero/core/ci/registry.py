"""Detecting a CI environment, and the CI system that runs it when the CLI knows that system.

Each CI system the CLI knows is a ``CiProvider`` in ``CI_PROVIDERS``. Adding
one means writing its module and adding it to that registry. Many more CI
systems exist than the CLI knows. The generic indicator list below lets the
CLI tell that it runs under CI even when it cannot name the system.
"""

from __future__ import annotations

import os
from collections.abc import Mapping

from iltero.core.ci.github import GitHubActions
from iltero.core.ci.protocol import CiOutputUnsetError, CiProvider, CiRef

__all__ = [
    "CI_PROVIDERS",
    "CiOutputUnsetError",
    "CiProvider",
    "CiRef",
    "current_ref",
    "detect_provider",
    "is_ci",
]

# Every CI system the CLI can name. The first one detected wins.
_PROVIDERS: tuple[CiProvider, ...] = (GitHubActions(),)


def _registry(providers: tuple[CiProvider, ...]) -> dict[str, CiProvider]:
    """The providers by the name each records. Two providers with one name stop the import."""
    registry: dict[str, CiProvider] = {}
    for provider in providers:
        if provider.name in registry:
            raise ValueError(f"two CI providers record the name {provider.name!r}")
        registry[provider.name] = provider
    return registry


CI_PROVIDERS: dict[str, CiProvider] = _registry(_PROVIDERS)

# Any non-empty value for any of these means the process runs under CI —
# including ``CI=false``, which some developers export to quiet other tools;
# strict mode erring towards on is the safe direction. A detected provider
# from the registry counts as well.
_CI_INDICATORS: tuple[str, ...] = (
    "CI",
    "GITLAB_CI",
    "JENKINS_URL",
    "CIRCLECI",
    "TRAVIS",
    "TF_BUILD",
    "BITBUCKET_BUILD_NUMBER",
    "BUILDKITE",
    "TEAMCITY_VERSION",
    "CODEBUILD_BUILD_ID",
    "DRONE",
    "APPVEYOR",
)


def detect_provider(environ: Mapping[str, str]) -> CiProvider | None:
    """The registered CI system that runs the process, or ``None`` if none does."""
    return next((provider for provider in CI_PROVIDERS.values() if provider.detected(environ)), None)


def current_ref(environ: Mapping[str, str]) -> CiRef | None:
    """The git ref the detected CI system reports, or ``None`` outside a known CI system."""
    provider = detect_provider(environ)
    return None if provider is None else provider.ref(environ)


def is_ci(environ: Mapping[str, str] = os.environ) -> bool:
    """Whether the process runs under a CI provider."""
    return any(environ.get(name) for name in _CI_INDICATORS) or detect_provider(environ) is not None
