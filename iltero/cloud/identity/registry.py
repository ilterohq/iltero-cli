"""The CI systems the CLI can ask for an identity token, by name. Adding one adds a module and a line here."""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from iltero.cloud.identity.github import GITHUB_ACTIONS
from iltero.cloud.identity.protocol import IdTokenSource

ID_TOKEN_SOURCES: Final[Mapping[str, IdTokenSource]] = MappingProxyType({GITHUB_ACTIONS.name: GITHUB_ACTIONS})
# How a job gets the permission to ask for a token, on each of these CI systems.
PERMISSION_ADVICE: Final = " ".join(source.permission_advice for source in ID_TOKEN_SOURCES.values())
