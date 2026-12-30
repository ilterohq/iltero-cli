"""Whether a project is linked to a server, and what that allows.

A project is linked when its ``.iltero/config.yml`` has a ``platform`` section.
Without one, nothing that needs a server can run. Such a project still
checks its assertions and writes and verifies its records, all locally. So
the CLI refuses an upload, closing a run, and the pre-deploy stage, which
reads the reply only a server gives.
"""

from __future__ import annotations

from collections.abc import Mapping

from iltero.config.load import CONFIG_DIR, CONFIG_FILE, LoadedConfig
from iltero.config.schema import PlatformConfig
from iltero.core.console import print_warning
from iltero.core.exceptions import UsageError


def link_of(config: LoadedConfig | None) -> PlatformConfig | None:
    """The project's link to a server, or ``None`` when it has none."""
    return None if config is None else config.config.platform


# What a user adds to link a project, named in every refusal.
_HOW_TO_LINK = "a platform section with api_url, organization_id and stack_id"


def _no_link(config: LoadedConfig | None) -> str:
    """Why the project is not linked to a server, and how to link it."""
    if config is None:
        return (
            f"No {CONFIG_DIR}/{CONFIG_FILE} was found, so the project is not linked to one. "
            f"Run iltero init, then add {_HOW_TO_LINK}."
        )
    return f"{config.path} has no platform section, so the project is not linked to one. Add {_HOW_TO_LINK}."


def warn_of_a_missing_link(config: LoadedConfig | None, api_url: str | None) -> None:
    """Warn when the job names a server's API and the project is not linked to a server.

    Only a linked project uses that address. A job that sets it for a project without a link was most likely meant to
    check in a run the server opens.
    """
    if api_url is None or link_of(config) is not None:
        return
    print_warning(
        f"ILTERO_API_URL names a server, but this check does not use it. {_no_link(config)} "
        "If the project needs no server, unset ILTERO_API_URL."
    )


def require_link(config: LoadedConfig | None, what: str) -> PlatformConfig:
    """The project's link to a server. Refuse ``what`` when the project has none."""
    link = link_of(config)
    if link is None:
        raise UsageError(f"{what[:1].upper()}{what[1:]} requires a server. {_no_link(config)}")
    return link


def refuse_server_use(config: LoadedConfig | None, used: Mapping[str, bool]) -> None:
    """Refuse the first thing in ``used`` that is in use and needs a server, when the project is not linked."""
    if link_of(config) is not None:
        return
    for what, in_use in used.items():
        if in_use:
            raise UsageError(f"{what[:1].upper()}{what[1:]} requires a server. {_no_link(config)}")
