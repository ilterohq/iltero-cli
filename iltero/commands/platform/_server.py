"""What every command that talks to the server needs: the server's address."""

from __future__ import annotations

from iltero.cloud.transport import linked_server_url
from iltero.config.schema import PlatformConfig
from iltero.core.settings import IlteroSettings


def api_url(link: PlatformConfig) -> str:
    """The server's API, from ``ILTERO_API_URL``, when it is the server ``link`` names. Raise otherwise."""
    return linked_server_url(IlteroSettings().api_url, link)
