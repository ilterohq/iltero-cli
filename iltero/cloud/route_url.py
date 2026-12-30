"""The URL of a server route, with the values of its path filled in."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Final

from iltero.core.exceptions import UsageError

# A value in a path: letters, digits, the characters a URL never needs to encode, and the colon of a digest, which a URL
# allows inside a path.
_PATH_VALUE: Final = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~:")


def route_url(purpose: str, route_name: str, template: str, path: Mapping[str, str]) -> str:
    """The route's path ``template`` with its values filled in. A value outside the safe characters is refused."""
    for name, value in path.items():
        if not value or not set(value) <= _PATH_VALUE:
            raise UsageError(f"While {purpose}, {name} is not a plain identifier")
    try:
        return template.format_map(path)
    except KeyError as exc:
        raise TypeError(f"{route_name} needs the path value {exc}") from exc
