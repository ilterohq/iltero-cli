"""A registry of tools by name, which refuses two tools with one name."""

from __future__ import annotations

from typing import Protocol, TypeVar


class Named(Protocol):
    """Anything registered by its name."""

    @property
    def name(self) -> str: ...


NamedT = TypeVar("NamedT", bound=Named)


def by_name(items: tuple[NamedT, ...], kind: str) -> dict[str, NamedT]:
    """``items`` by name. The import stops if two share a name: ``kind`` says what they are, for the message."""
    registry: dict[str, NamedT] = {}
    for item in items:
        if item.name in registry:
            raise ValueError(f"two {kind} have the name {item.name!r}")
        registry[item.name] = item
    return registry
