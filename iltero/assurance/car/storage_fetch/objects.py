"""What reading one object back from the organization's storage gives, in terms that name no provider.

A storage provider implements ``ObjectReader``. It answers about one exact key at a time, and never gives a key back.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


class ObjectAbsentError(Exception):
    """The storage says it holds no object at the key."""


class ObjectDeletedError(Exception):
    """The storage says the latest version of the key is a deletion. Earlier versions may still be held."""


class ObjectNotReadError(Exception):
    """The key could not be read. ``reason`` says why and never repeats the provider's own message."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class StoredBytes:
    """The bytes read of one version of an object, cut at the most the caller asked for."""

    content: bytes
    version_id: str | None


@dataclass(frozen=True)
class StoredVersion:
    """One earlier or latest version of a key that holds bytes, with the size the storage lists for it."""

    version_id: str
    size: int


@dataclass(frozen=True)
class StoredVersions:
    """The versions of one exact key, newest first. ``more`` says there are versions that were not looked at."""

    versions: tuple[StoredVersion, ...]
    more: bool


class ObjectReader(Protocol):
    """Reads objects under one location of one provider."""

    @property
    def provider(self) -> str:
        """The provider's name."""
        ...

    @property
    def location(self) -> str:
        """The URI prefix the reader reads under."""
        ...

    def latest(self, key: str, most: int) -> StoredBytes:
        """At most ``most`` bytes of the latest version of ``key``, which is relative to the location.

        Raise ``ObjectAbsentError``, ``ObjectDeletedError`` or ``ObjectNotReadError``.
        """
        ...

    def versions(self, key: str) -> StoredVersions:
        """The versions of exactly ``key``. Raise ``ObjectNotReadError``."""
        ...

    def version(self, key: str, version_id: str, most: int) -> StoredBytes:
        """At most ``most`` bytes of one version of ``key``. Raise ``ObjectNotReadError``."""
        ...
