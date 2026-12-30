"""A storage held in memory, which answers as ``ObjectReader`` says, and the run used by the tests."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass, field

from iltero.assurance.car.storage_fetch.expected import Expected
from iltero.assurance.car.storage_fetch.objects import (
    ObjectAbsentError,
    ObjectDeletedError,
    ObjectNotReadError,
    StoredBytes,
    StoredVersion,
    StoredVersions,
)
from iltero.assurance.car.storage_fetch.wanted import WantedFile, wanted_file

RUN = "0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43"


def digest_of(content: bytes) -> str:
    return f"sha256:{hashlib.sha256(content).hexdigest()}"


def wanted(content: bytes, path: str = "units/root/plan/a.json", *, sizes: tuple[int, ...] | None = None) -> WantedFile:
    named = (len(content),) if sizes is None else sizes
    return wanted_file(RUN, digest_of(content), path, named, {Expected.CITED_FILE})


@dataclass
class MemoryReader:
    """``objects`` holds the latest bytes of each key. ``older`` holds earlier versions, newest first, as
    ``(version id, bytes)``."""

    objects: Mapping[str, bytes] = field(default_factory=dict)
    older: Mapping[str, list[tuple[str, bytes]]] = field(default_factory=dict)
    deleted: frozenset[str] = frozenset()
    failures: Mapping[str, str] = field(default_factory=dict)
    listing_failure: str | None = None
    version_failures: frozenset[str] = frozenset()
    more: bool = False
    asked: list[str] = field(default_factory=list)
    listed: list[str] = field(default_factory=list)
    read_versions: list[str] = field(default_factory=list)
    provider: str = "memory"
    location: str = "memory://kept/"

    def latest(self, key: str, most: int) -> StoredBytes:
        self.asked.append(key)
        if key in self.failures:
            raise ObjectNotReadError(self.failures[key])
        if key in self.deleted:
            raise ObjectDeletedError
        if key not in self.objects:
            raise ObjectAbsentError
        return StoredBytes(self.objects[key][:most], "latest")

    def versions(self, key: str) -> StoredVersions:
        self.listed.append(key)
        if self.listing_failure is not None:
            raise ObjectNotReadError(self.listing_failure)
        held = self.older.get(key, [])
        return StoredVersions(tuple(StoredVersion(name, len(data)) for name, data in held), self.more)

    def version(self, key: str, version_id: str, most: int) -> StoredBytes:
        self.read_versions.append(version_id)
        if version_id in self.version_failures:
            raise ObjectNotReadError("AccessDenied")
        return StoredBytes(dict(self.older[key])[version_id][:most], version_id)
