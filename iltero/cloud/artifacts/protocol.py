"""What every storage provider gives the CLI, in terms that name no cloud.

The server names the run's storage in each run answer: a folder in a
bucket of the customer's own cloud account, and a date to lock each file
until. The pipeline stores each file there with its own cloud role, never with
an Iltero credential. Each file is one object, named by the hex digest of its
bytes, so a reader of the record finds each file by the digest the record
names.

``storage fetch`` reads the same files back with the reader's own credentials.

Each cloud implements ``StorageProvider``, keyed by the ``provider`` the server
names in the run's storage.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol, runtime_checkable

from iltero.assurance.car.storage_fetch.objects import ObjectReader
from iltero.cloud.models.artifact_store import ArtifactStore


@dataclass(frozen=True)
class ArtifactFile:
    """One file to store: its path under ``--out``, the hex SHA-256 of its bytes, its media type, the bytes, and the
    name it is kept by below the run's folder of the storage (``<hex digest>/<path>``)."""

    path: str
    hex_digest: str
    media_type: str
    content: bytes
    name: str


class Stored(StrEnum):
    """What storing one file did."""

    STORED = "stored"
    # A file of that name was there already, locked at least until the storage's date. Its content is not compared:
    # the pipeline's role may not read stored files.
    ALREADY_STORED = "already_stored"
    # A file of that name was there already, and its lock was extended to the storage's date.
    LOCK_EXTENDED = "lock_extended"


@runtime_checkable
class StorageProvider(Protocol):
    """A cloud that storage can be in."""

    @property
    def provider(self) -> str:
        """The cloud's name, as the server names it for the storage."""
        ...

    @property
    def uri_scheme(self) -> str:
        """How a location of this provider starts, such as ``scheme://``."""
        ...

    @property
    def location_example(self) -> str:
        """What a location of this provider looks like, with placeholders."""
        ...

    def reader(self, location: str, bucket_owner: str | None) -> ObjectReader:
        """A reader of the files under ``location``, with the caller's own credentials. Nothing is sent yet.

        ``bucket_owner`` names the account expected to own the bucket; ``None`` means the caller's own. Raise
        ``UsageError`` for a location or an owner this provider cannot use, and ``EvaluatorError`` when its client is
        not installed.
        """
        ...

    def check_installed(self) -> None:
        """Raise ``UsageError`` when this cloud's client is not installed, saying how to install it."""
        ...

    def store(self, store: ArtifactStore, files: Sequence[ArtifactFile]) -> list[Stored]:
        """Store each of ``files`` in ``store``, in order, locked until the storage's date. Return what each one did.

        Raise ``RecordNotSavedError`` when a file could not be stored.
        """
        ...
