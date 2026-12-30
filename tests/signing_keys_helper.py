"""The one place the tests choose which signing keys a check trusts.

The CLI refuses a development key. A test that checks the contract's vectors therefore replaces the CLI's one reader of
a signing keys file, and gives the setting a copy of the vectors' development file.
"""

from __future__ import annotations

import tempfile
from collections.abc import Mapping
from functools import cache
from pathlib import Path

import pytest
from iltero_schemas.trust import SigningKey, SigningKeysFile
from iltero_schemas.vectors.vector_reports import vector_reader_signing_keys_file
from iltero_schemas.vectors.vector_signing_keys import VECTOR_SIGNING_KEYS_FILE

from iltero.assurance.bundle import signing_keys
from iltero.assurance.bundle.signing_keys import SIGNING_KEYS_FILE_SETTING, SigningKeysSource
from iltero.core.settings import IlteroSettings


@cache
def given_signing_keys_file() -> Path:
    """A private copy of the vectors' development file, outside every repository, as a user would keep their file."""
    path = Path(tempfile.mkdtemp(prefix="iltero-signing-keys-")) / "signing-keys.json"
    path.write_bytes(VECTOR_SIGNING_KEYS_FILE.read_bytes())
    path.chmod(0o600)
    return path


def trust_keys(monkeypatch: pytest.MonkeyPatch, keys: Mapping[str, SigningKey] | None = None) -> SigningKeysFile:
    """Give every check of the test a signing keys file that lists ``keys``, the vectors' own keys by default. The
    file it gives has the digest the vector records name."""
    return give_signing_keys_file(monkeypatch, vector_reader_signing_keys_file(keys))


def give_signing_keys_file(monkeypatch: pytest.MonkeyPatch, file: SigningKeysFile) -> SigningKeysFile:
    """Give every check of the test the signing keys file ``file``, as read."""
    monkeypatch.setattr(signing_keys, "read_given_file", lambda data: file)
    monkeypatch.setenv(SIGNING_KEYS_FILE_SETTING, str(given_signing_keys_file()))
    return file


def signing_keys_source() -> SigningKeysSource:
    """The source a command of the test would hold: the file the setting names, which ``trust_keys`` gives."""
    return SigningKeysSource(IlteroSettings().signing_keys_file, option_offered=True)
