"""A file the pipeline gave the CLI: read once, and digested from the same bytes."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

import pytest

from iltero.assurance.given import given_file, read_given_json
from iltero.core.exceptions import InvalidInputError


def test_a_given_file_keeps_its_bytes_and_their_digest(tmp_path: Path) -> None:
    path = tmp_path / "index.json"
    data = b'{"schemaVersion": 2}'
    given = given_file(path, data, "application/json")
    assert (given.path, given.data, given.media_type) == (path, data, "application/json")
    assert given.digest == "sha256:" + hashlib.sha256(data).hexdigest()


def test_a_given_json_file_is_read_once_with_its_document(tmp_path: Path) -> None:
    path = tmp_path / "metadata.json"
    path.write_bytes(b'{"image": "api"}')
    data, document = read_given_json(path, max_bytes=64)
    assert (data, document) == (b'{"image": "api"}', {"image": "api"})


def test_a_given_json_file_past_its_cap_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "metadata.json"
    path.write_bytes(b'{"image": "api"}')
    with pytest.raises(InvalidInputError, match="larger than 8 bytes"):
        read_given_json(path, max_bytes=8)


def test_a_given_json_file_may_not_hold_the_unknown_marker(tmp_path: Path) -> None:
    """Only the CLI writes the marker. A file from the pipeline that holds one is refused."""
    path = tmp_path / "metadata.json"
    path.write_bytes(b'{"image": {"__unknown": true, "reason": "deployment_log_incomplete"}}')
    # The message names the file. The CLI hides the user name in a path it shows, so the test matches the file name.
    with pytest.raises(
        InvalidInputError, match=re.escape(f"{path.name}: This uses a key reserved for redaction markers")
    ):
        read_given_json(path, max_bytes=1024)
