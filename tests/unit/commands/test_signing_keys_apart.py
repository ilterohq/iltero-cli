"""A given signing keys file is kept apart from what a command reads: records, run folders and audit packages."""

from __future__ import annotations

from pathlib import Path

import pytest

from iltero.commands._params import signing_keys_source
from iltero.core.exceptions import UsageError
from tests.unit.cloud.signing import signing_keys_bytes, write_signing_keys


def _refused(keys: Path, *read: Path) -> None:
    with pytest.raises(UsageError, match="apart from records"):
        signing_keys_source(keys, *read).required_file()


def test_a_given_file_inside_a_record_s_folder_is_refused(tmp_path: Path) -> None:
    (tmp_path / "unit").mkdir()
    keys = write_signing_keys(tmp_path / "unit" / "keys", signing_keys_bytes())
    _refused(keys, tmp_path / "unit")


@pytest.mark.parametrize("name", ["car.json", "run-statement.json", "package.tar.gz"])
def test_a_given_file_in_the_same_folder_as_a_file_the_command_reads_is_refused(name: str, tmp_path: Path) -> None:
    keys = write_signing_keys(tmp_path / "received", signing_keys_bytes())
    (tmp_path / "received" / name).write_text("{}")
    _refused(keys, tmp_path / "received" / name)


def test_a_given_file_in_a_folder_of_its_own_beside_a_record_file_is_used(tmp_path: Path) -> None:
    (tmp_path / "car.json").write_text("{}")
    keys = write_signing_keys(tmp_path / "keys", signing_keys_bytes())
    assert signing_keys_source(keys, tmp_path / "car.json").required_file().keys


def test_a_link_into_the_record_s_folder_is_refused(tmp_path: Path) -> None:
    (tmp_path / "unit").mkdir()
    inside = write_signing_keys(tmp_path / "unit" / "keys", signing_keys_bytes())
    link = tmp_path / "keys.json"
    link.symlink_to(inside)
    _refused(link, tmp_path / "unit")


def test_a_given_file_apart_from_everything_read_is_used(tmp_path: Path) -> None:
    (tmp_path / "unit").mkdir()
    keys = write_signing_keys(tmp_path / "keys", signing_keys_bytes())
    (tmp_path / "package.tar.gz").write_bytes(b"")
    source = signing_keys_source(keys, tmp_path / "unit", tmp_path / "package.tar.gz")
    assert source.required_file().keys
