"""The signing keys file: read only when a key is needed, once, and refused when it cannot be trusted."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
from iltero_schemas.canonical import digest
from iltero_schemas.trust import MAX_SIGNING_KEYS_FILE_BYTES
from iltero_schemas.vectors.vector_signing_keys import VECTOR_SIGNING_KEYS_FILE

from iltero.assurance.bundle.signing_keys import SigningKeysSource, record_keys, record_signing_keys_file
from iltero.assurance.car.loaded_record import load_record
from iltero.core.exceptions import InvalidInputError, UsageError
from tests.signing_keys_helper import trust_keys
from tests.unit.assurance.car.conftest import sample_record_folder
from tests.unit.cloud.signing import KEY_ID, signing_keys_bytes, write_signing_keys

NOW = "2026-12-01T00:00:00Z"
EXPIRED_AT = "2026-11-15T00:00:00Z"


def _source(path: Path | None, *, option_offered: bool = True) -> SigningKeysSource:
    return SigningKeysSource(path, option_offered=option_offered)


def _file(tmp_path: Path, content: bytes | None = None) -> Path:
    return write_signing_keys(tmp_path / "keys", signing_keys_bytes() if content is None else content)


def test_the_file_given_lists_the_keys_and_has_the_digest_of_its_bytes(tmp_path: Path) -> None:
    path = _file(tmp_path)
    source = _source(path)
    assert set(source.keys()) == {KEY_ID}
    assert source.required_file().file_digest == digest(path.read_bytes())
    assert source.path == path


def test_with_no_file_there_is_no_key() -> None:
    source = _source(None)
    assert source.file() is None and source.keys() == {}


def test_the_file_is_not_read_until_a_key_is_needed(tmp_path: Path) -> None:
    """A local run never checks what a server signed, so a broken or missing file never stops it."""
    _source(tmp_path / "missing.json")


def test_the_file_is_read_once(tmp_path: Path) -> None:
    path = _file(tmp_path)
    source = _source(path)
    first = source.file()
    path.unlink()
    assert source.file() is first


def test_a_development_signing_keys_file_is_refused_by_the_reader_itself(tmp_path: Path) -> None:
    path = _file(tmp_path, VECTOR_SIGNING_KEYS_FILE.read_bytes())
    with pytest.raises(InvalidInputError, match="development key"):
        _source(path).file()


@pytest.mark.parametrize("content", [b"not json", b"{}"])
def test_a_file_the_contract_refuses_is_an_invalid_input(content: bytes, tmp_path: Path) -> None:
    with pytest.raises(InvalidInputError, match="not a signing keys file this CLI accepts"):
        _source(_file(tmp_path, content)).file()


def test_a_missing_file_is_an_invalid_input(tmp_path: Path) -> None:
    with pytest.raises(InvalidInputError, match="cannot open"):
        _source(tmp_path / "missing.json").file()


def test_a_folder_is_an_invalid_input(tmp_path: Path) -> None:
    with pytest.raises(InvalidInputError, match="not a regular file"):
        _source(tmp_path).file()


@pytest.mark.skipif(sys.platform == "win32", reason="creating a symbolic link needs a privilege on Windows")
def test_a_link_is_refused(tmp_path: Path) -> None:
    link = tmp_path / "link.json"
    link.symlink_to(_file(tmp_path))
    with pytest.raises(InvalidInputError, match="is a link"):
        _source(link).file()


def test_a_file_larger_than_the_contract_allows_is_refused(tmp_path: Path) -> None:
    path = _file(tmp_path, b" " * (MAX_SIGNING_KEYS_FILE_BYTES + 1))
    with pytest.raises(InvalidInputError, match=f"larger than {MAX_SIGNING_KEYS_FILE_BYTES} bytes"):
        _source(path).file()


@pytest.mark.skipif(sys.platform == "win32", reason="the profile's access list decides who may write on Windows")
def test_a_file_a_group_can_write_is_refused(tmp_path: Path) -> None:
    path = _file(tmp_path)
    os.chmod(path, 0o620)
    with pytest.raises(InvalidInputError, match="Another user could replace this file, so the CLI does not trust it"):
        _source(path).file()


@pytest.mark.parametrize("character", ["\x1b", "\u202e", "\x85", "\u200b"])
def test_a_path_holding_a_control_character_is_refused(tmp_path: Path, character: str) -> None:
    with pytest.raises(InvalidInputError, match="control character"):
        _source(tmp_path / f"keys{character}.json").file()


@pytest.mark.parametrize(
    ("option_offered", "named"),
    [(True, "--signing-keys-file or ILTERO_SIGNING_KEYS_FILE"), (False, "with ILTERO_SIGNING_KEYS_FILE")],
)
def test_a_command_that_needs_a_file_names_only_what_the_user_can_use(option_offered: bool, named: str) -> None:
    with pytest.raises(UsageError, match=named):
        _source(None, option_offered=option_offered).required_file()


def test_a_decision_needs_a_file_that_has_not_expired(tmp_path: Path) -> None:
    path = _file(tmp_path, signing_keys_bytes(expires_at=EXPIRED_AT))
    with pytest.raises(InvalidInputError, match=f"expired at {EXPIRED_AT}"):
        _source(path).current_file(NOW)
    assert _source(path).required_file().expires_at == EXPIRED_AT


def test_a_decision_takes_a_file_that_is_still_current(tmp_path: Path) -> None:
    source = _source(_file(tmp_path, signing_keys_bytes(expires_at="2027-01-01T00:00:00Z")))
    assert source.current_file(NOW) is source.file()


def _repository(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    repository = tmp_path / "repository"
    repository.mkdir(mode=0o700)
    subprocess.run(["git", "init", "--quiet", str(repository)], check=True)
    monkeypatch.chdir(repository)
    return write_signing_keys(repository / "keys", signing_keys_bytes())


def test_in_ci_a_file_inside_the_repository_is_a_usage_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = _repository(tmp_path, monkeypatch)
    monkeypatch.setenv("CI", "true")
    with pytest.raises(UsageError, match="inside the git repository"):
        _source(path).file()
    with pytest.raises(UsageError, match="inside the git repository"):
        _source(path.relative_to(Path.cwd().resolve())).file()


@pytest.mark.skipif(sys.platform == "win32", reason="making a link needs a privilege on Windows")
def test_in_ci_a_link_inside_the_repository_is_refused_although_it_leads_outside(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repository = _repository(tmp_path, monkeypatch).parent.parent
    outside = write_signing_keys(tmp_path / "outside", signing_keys_bytes())
    (repository / "link.json").symlink_to(outside)
    (repository / "linked-folder").symlink_to(outside.parent)
    monkeypatch.setenv("CI", "true")
    for path in (repository / "link.json", repository / "linked-folder" / outside.name, Path("link.json")):
        with pytest.raises(UsageError, match="inside the git repository"):
            _source(path).file()


def test_outside_ci_a_file_inside_the_repository_is_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert _source(_repository(tmp_path, monkeypatch)).file() is not None


def test_the_record_of_a_local_run_never_opens_the_file(tmp_path: Path) -> None:
    record = load_record(sample_record_folder("iac/local_run.json", tmp_path / "record"))
    source = _source(tmp_path / "missing.json")
    assert record_signing_keys_file(record.car, source) is None
    assert record_keys(record.car, source) == {}


def test_the_record_of_a_run_a_server_opened_reads_the_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    record = load_record(sample_record_folder("iac/tracked_run_deployed.json", tmp_path / "record"))
    file = trust_keys(monkeypatch)
    source = _source(_file(tmp_path))
    assert record_signing_keys_file(record.car, source) == file
