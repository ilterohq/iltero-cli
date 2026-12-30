"""Terraform's backend as ``terraform init`` records it: only its type is read, and nothing else is shown."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from iltero.assurance.iac.adapters.terraform.backend import read_backend
from iltero.assurance.iac.readings import StateStore
from iltero.core.exceptions import InvalidInputError
from tests.conftest import TERRAFORM_FIXTURES

BACKENDS = TERRAFORM_FIXTURES / "backend"
HTTP_RECORD = BACKENDS / "http" / ".terraform" / "terraform.tfstate"


def _record(directory: Path, document: Any, data_dir: str = ".terraform") -> None:
    (directory / data_dir).mkdir(parents=True)
    (directory / data_dir / "terraform.tfstate").write_text(json.dumps(document), encoding="utf-8")


def _http_record() -> dict[str, Any]:
    document: dict[str, Any] = json.loads(HTTP_RECORD.read_text(encoding="utf-8"))
    return document


def test_a_remote_backend_keeps_the_state_outside_the_directory() -> None:
    assert read_backend(BACKENDS / "http", {}) == StateStore(local=False, described="the http backend")


def test_the_local_backend_keeps_the_state_in_the_directory() -> None:
    assert read_backend(BACKENDS / "local", {}) == StateStore(local=True, described="the local backend")


def test_a_configuration_with_no_backend_keeps_the_state_in_the_directory() -> None:
    assert read_backend(BACKENDS / "none", {}) == StateStore(local=True, described="no backend is recorded")


def test_a_record_that_names_no_backend_keeps_the_state_in_the_directory(tmp_path: Path) -> None:
    _record(tmp_path, {"version": 3, "terraform_version": "1.14.0", "backend": None})
    assert read_backend(tmp_path, {}).local


def test_the_data_directory_the_environment_names_is_read_from_the_working_directory(tmp_path: Path) -> None:
    _record(tmp_path, _http_record(), data_dir="tf-data")
    assert not read_backend(tmp_path, {"TF_DATA_DIR": "tf-data"}).local
    assert read_backend(tmp_path, {}).local


def test_an_absolute_data_directory_is_read_where_it_is(tmp_path: Path) -> None:
    _record(tmp_path / "elsewhere", _http_record())
    environ = {"TF_DATA_DIR": str(tmp_path / "elsewhere" / ".terraform")}
    assert not read_backend(tmp_path / "unit", environ).local


def test_an_empty_data_directory_variable_means_the_default(tmp_path: Path) -> None:
    _record(tmp_path, _http_record())
    assert not read_backend(tmp_path, {"TF_DATA_DIR": ""}).local


def test_a_record_of_another_format_version_is_refused(tmp_path: Path) -> None:
    _record(tmp_path, {**_http_record(), "version": 4})
    with pytest.raises(InvalidInputError, match="format version 3"):
        read_backend(tmp_path, {})


def test_the_in_memory_backend_loses_the_state(tmp_path: Path) -> None:
    record = _http_record()
    record["backend"]["type"] = "inmem"
    _record(tmp_path, record)
    assert read_backend(tmp_path, {}) == StateStore(local=True, described="the inmem backend")


@pytest.mark.parametrize("backend_type", [None, 7, "", "S3", "localx", "s3 "])
def test_a_backend_type_terraform_does_not_have_is_refused(tmp_path: Path, backend_type: Any) -> None:
    record = _http_record()
    record["backend"]["type"] = backend_type
    _record(tmp_path, record)
    with pytest.raises(InvalidInputError):
        read_backend(tmp_path, {})


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need a privilege on Windows")
def test_a_link_at_the_record_path_is_refused_even_when_it_leads_nowhere(tmp_path: Path) -> None:
    (tmp_path / ".terraform").mkdir()
    (tmp_path / ".terraform" / "terraform.tfstate").symlink_to(tmp_path / "missing")
    with pytest.raises(InvalidInputError, match="link"):
        read_backend(tmp_path, {})


def test_a_directory_at_the_record_path_is_refused(tmp_path: Path) -> None:
    (tmp_path / ".terraform" / "terraform.tfstate").mkdir(parents=True)
    with pytest.raises(InvalidInputError, match="not a regular file"):
        read_backend(tmp_path, {})


def test_a_backend_setting_is_never_shown(tmp_path: Path) -> None:
    secret = "-".join(["backend", "setting", "never", "shown"])
    record = _http_record()
    record["backend"]["config"]["password"] = secret
    _record(tmp_path, record)
    assert secret not in read_backend(tmp_path, {}).described
    record["backend"]["type"] = secret
    (tmp_path / ".terraform" / "terraform.tfstate").write_text(json.dumps(record), encoding="utf-8")
    with pytest.raises(InvalidInputError) as refused:
        read_backend(tmp_path, {})
    assert secret not in str(refused.value)
