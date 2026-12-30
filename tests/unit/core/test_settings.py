"""Settings come from ``ILTERO_*`` only: no file, no defaults, no credentials."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from iltero.core.settings import IlteroSettings

_FIELDS = ("api_url", "scratch_dir", "opa_path", "cache_dir")


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (*_FIELDS, "token"):
        monkeypatch.delenv(f"ILTERO_{name.upper()}", raising=False)


def test_unset_is_none_for_every_field() -> None:
    settings = IlteroSettings()
    assert all(getattr(settings, name) is None for name in _FIELDS)


def test_values_are_read_from_the_environment(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("ILTERO_API_URL", "https://api.example")
    monkeypatch.setenv("ILTERO_SCRATCH_DIR", str(tmp_path / "state"))
    settings = IlteroSettings()
    assert settings.api_url == "https://api.example"
    assert settings.scratch_dir == tmp_path / "state"


@pytest.mark.parametrize("name", ["SCRATCH_DIR", "OPA_PATH", "API_URL"])
def test_empty_variable_is_unset_not_the_current_directory(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    """A workflow forwarding an absent optional input yields an empty string."""
    monkeypatch.setenv(f"ILTERO_{name}", "")
    assert getattr(IlteroSettings(), name.lower()) is None


def test_no_env_file_is_ever_read() -> None:
    assert IlteroSettings.model_config["env_file"] is None


@pytest.mark.parametrize("name", ["token", "id_token"])
def test_credentials_are_not_settings_fields(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    monkeypatch.setenv(f"ILTERO_{name.upper()}", "value-that-must-not-land")
    settings = IlteroSettings()
    assert name not in IlteroSettings.model_fields
    assert "value-that-must-not-land" not in repr(settings)
    assert "value-that-must-not-land" not in str(settings.model_dump())


@pytest.mark.skipif(sys.platform == "win32", reason="Windows reads environment names without regard to case")
def test_a_lower_case_variable_never_takes_the_place_of_the_upper_case_one(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A job may set a lower-case name earlier. The value given by the exact name is the one read."""
    monkeypatch.setenv("iltero_cache_dir", str(tmp_path / "elsewhere"))
    monkeypatch.setenv("ILTERO_CACHE_DIR", str(tmp_path / "cache"))
    assert IlteroSettings().cache_dir == tmp_path / "cache"
    monkeypatch.delenv("ILTERO_CACHE_DIR")
    assert IlteroSettings().cache_dir is None


@pytest.mark.parametrize("name", ["cache_dir", "CACHE_DIR"])
def test_a_variable_without_the_prefix_is_never_read(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, name: str
) -> None:
    monkeypatch.setenv(name, str(tmp_path / "cache"))
    assert IlteroSettings().cache_dir is None
