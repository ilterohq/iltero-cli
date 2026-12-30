"""The wheel build hook vendors the pinned opa only when the release workflow asks."""

from __future__ import annotations

import hashlib
import stat
import sys
from pathlib import Path
from typing import Any

import pytest

import hatch_build

TAG = "manylinux_2_17_x86_64.manylinux2014_x86_64"


def _hook(tmp_path: Path, target: str = "wheel") -> hatch_build.VendorOpaHook:
    build_dir = tmp_path / "build"
    build_dir.mkdir(exist_ok=True)
    return hatch_build.VendorOpaHook(str(tmp_path), {}, None, None, str(build_dir), target)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in hatch_build._ALL:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def assets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    binary = tmp_path / "opa_linux_amd64_static"
    binary.write_bytes(b"ELF")
    binary.chmod(0o644)
    licence = tmp_path / "LICENSE"
    licence.write_text("Apache-2.0")
    monkeypatch.setenv(hatch_build.BINARY_ENV, str(binary))
    monkeypatch.setenv(hatch_build.DIGEST_ENV, hashlib.sha256(b"ELF").hexdigest().upper())
    monkeypatch.setenv(hatch_build.LICENSE_ENV, str(licence))
    monkeypatch.setenv(hatch_build.LICENSE_DIGEST_ENV, hashlib.sha256(b"Apache-2.0").hexdigest())
    monkeypatch.setenv(hatch_build.TAG_ENV, TAG)
    return binary, licence


def test_no_op_without_the_variables(tmp_path: Path) -> None:
    build_data: dict[str, Any] = {}
    _hook(tmp_path).initialize("standard", build_data)
    assert build_data == {}


def test_partial_variables_are_refused(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv(hatch_build.BINARY_ENV, str(tmp_path / "opa"))
    with pytest.raises(RuntimeError, match="must be set together"):
        _hook(tmp_path).initialize("standard", {})


def test_vendors_a_staged_copy_into_a_platform_wheel(tmp_path: Path, assets: tuple[Path, Path]) -> None:
    binary, _licence = assets
    build_data: dict[str, Any] = {}
    _hook(tmp_path).initialize("standard", build_data)
    included = build_data["force_include"]
    staged = [Path(source) for source, target in included.items() if target == "iltero/_vendor/opa"][0]
    assert staged != binary and staged.read_bytes() == b"ELF"
    if sys.platform != "win32":  # Windows reports no execute bit
        assert stat.S_IMODE(staged.stat().st_mode) == 0o755
        assert stat.S_IMODE(binary.stat().st_mode) == 0o644  # the input is never mutated
    assert set(included.values()) == {"iltero/_vendor/opa", "iltero/_vendor/OPA-LICENSE"}
    assert build_data["pure_python"] is False
    assert build_data["tag"] == f"py3-none-{TAG}"


def test_a_digest_mismatch_is_refused(
    tmp_path: Path, assets: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(hatch_build.DIGEST_ENV, "0" * 64)
    with pytest.raises(RuntimeError, match="digest"):
        _hook(tmp_path).initialize("standard", {})


@pytest.mark.parametrize("tag", ["any", "py3-none-win_amd64", "linux_x86_64", "macosx_11_0_arm64"])
def test_unknown_tags_are_refused(
    tmp_path: Path, assets: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch, tag: str
) -> None:
    monkeypatch.setenv(hatch_build.TAG_ENV, tag)
    with pytest.raises(RuntimeError, match="must be one of"):
        _hook(tmp_path).initialize("standard", {})


def test_windows_wheels_get_an_exe(tmp_path: Path, assets: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(hatch_build.TAG_ENV, "win_amd64")
    build_data: dict[str, Any] = {}
    _hook(tmp_path).initialize("standard", build_data)
    assert "iltero/_vendor/opa.exe" in build_data["force_include"].values()


def test_the_sdist_is_never_touched(tmp_path: Path, assets: tuple[Path, Path]) -> None:
    build_data: dict[str, Any] = {}
    _hook(tmp_path, target="sdist").initialize("standard", build_data)
    assert build_data == {}


@pytest.mark.parametrize("relative", [True, False])
def test_paths_must_be_absolute_regular_files(
    tmp_path: Path, assets: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch, relative: bool
) -> None:
    monkeypatch.setenv(hatch_build.BINARY_ENV, "relative/opa" if relative else str(tmp_path / "missing"))
    with pytest.raises(RuntimeError, match="absolute path to a regular file"):
        _hook(tmp_path).initialize("standard", {})


def test_supported_tags_are_the_release_set() -> None:
    assert hatch_build.SUPPORTED_TAGS == {
        "manylinux_2_17_x86_64.manylinux2014_x86_64",
        "manylinux_2_17_aarch64.manylinux2014_aarch64",
        "musllinux_1_2_x86_64",
        "musllinux_1_2_aarch64",
        "macosx_13_0_arm64",
        "macosx_13_0_x86_64",
        "win_amd64",
    }


def test_a_licence_digest_mismatch_is_refused(
    tmp_path: Path, assets: tuple[Path, Path], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(hatch_build.LICENSE_DIGEST_ENV, "0" * 64)
    with pytest.raises(RuntimeError, match="licence's digest"):
        _hook(tmp_path).initialize("standard", {})


def test_an_editable_wheel_is_never_vendored_into(tmp_path: Path, assets: tuple[Path, Path]) -> None:
    build_data: dict[str, Any] = {}
    _hook(tmp_path).initialize("editable", build_data)
    assert build_data == {}


def test_finalize_removes_the_staging_directory(tmp_path: Path, assets: tuple[Path, Path]) -> None:
    hook = _hook(tmp_path)
    build_data: dict[str, Any] = {}
    hook.initialize("standard", build_data)
    staged = Path(next(iter(build_data["force_include"])))
    assert staged.exists()
    hook.finalize("standard", build_data, str(tmp_path / "x.whl"))
    assert not staged.parent.exists()
