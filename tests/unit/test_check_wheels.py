"""The distribution check knows exactly what a shipped wheel may carry."""

from __future__ import annotations

import dataclasses
import hashlib
import io
import tarfile
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import MappingProxyType

import check_wheels
import pytest
from iltero_schemas.opa import OPA_RELEASE_PIN
from iltero_schemas.pin_values import WAITING_PERIOD

BINARY = b"ELF-not-really"
LICENCE = b"Apache-2.0 text"
TAG = "manylinux_2_17_x86_64.manylinux2014_x86_64"
EXACT = "Requires-Dist: iltero-schemas==0.1.0\n"
LOCAL = "Requires-Dist: iltero-schemas @ file:///builder/iltero-schemas\n"


@pytest.fixture(autouse=True)
def _pinned(monkeypatch: pytest.MonkeyPatch) -> None:
    """The test binary is "pinned" for the two platforms the tests build."""
    digest = hashlib.sha256(BINARY).hexdigest()
    binaries = {key: dataclasses.replace(entry, sha256=digest) for key, entry in OPA_RELEASE_PIN.binaries.items()}
    monkeypatch.setattr(
        check_wheels, "OPA_RELEASE_PIN", dataclasses.replace(OPA_RELEASE_PIN, binaries=MappingProxyType(binaries))
    )
    monkeypatch.setattr(check_wheels, "OPA_LICENSE_SHA256", hashlib.sha256(LICENCE).hexdigest())


def _wheel(
    dist: Path,
    tag: str = TAG,
    *,
    vendored: dict[str, bytes] | None = None,
    wheel_tags: list[str] | None = None,
    requires: str = EXACT,
) -> Path:
    pure = tag == "any"
    if vendored is None and not pure:
        vendored = {"iltero/_vendor/opa": BINARY, "iltero/_vendor/OPA-LICENSE": LICENCE}
    if wheel_tags is None:
        wheel_tags = ["py3-none-any"] if pure else [f"py3-none-{t}" for t in tag.split(".")]
    path = dist / f"iltero_cli-0.1.0-py3-none-{tag}.whl"
    with zipfile.ZipFile(path, "w") as whl:
        whl.writestr("iltero/__init__.py", "")
        for name, data in (vendored or {}).items():
            whl.writestr(name, data)
        purelib = "true" if pure else "false"
        whl.writestr(
            "iltero_cli-0.1.0.dist-info/WHEEL",
            f"Wheel-Version: 1.0\nRoot-Is-Purelib: {purelib}\n" + "".join(f"Tag: {t}\n" for t in wheel_tags),
        )
        whl.writestr("iltero_cli-0.1.0.dist-info/METADATA", f"Name: iltero-cli\n{requires}")
    return path


def _sdist(dist: Path, *, requires: str = EXACT, extra: str | None = None) -> Path:
    path = dist / "iltero_cli-0.1.0.tar.gz"
    with tarfile.open(path, "w:gz") as tar:
        for name, data in {"iltero_cli-0.1.0/PKG-INFO": f"Name: iltero-cli\n{requires}".encode()}.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        if extra:
            info = tarfile.TarInfo(extra)
            tar.addfile(info, io.BytesIO(b""))
    return path


def _run(dist: Path, *args: str) -> int:
    return check_wheels.main([str(dist), *args])


def test_a_correct_set_passes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _wheel(tmp_path)
    _wheel(tmp_path, "any")
    _sdist(tmp_path)
    assert _run(tmp_path) == 0
    assert capsys.readouterr().out == "wheels: ok\n"


def test_a_compressed_tag_is_expanded_like_the_builder_does(tmp_path: Path) -> None:
    _wheel(tmp_path, wheel_tags=["py3-none-manylinux_2_17_x86_64"])
    assert _run(tmp_path) == 1


def test_a_binary_off_the_pin_is_refused(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _wheel(tmp_path, vendored={"iltero/_vendor/opa": b"other", "iltero/_vendor/OPA-LICENSE": LICENCE})
    assert _run(tmp_path) == 1
    assert "does not match the pin" in capsys.readouterr().err


def test_a_licence_off_the_pin_is_refused(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _wheel(tmp_path, vendored={"iltero/_vendor/opa": BINARY, "iltero/_vendor/OPA-LICENSE": b"MIT"})
    assert _run(tmp_path) == 1
    assert "licence digest" in capsys.readouterr().err


def test_extra_vendored_files_are_refused(tmp_path: Path) -> None:
    _wheel(
        tmp_path,
        vendored={"iltero/_vendor/opa": BINARY, "iltero/_vendor/OPA-LICENSE": LICENCE, "iltero/_vendor/x": b""},
    )
    assert _run(tmp_path) == 1


def test_the_pure_wheel_and_sdist_carry_nothing(tmp_path: Path) -> None:
    _wheel(tmp_path, "any", vendored={"iltero/_vendor/opa": BINARY})
    assert _run(tmp_path) == 1
    for stale in tmp_path.glob("*.whl"):
        stale.unlink()
    _wheel(tmp_path)
    _sdist(tmp_path, extra="iltero_cli-0.1.0/iltero/_vendor/opa")
    assert _run(tmp_path) == 1


def test_a_windows_wheel_vendors_opa_exe(tmp_path: Path) -> None:
    _wheel(tmp_path, "win_amd64", vendored={"iltero/_vendor/opa.exe": BINARY, "iltero/_vendor/OPA-LICENSE": LICENCE})
    assert _run(tmp_path) == 0


def test_published_requires_an_exact_pin_and_no_local_path(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _wheel(tmp_path, requires=LOCAL)
    _sdist(tmp_path, requires="Requires-Dist: iltero-schemas>=0.1\n")
    assert _run(tmp_path) == 0
    assert _run(tmp_path, "--published") == 1
    err = capsys.readouterr().err
    assert "depends on a local path" in err and "one exact published version" in err


def _evaluator_public_for(monkeypatch: pytest.MonkeyPatch, age: timedelta) -> None:
    published = (datetime.now(UTC) - age).strftime("%Y-%m-%dT%H:%M:%SZ")
    pin = dataclasses.replace(check_wheels.OPA_RELEASE_PIN, published_at=published)
    monkeypatch.setattr(check_wheels, "OPA_RELEASE_PIN", pin)


def test_an_evaluator_still_in_its_waiting_period_is_not_published(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _wheel(tmp_path)
    _evaluator_public_for(monkeypatch, WAITING_PERIOD - timedelta(hours=1))
    assert _run(tmp_path) == 0
    assert _run(tmp_path, "--published") == 1
    assert "has been public for less than 14 days" in capsys.readouterr().err


def test_an_evaluator_past_its_waiting_period_may_be_published(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _wheel(tmp_path)
    _evaluator_public_for(monkeypatch, WAITING_PERIOD)
    assert _run(tmp_path, "--published") == 0


def test_an_evaluator_may_be_published_from_the_second_its_waiting_period_ends(monkeypatch: pytest.MonkeyPatch) -> None:
    pin = dataclasses.replace(check_wheels.OPA_RELEASE_PIN, version="9.9.9", published_at="2026-01-01T00:00:00Z")
    monkeypatch.setattr(check_wheels, "OPA_RELEASE_PIN", pin)
    allowed_from = datetime(2026, 1, 15, tzinfo=UTC)
    assert check_wheels._evaluator_age_problems(allowed_from) == []
    (problem,) = check_wheels._evaluator_age_problems(allowed_from - timedelta(seconds=1))
    assert problem.startswith("opa 9.9.9 ") and problem.endswith("from 2026-01-15T00:00:00+00:00")


def test_no_wheel_is_a_failure(tmp_path: Path) -> None:
    assert _run(tmp_path) == 1
