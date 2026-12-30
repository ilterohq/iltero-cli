"""Installing the pinned Checkov from the wheels of its hash lock, and checking it before each run."""

from __future__ import annotations

import shutil
from collections.abc import Callable
from pathlib import Path

import pytest
from iltero_schemas.scanners import PythonPackageLock

from iltero.assurance.scanners.pinned.checkov import (
    MAX_WHEEL_DOWNLOAD_BYTES,
    LockedWheel,
    PinnedCheckov,
    locked_wheels,
)
from iltero.assurance.scanners.pinned.host import Host
from iltero.assurance.scanners.pinned.scanner import IndexPage, NeededFile
from iltero.core.exceptions import EvaluatorError, IntegrityError
from tests.unit.assurance.scanners.pinned.fakes import HOST, checkov_release, lock_text, sha, wheel

CHECKOV = {"checkov/__init__.py": b"", "checkov/main.py": b"print('ran')\n", "checkov-1.0.dist-info/METADATA": b"x"}
HELPER = {"bc_helper/__init__.py": b"VALUE = 1\n", "bc_helper-1.0.dist-info/METADATA": b"y"}


def _setup(tmp_path: Path, text: bytes | None = None) -> tuple[PinnedCheckov, Path, Path, Path]:
    downloads = tmp_path / "downloads"
    downloads.mkdir()
    wheels = [wheel(downloads, "checkov", CHECKOV), wheel(downloads, "bc_helper", HELPER)]
    lock = lock_text(wheels) if text is None else text
    interpreter = tmp_path / "python3"
    interpreter.write_bytes(b"an interpreter")
    cache = tmp_path / "cache"
    cache.mkdir(mode=0o700)

    def read(_: PythonPackageLock) -> bytes:
        return lock

    return PinnedCheckov(checkov_release(lock), read, interpreter), downloads, cache, interpreter


def test_each_line_of_a_hash_lock_names_one_wheel_by_its_index_name() -> None:
    line = b"bc-python-hcl2==0.4.3 --hash=sha256:" + b"a" * 64 + b"  # bc_python_hcl2-0.4.3-py3-none-any.whl\n"
    assert locked_wheels(line) == (LockedWheel("bc-python-hcl2", "bc_python_hcl2-0.4.3-py3-none-any.whl", "a" * 64),)


@pytest.mark.parametrize(
    "line",
    [
        b"pkg==1.0 --hash=sha256:" + b"a" * 64 + b"  # ../pkg-1.0-py3-none-any.whl",
        b"pkg==1.0 --hash=sha256:" + b"a" * 64 + b"  # dir/pkg-1.0-py3-none-any.whl",
        b"pkg==1.0 --hash=sha256:" + b"a" * 64,
        b"pkg>=1.0 --hash=sha256:" + b"a" * 64 + b"  # pkg-1.0-py3-none-any.whl",
    ],
)
def test_a_lock_line_of_another_shape_is_refused(line: bytes) -> None:
    with pytest.raises(IntegrityError, match="not one wheel of one package"):
        locked_wheels(line)


def test_a_lock_that_names_a_wheel_twice_is_refused() -> None:
    line = b"pkg==1.0 --hash=sha256:" + b"a" * 64 + b"  # pkg-1.0-py3-none-any.whl\n"
    with pytest.raises(IntegrityError, match="names a wheel twice"):
        locked_wheels(line + line)


def test_checkov_needs_each_locked_wheel_from_its_index_page(tmp_path: Path) -> None:
    checkov, downloads, cache, _ = _setup(tmp_path)
    needed = {file.name: file for file in checkov.needed_files(HOST, cache)}
    name = "checkov-1.0-py3-none-any.whl"
    assert needed[name] == NeededFile(
        name,
        sha((downloads / name).read_bytes()),
        MAX_WHEEL_DOWNLOAD_BYTES,
        IndexPage("https://example.test/simple/checkov/"),
    )
    assert needed["bc_helper-1.0-py3-none-any.whl"].location == IndexPage("https://example.test/simple/bc-helper/")


@pytest.mark.parametrize(
    "host",
    [
        Host("linux-x86_64", "cp312", frozenset({"manylinux_2_17_x86_64"})),
        Host("linux-x86_64", "cp313", frozenset({"musllinux_1_2_x86_64"})),
        Host("linux-x86_64", None, frozenset({"manylinux_2_17_x86_64"})),
        Host("darwin-aarch64", "cp313", frozenset({"manylinux_2_17_x86_64"})),
    ],
)
def test_a_host_no_lock_covers_stops_with_exit_4(tmp_path: Path, host: Host) -> None:
    checkov, _, cache, _ = _setup(tmp_path)
    with pytest.raises(EvaluatorError, match="has no hash lock"):
        checkov.needed_files(host, cache)


def test_a_lock_whose_digest_differs_from_the_pin_is_refused(tmp_path: Path) -> None:
    checkov, _, cache, _ = _setup(tmp_path)
    other = PinnedCheckov(checkov_release(b"x"), lambda _: b"y", tmp_path / "python3")
    with pytest.raises(IntegrityError, match="does not have the digest the pin gives"):
        other.needed_files(HOST, cache)


def test_an_installed_checkov_needs_no_download(tmp_path: Path) -> None:
    checkov, downloads, cache, _ = _setup(tmp_path)
    checkov.install(HOST, downloads, cache)
    assert checkov.needed_files(HOST, cache) == ()


def test_the_installed_checkov_runs_under_this_interpreter_from_the_unpacked_packages(tmp_path: Path) -> None:
    checkov, downloads, cache, interpreter = _setup(tmp_path)
    installed = checkov.install(HOST, downloads, cache)
    assert installed.program == interpreter
    assert installed.program_sha256 == sha(b"an interpreter")
    assert (installed.version, installed.platform, installed.python_version) == ("3.4.3", HOST.platform, "cp313")
    assert installed.digest == sha(
        lock_text([downloads / "bc_helper-1.0-py3-none-any.whl", downloads / "checkov-1.0-py3-none-any.whl"])
    )
    (folder,) = (cache / "scanners" / "checkov").iterdir()
    assert installed.run_values == {"packages_folder": str(folder / "packages")}
    assert installed.run_file_names == {} and installed.exit_codes_when_ran == {0, 1}
    assert checkov.installed(HOST, cache) == installed


def _installed_folder(cache: Path) -> Path:
    (folder,) = (cache / "scanners" / "checkov").iterdir()
    return folder


def test_installing_again_keeps_the_installed_copy(tmp_path: Path) -> None:
    checkov, downloads, cache, _ = _setup(tmp_path)
    first = checkov.install(HOST, downloads, cache)
    shutil.rmtree(downloads)
    assert checkov.install(HOST, downloads, cache) == first


def test_another_interpreter_is_installed_in_another_folder(tmp_path: Path) -> None:
    checkov, downloads, cache, interpreter = _setup(tmp_path)
    checkov.install(HOST, downloads, cache)
    interpreter.write_bytes(b"a newer interpreter")
    with pytest.raises(EvaluatorError, match="iltero scanners install --change-type iac --stage plan"):
        checkov.installed(HOST, cache)


def test_a_checkov_not_installed_stops_the_stage_with_exit_4(tmp_path: Path) -> None:
    checkov, _, cache, _ = _setup(tmp_path)
    with pytest.raises(EvaluatorError, match="not installed in the cache"):
        checkov.installed(HOST, cache)


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        (lambda f: (f / "packages" / "evil.pth").write_bytes(b"import os"), "packages/evil.pth is not a file"),
        (lambda f: (f / "packages" / "checkov" / "main.py").write_bytes(b"x"), "has changed since it was unpacked"),
        (lambda f: (f / "packages" / "bc_helper" / "__init__.py").unlink(), "bc_helper/__init__.py is missing"),
        (
            lambda f: (f / "wheels" / "checkov-1.0-py3-none-any.whl").write_bytes(b"x"),
            "does not have the expected digest",
        ),
        (lambda f: (f / "wheels" / "checkov-1.0-py3-none-any.whl").unlink(), "checkov-1.0-py3-none-any.whl is missing"),
        (
            lambda f: (f / "wheels" / "extra-1.0-py3-none-any.whl").write_bytes(b"x"),
            "extra-1.0-py3-none-any.whl is not",
        ),
        (lambda f: (f / "notes.txt").write_bytes(b"x"), "notes.txt is not part of the pinned release"),
    ],
)
def test_a_changed_installed_copy_stops_the_stage_and_the_install_with_exit_9(
    tmp_path: Path, change: Callable[[Path], object], problem: str
) -> None:
    checkov, downloads, cache, _ = _setup(tmp_path)
    checkov.install(HOST, downloads, cache)
    change(_installed_folder(cache))
    with pytest.raises(IntegrityError, match=problem):
        checkov.installed(HOST, cache)
    # What to do is checked in test_scanner.py, apart from the length of this test's cache path.
    with pytest.raises(IntegrityError):
        checkov.install(HOST, downloads, cache)


def test_a_downloaded_wheel_of_another_digest_installs_nothing(tmp_path: Path) -> None:
    checkov, downloads, cache, _ = _setup(tmp_path)
    (downloads / "bc_helper-1.0-py3-none-any.whl").write_bytes(b"x")
    with pytest.raises(IntegrityError, match="does not have the expected digest"):
        checkov.install(HOST, downloads, cache)
    assert list((cache / "scanners" / "checkov").iterdir()) == []


def test_two_wheels_that_give_one_file_install_nothing(tmp_path: Path) -> None:
    downloads = tmp_path / "downloads"
    downloads.mkdir()
    wheels = [wheel(downloads, "checkov", CHECKOV), wheel(downloads, "bc_helper", {"checkov/main.py": b"other"})]
    (tmp_path / "other").mkdir()
    checkov, _, cache, _ = _setup(tmp_path / "other", lock_text(wheels))
    with pytest.raises(IntegrityError, match="Two wheels give the same file"):
        checkov.install(HOST, downloads, cache)
    assert list((cache / "scanners" / "checkov").iterdir()) == []
