"""Running a pinned scanner under its limits. A stand-in scanner is this Python interpreter running a short script."""

from __future__ import annotations

import dataclasses
import logging
import os
import sys
from pathlib import Path
from types import MappingProxyType

import pytest

from iltero.assurance.scanners.pinned import InstalledScanner, pinned_run
from iltero.assurance.scanners.pinned.filling import FilledScannerRun
from iltero.assurance.scanners.pinned.pinned_run import (
    DatabaseRunFailedError,
    RunLimits,
    ScannerRunFailedError,
    read_output_file,
    require_database_files,
    run_database,
    run_pinned,
)
from iltero.core.exceptions import EvaluatorError, IntegrityError
from iltero.core.fs import sha256_of
from iltero.core.subprocess import THIS_INTERPRETER

LIMITS = RunLimits(timeout_seconds=30.0, memory_bytes=2 * 1024 * 1024 * 1024, max_stdout_bytes=1024)


def _scanner(program_sha256: str | None = None) -> InstalledScanner:
    return InstalledScanner(
        tool="trivy",
        version="0.76.2",
        digest="b" * 64,
        platform="darwin-aarch64",
        python_version=None,
        program=THIS_INTERPRETER,
        program_sha256=program_sha256 or sha256_of(THIS_INTERPRETER),
        run_values=MappingProxyType({}),
        run_file_names=MappingProxyType({}),
        exit_codes_when_ran=frozenset({0}),
    )


def _filled(
    tmp_path: Path,
    script: str,
    files: dict[str, str] | None = None,
    *,
    working_folder_files: dict[str, str] | None = None,
    output_files: tuple[str, ...] = (),
) -> FilledScannerRun:
    work = tmp_path / "work"
    work.mkdir(mode=0o700, exist_ok=True)
    return FilledScannerRun(
        arguments=("-I", "-c", script),
        environment=MappingProxyType({}),
        files=MappingProxyType(files or {}),
        working_folder=str(work),
        working_folder_files=MappingProxyType(working_folder_files or {}),
        output_files=output_files,
        database_files=(),
        network=None,
    )


def test_the_run_s_files_are_written_before_the_scanner_starts_and_its_output_and_exit_code_come_back(
    tmp_path: Path,
) -> None:
    config = tmp_path / "config.yaml"
    script = f"import sys; print(open({str(config)!r}).read(), end=''); sys.exit(3)"
    finished = run_pinned(_scanner(), _filled(tmp_path, script, {str(config): "pinned"}), LIMITS)
    assert (finished.returncode, finished.stdout) == (3, b"pinned")


def test_the_scanner_s_error_output_is_never_kept(tmp_path: Path) -> None:
    finished = run_pinned(_scanner(), _filled(tmp_path, "import sys; sys.stderr.write('password=hunter2')"), LIMITS)
    assert "hunter2" not in repr(finished) and not hasattr(finished, "stderr")


def test_output_larger_than_the_cap_stops_the_stage_with_exit_4(tmp_path: Path) -> None:
    with pytest.raises(ScannerRunFailedError, match="more than 1024 bytes of output"):
        run_pinned(_scanner(), _filled(tmp_path, "print('x' * 4096)"), LIMITS)


def test_a_scanner_that_runs_too_long_stops_the_stage_with_exit_4(tmp_path: Path) -> None:
    quick = RunLimits(timeout_seconds=1.0, memory_bytes=LIMITS.memory_bytes, max_stdout_bytes=LIMITS.max_stdout_bytes)
    with pytest.raises(ScannerRunFailedError, match="did not finish within 1 seconds"):
        run_pinned(_scanner(), _filled(tmp_path, "import time; time.sleep(30)"), quick)


@pytest.mark.skipif(sys.platform == "win32", reason="Windows stops a process without a signal")
def test_a_scanner_stopped_by_a_signal_stops_the_stage_with_exit_4(tmp_path: Path) -> None:
    with pytest.raises(ScannerRunFailedError, match="stopped by signal"):
        run_pinned(_scanner(), _filled(tmp_path, "import os, signal; os.kill(os.getpid(), signal.SIGTERM)"), LIMITS)


def test_a_program_whose_digest_changed_is_not_started(tmp_path: Path) -> None:
    marker = tmp_path / "started"
    with pytest.raises(IntegrityError, match="does not match the expected digest"):
        run_pinned(_scanner("0" * 64), _filled(tmp_path, f"open({str(marker)!r}, 'w')"), LIMITS)
    assert not marker.exists()


def test_the_run_s_working_folder_files_are_there_before_the_scanner_starts(tmp_path: Path) -> None:
    filled = _filled(tmp_path, "print(repr(open('empty-ignore').read()))", working_folder_files={"empty-ignore": ""})
    assert run_pinned(_scanner(), filled, LIMITS).stdout.strip() == b"''"


def test_a_file_the_scanner_writes_in_its_working_folder_is_read_up_to_its_cap(tmp_path: Path) -> None:
    filled = _filled(tmp_path, "open('packages.json', 'w').write('12345')", output_files=("packages.json",))
    run_pinned(_scanner(), filled, LIMITS)
    assert read_output_file(_scanner(), filled, "packages.json", 5) == b"12345"
    with pytest.raises(ScannerRunFailedError, match="more than 4 bytes in packages.json"):
        read_output_file(_scanner(), filled, "packages.json", 4)


def test_a_missing_output_file_gives_no_report(tmp_path: Path) -> None:
    filled = _filled(tmp_path, "pass", output_files=("packages.json",))
    run_pinned(_scanner(), filled, LIMITS)
    assert read_output_file(_scanner(), filled, "packages.json", 1024) is None


@pytest.mark.skipif(sys.platform == "win32", reason="creating a link needs a special right on Windows")
def test_an_output_file_that_is_a_link_gives_no_report(tmp_path: Path) -> None:
    (tmp_path / "elsewhere.json").write_text("{}")
    filled = _filled(tmp_path, "pass", output_files=("packages.json",))
    (Path(filled.working_folder) / "packages.json").symlink_to(tmp_path / "elsewhere.json")
    assert read_output_file(_scanner(), filled, "packages.json", 1024) is None


def test_only_a_file_the_run_names_can_be_read_as_its_output(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="does not write a file named"):
        read_output_file(_scanner(), _filled(tmp_path, "pass"), "packages.json", 1024)


def test_a_database_run_that_does_not_exit_0_stops_the_stage_and_never_shows_the_scanner_s_output(
    tmp_path: Path,
) -> None:
    run_database(_scanner(), _filled(tmp_path, "print('imported')"), LIMITS)
    script = "import sys; print('hunter2'); sys.stderr.write('hunter2'); sys.exit(1)"
    with pytest.raises(DatabaseRunFailedError, match="ended with exit code 1") as caught:
        run_database(_scanner(), _filled(tmp_path, script), LIMITS)
    assert "hunter2" not in str(caught.value)


DATABASE_FILES = ("db/metadata.json", "db/trivy.db", "java-db/trivy-java.db")


def _database(tmp_path: Path) -> Path:
    folder = tmp_path / "database"
    for name in DATABASE_FILES:
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text("content")
    return folder


def test_a_database_folder_with_exactly_its_files_is_accepted(tmp_path: Path) -> None:
    require_database_files(_scanner(), _database(tmp_path), DATABASE_FILES)


def test_a_missing_database_file_is_refused(tmp_path: Path) -> None:
    folder = _database(tmp_path)
    (folder / "db" / "trivy.db").unlink()
    with pytest.raises(EvaluatorError, match="db/trivy.db is missing"):
        require_database_files(_scanner(), folder, DATABASE_FILES)


def test_a_database_folder_that_was_never_filled_is_refused(tmp_path: Path) -> None:
    with pytest.raises(EvaluatorError, match="cannot read the vulnerability database"):
        require_database_files(_scanner(), tmp_path / "absent", DATABASE_FILES)


@pytest.mark.parametrize("extra", ["db/trivy.db.partial", "left/over.json"])
def test_a_file_the_database_runs_do_not_list_is_refused(tmp_path: Path, extra: str) -> None:
    folder = _database(tmp_path)
    (folder / extra).parent.mkdir(exist_ok=True)
    (folder / extra).write_text("partial")
    with pytest.raises(EvaluatorError, match=f"{extra} is not expected"):
        require_database_files(_scanner(), folder, DATABASE_FILES)


def test_an_empty_folder_the_database_runs_do_not_need_is_refused(tmp_path: Path) -> None:
    folder = _database(tmp_path)
    (folder / "tmp").mkdir()
    with pytest.raises(EvaluatorError, match="tmp is not expected"):
        require_database_files(_scanner(), folder, DATABASE_FILES)


@pytest.mark.skipif(sys.platform == "win32", reason="creating a link needs a special right on Windows")
@pytest.mark.parametrize("linked", ["db/trivy.db", "java-db"])
def test_a_link_in_a_database_folder_is_refused(tmp_path: Path, linked: str) -> None:
    folder = _database(tmp_path)
    (folder / linked).rename(tmp_path / "moved")
    (folder / linked).symlink_to(tmp_path / "moved")
    with pytest.raises(EvaluatorError, match=f"{linked} is not a plain file or folder"):
        require_database_files(_scanner(), folder, DATABASE_FILES)


def test_a_database_run_that_runs_too_long_stops_the_stage_as_a_failed_scan_never_does(tmp_path: Path) -> None:
    quick = dataclasses.replace(LIMITS, timeout_seconds=1.0)
    with pytest.raises(DatabaseRunFailedError, match="did not finish") as caught:
        run_database(_scanner(), _filled(tmp_path, "import time; time.sleep(30)"), quick)
    assert not isinstance(caught.value, ScannerRunFailedError)


def test_a_scanner_that_cannot_start_is_not_a_failed_scan(tmp_path: Path) -> None:
    filled = dataclasses.replace(_filled(tmp_path, "pass"), working_folder=str(tmp_path / "absent"))
    with pytest.raises(EvaluatorError, match="cannot start") as caught:
        run_pinned(_scanner(), filled, LIMITS)
    assert not isinstance(caught.value, ScannerRunFailedError)


def test_a_run_that_needs_its_network_blocked_is_not_started(tmp_path: Path) -> None:
    marker = tmp_path / "started"
    filled = dataclasses.replace(_filled(tmp_path, f"open({str(marker)!r}, 'w')"), network="blocked")
    with pytest.raises(EvaluatorError, match="requires blocked network access"):
        run_pinned(_scanner(), filled, LIMITS)
    assert not marker.exists()


def test_a_database_folder_is_never_checked_against_no_files(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="the files its database runs list"):
        require_database_files(_scanner(), tmp_path, ())


def test_a_long_list_of_wrong_database_files_is_cut_short(tmp_path: Path) -> None:
    folder = _database(tmp_path)
    for number in range(12):
        (folder / "db" / f"extra-{number:02}").write_text("")
    with pytest.raises(EvaluatorError, match="extra-09 is not expected and 2 more"):
        require_database_files(_scanner(), folder, DATABASE_FILES)


def test_a_folder_where_a_database_file_should_be_is_refused(tmp_path: Path) -> None:
    folder = _database(tmp_path)
    (folder / "db" / "trivy.db").unlink()
    (folder / "db" / "trivy.db").mkdir()
    with pytest.raises(EvaluatorError, match="db/trivy.db is missing; db/trivy.db is not expected"):
        require_database_files(_scanner(), folder, DATABASE_FILES)


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no named pipes in folders, and links need a right")
def test_a_named_pipe_and_a_link_to_the_whole_folder_are_refused(tmp_path: Path) -> None:
    folder = _database(tmp_path)
    (tmp_path / "linked").symlink_to(folder)
    with pytest.raises(EvaluatorError, match="it is not a plain folder"):
        require_database_files(_scanner(), tmp_path / "linked", DATABASE_FILES)
    os.mkfifo(folder / "db" / "pipe")
    with pytest.raises(EvaluatorError, match="db/pipe is not a plain file or folder"):
        require_database_files(_scanner(), folder, DATABASE_FILES)


@pytest.mark.parametrize(
    ("system", "available", "warnings"), [("linux", False, 1), ("linux", True, 0), ("darwin", False, 0)]
)
def test_a_linux_system_without_isolation_is_named_once(
    system: str, available: bool, warnings: int, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    pinned_run._warn_once_without_isolation.cache_clear()
    monkeypatch.setattr(sys, "platform", system)
    monkeypatch.setattr(pinned_run, "isolation_available", lambda: available)
    monkeypatch.setattr(logging.getLogger("iltero"), "propagate", True)
    with caplog.at_level(logging.WARNING):
        pinned_run._warn_once_without_isolation()
        pinned_run._warn_once_without_isolation()
    pinned_run._warn_once_without_isolation.cache_clear()
    assert sum("does not support program isolation" in record.message for record in caplog.records) == warnings
