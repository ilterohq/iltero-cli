"""A stdout that closed before the CLI wrote to it ends the command with exit 7, whatever printer was writing.

Each command runs in its own process, because the exit code a closed stream gives is decided as the process ends.
The read end of the pipe is closed before the command starts, so its first write fails.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from iltero.core.exit_codes import ExitCode

_ENTRY = "from iltero.cli import cli_main; cli_main()"


def _run_with_a_closed(stream: str, tmp_path: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    read, write = os.pipe()
    os.close(read)
    closed_stdout = stream == "stdout"
    try:
        return subprocess.run(  # noqa: S603 - the test's own interpreter, with fixed arguments
            [sys.executable, "-c", _ENTRY, *args],
            stdout=write if closed_stdout else subprocess.DEVNULL,
            stderr=subprocess.PIPE if closed_stdout else write,
            cwd=tmp_path,
            env={**os.environ, "HOME": str(tmp_path)},
            check=False,
            timeout=60,
        )
    finally:
        os.close(write)


def _exit_code_with_stdout_closed(tmp_path: Path, *args: str) -> tuple[int, str]:
    done = _run_with_a_closed("stdout", tmp_path, *args)
    return done.returncode, done.stderr.decode("utf-8", "replace")


@pytest.mark.skipif(sys.platform == "win32", reason="a closed pipe is reported differently on Windows")
@pytest.mark.parametrize(
    "args",
    [
        ("--version",),
        ("units", "list"),
        ("units", "list", "--format", "json"),
        ("evaluator", "pin"),
    ],
)
def test_a_closed_stdout_exits_7_and_says_so_on_stderr(tmp_path: Path, args: tuple[str, ...]) -> None:
    code, err = _exit_code_with_stdout_closed(tmp_path, *args)
    assert code == ExitCode.RECORD_NOT_SAVED, err
    assert "The output stream closed" in err


@pytest.mark.skipif(sys.platform == "win32", reason="a closed pipe is reported differently on Windows")
def test_a_closed_stderr_keeps_the_command_s_own_exit_code(tmp_path: Path) -> None:
    """Diagnostics are best-effort: a record that cannot be read still exits 5 when nobody can read why."""
    assert (
        _run_with_a_closed("stderr", tmp_path, "record", "verify", "no-such-record").returncode
        == ExitCode.INVALID_INPUT
    )
