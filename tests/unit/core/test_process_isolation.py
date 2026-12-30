"""Isolating the programs the CLI starts: what an isolated program can and cannot do, and how a failure ends."""

from __future__ import annotations

import errno
import os
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest

from iltero.core import process_isolation as isolation
from iltero.core import subprocess as sp
from iltero.core.exceptions import EvaluatorError

# Read when the module loads, before a fixture can hide the CI system.
IN_LINUX_CI = sys.platform.startswith("linux") and "GITHUB_ACTIONS" in os.environ
linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="isolation exists on Linux only")

# Tries to open another process's files under /proc.
INSPECT = """
import os, sys
pid = sys.argv[1]
for name in ("environ", "maps", "mem"):
    try:
        with open(f"/proc/{pid}/{name}", "rb") as handle:
            if name != "mem":
                handle.read(1)
        print("opened", name)
    except OSError:
        pass
try:
    os.listdir(f"/proc/{pid}/fd")
    os.readlink(f"/proc/{pid}/fd/0")
    print("opened fd")
except OSError:
    pass
"""


@pytest.fixture(autouse=True)
def _asked_afresh() -> Iterator[None]:
    isolation._usable_version.cache_clear()
    yield
    isolation._usable_version.cache_clear()


@pytest.fixture(params=[2, 6], ids=["file-right", "scopes"])
def version(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> int:
    """Each kind of domain. A newer kernel also accepts the older kind."""
    wanted: int = request.param
    if not sys.platform.startswith("linux") or isolation._landlock_version() < wanted:
        missing = f"this system has no Landlock version {wanted}"
        if IN_LINUX_CI and wanted == isolation._FIRST_USABLE_VERSION:
            pytest.fail(f"{missing}, so CI would not test the isolation")
        pytest.skip(missing)
    monkeypatch.setattr(isolation, "_landlock_version", lambda: wanted)
    return wanted


@contextmanager
def _another_program() -> Iterator[subprocess.Popen[bytes]]:
    """A program that is not isolated and has finished starting. It ends when it is told to."""
    code = "print('ready', flush=True); input()"
    with subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as other:
        assert other.stdout is not None and other.stdout.readline().strip() == b"ready"
        try:
            yield other
        finally:
            other.communicate(b"\n")


def _run(code: str, scratch: Path, *arguments: str) -> sp.Completed:
    return sp.run(
        [sys.executable, "-I", "-c", code, *arguments],
        env=sp.minimal_env(home=scratch, tmp=scratch),
        cwd=scratch,
        timeout_seconds=30,
        mem_bytes=None,
        max_stdout=64 * 1024,
        max_stderr=64 * 1024,
        expected_sha256=None,
    )


@linux_only
class TestAnIsolatedProgram:
    @pytest.mark.usefixtures("version")
    def test_it_cannot_inspect_the_cli_its_parent_or_another_program(self, tmp_path: Path) -> None:
        with _another_program() as other:
            for pid in (os.getpid(), other.pid):
                completed = _run(INSPECT, tmp_path, str(pid))
                assert (completed.returncode, completed.stdout) == (0, b""), completed.stderr

    @pytest.mark.usefixtures("version")
    def test_neither_can_a_program_it_starts(self, tmp_path: Path) -> None:
        code = "import subprocess, sys; subprocess.run([sys.executable, '-I', '-c', sys.argv[2], sys.argv[1]])"
        completed = _run(code, tmp_path, str(os.getpid()), INSPECT)
        assert (completed.returncode, completed.stdout) == (0, b""), completed.stderr

    @pytest.mark.usefixtures("version")
    def test_it_can_inspect_itself(self, tmp_path: Path) -> None:
        completed = _run("import os, sys; sys.argv[1:] = [str(os.getpid())]\n" + INSPECT, tmp_path)
        assert b"opened environ" in completed.stdout

    @pytest.mark.usefixtures("version")
    def test_it_can_move_and_link_files_between_folders(self, tmp_path: Path) -> None:
        for name in ("a", "b"):
            (tmp_path / name).mkdir()
        code = "import os; open('a/x', 'w').close(); os.link('a/x', 'b/y'); os.rename('a/x', 'b/x')"
        completed = _run(code, tmp_path)
        assert completed.returncode == 0, completed.stderr
        assert sorted(path.name for path in (tmp_path / "b").iterdir()) == ["x", "y"]

    @pytest.mark.usefixtures("version")
    def test_it_cannot_gain_privileges(self, tmp_path: Path) -> None:
        completed = _run("print([l for l in open('/proc/self/status') if l.startswith('NoNewPrivs')])", tmp_path)
        assert b"NoNewPrivs:\\t1" in completed.stdout

    def test_it_cannot_signal_the_cli(self, version: int, tmp_path: Path) -> None:
        if version < 6:
            pytest.skip("signals are held back from version 6 on")
        completed = _run("import os, sys; os.kill(int(sys.argv[1]), 0)", tmp_path, str(os.getpid()))
        assert completed.returncode == 1 and b"PermissionError" in completed.stderr

    @pytest.mark.usefixtures("version")
    def test_the_cli_itself_stays_as_it_was(self, tmp_path: Path) -> None:
        def privileges() -> list[str]:
            return [
                line for line in Path("/proc/self/status").read_text().splitlines() if line.startswith("NoNewPrivs")
            ]

        before = privileges()
        _run("pass", tmp_path)
        assert privileges() == before
        with _another_program() as other:
            assert Path(f"/proc/{other.pid}/environ").read_bytes()


@linux_only
class TestWhetherItIsAvailable:
    @pytest.mark.parametrize("code", [errno.ENOSYS, errno.EOPNOTSUPP, errno.EPERM])
    def test_a_system_without_it_starts_programs_without_a_domain(
        self, code: int, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        def refused(*_: object) -> int:
            raise OSError(code, os.strerror(code))

        monkeypatch.setattr(isolation, "_system_call", refused)
        assert isolation.isolation_available() is False
        assert _run("print('ran')", tmp_path).stdout == b"ran\n"

    def test_another_answer_stops_the_program(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        def refused(*_: object) -> int:
            raise OSError(errno.EMFILE, "Too many open files")

        monkeypatch.setattr(isolation, "_system_call", refused)
        with pytest.raises(EvaluatorError, match="cannot isolate"):
            _run("print('ran')", tmp_path)

    def test_a_c_library_that_cannot_be_opened_stops_the_program(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        def refused(*_: object, **__: object) -> None:
            raise OSError("cannot open")

        monkeypatch.setattr("ctypes.CDLL", refused)
        with pytest.raises(EvaluatorError, match="cannot isolate"):
            _run("print('ran')", tmp_path)

    def test_another_machine_type_has_none(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("platform.machine", lambda: "riscv64")
        assert isolation.isolation_available() is False


class TestStarting:
    """How the start itself behaves, on every platform."""

    @pytest.fixture(autouse=True)
    def _available(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(isolation, "_landlock_version", lambda: 6)
        monkeypatch.setattr(isolation, "_restrict_this_thread", lambda version: None)

    def test_the_first_version_is_not_used(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(isolation, "_landlock_version", lambda: 1)
        assert isolation.isolation_available() is False

    def test_the_question_is_asked_once(self, monkeypatch: pytest.MonkeyPatch) -> None:
        asked: list[int] = []
        monkeypatch.setattr(isolation, "_landlock_version", lambda: asked.append(1) or 6)
        assert isolation.isolation_available() and isolation.isolation_available() and asked == [1]

    def test_a_failed_domain_never_starts_the_program(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def refused(version: int) -> None:
            raise OSError(errno.E2BIG, "too many")

        monkeypatch.setattr(isolation, "_restrict_this_thread", refused)
        started: list[int] = []
        with pytest.raises(EvaluatorError, match="cannot isolate"):
            isolation.start_isolated(lambda: started.append(1), stop=lambda _: None)
        assert started == []

    def test_a_thread_that_cannot_start_stops_the_program(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def refused(self: threading.Thread) -> None:
            raise RuntimeError("can't start new thread")

        monkeypatch.setattr(threading.Thread, "start", refused)
        with pytest.raises(EvaluatorError, match="cannot isolate"):
            isolation.start_isolated(lambda: 1, stop=lambda _: None)

    def test_what_the_start_raises_is_raised_to_the_caller(self) -> None:
        def missing() -> int:
            raise FileNotFoundError("no such program")

        with pytest.raises(FileNotFoundError, match="no such program"):
            isolation.start_isolated(missing, stop=lambda _: None)

    def test_an_interrupt_once_the_program_started_stops_it(self, monkeypatch: pytest.MonkeyPatch) -> None:
        join: Callable[..., None] = threading.Thread.join

        def interrupted(self: threading.Thread, timeout: float | None = None) -> None:
            join(self, timeout)
            raise KeyboardInterrupt

        monkeypatch.setattr(threading.Thread, "join", interrupted)
        stopped: list[str] = []
        with pytest.raises(KeyboardInterrupt):
            isolation.start_isolated(lambda: "program", stop=stopped.append)
        assert stopped == ["program"]

    @pytest.mark.skipif(sys.platform == "win32", reason="sends a POSIX signal to the main thread")
    def test_an_interrupt_while_the_program_is_starting_stops_it(self) -> None:
        stopped = threading.Event()

        def start() -> str:
            signal.pthread_kill(threading.main_thread().ident or 0, signal.SIGINT)
            time.sleep(0.3)
            return "program"

        with pytest.raises(KeyboardInterrupt):
            isolation.start_isolated(start, stop=lambda _: stopped.set())
        assert stopped.wait(10)

    def test_an_interrupt_before_the_program_started_never_starts_it(self, monkeypatch: pytest.MonkeyPatch) -> None:
        go_on, done = threading.Event(), threading.Event()
        begin = threading.Thread.start

        def interrupted(self: threading.Thread) -> None:
            begin(self)
            raise KeyboardInterrupt

        def restrict(version: int) -> None:
            go_on.wait(10)
            done.set()

        monkeypatch.setattr(isolation, "_restrict_this_thread", restrict)
        monkeypatch.setattr(threading.Thread, "start", interrupted)
        started: list[int] = []
        with pytest.raises(KeyboardInterrupt):
            isolation.start_isolated(lambda: started.append(1), stop=lambda _: None)
        go_on.set()
        assert done.wait(10)
        for thread in threading.enumerate():
            if thread.name == "start-isolated":
                thread.join(10)
        assert started == []
