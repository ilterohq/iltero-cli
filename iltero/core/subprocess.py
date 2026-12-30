"""Running the programs the CLI spawns: ``opa``, ``git`` and, in a run the server opened, the pinned Trivy and this
Python interpreter, which runs the pinned Checkov.

Nothing else is ever executed. The interpreter is admitted only as exactly this one, by its real path, and is never
looked up. A program is located on a fixed system path (never the job's ``PATH``) or given as an absolute path. A
program whose digest the caller knows is verified against it before every spawn and refused on a mismatch; any other
program is accepted only from a trusted location — a system directory, this Python installation, or the vendored copy
— and elsewhere is reported, or refused when strict mode is on (always in CI, or when
``ILTERO_REFUSE_UNTRUSTED_PROGRAMS`` is exactly ``1``). The child gets a minimal environment (a fixed ``PATH``, a
private ``HOME`` and temp dir) so nothing from the job's environment — cloud credentials, tokens, proxy settings —
reaches it.

On Linux, the CLI isolates the programs it starts from other processes, where the kernel supports it
(:mod:`iltero.core.process_isolation`).

Output is read with caps. The child is killed the moment its standard
output exceeds the cap (that output is the result, and an oversized result
is unusable) and on timeout, together with its process group where the
platform has one — on Windows only the direct child is terminated.
Standard error is diagnostic only: past its cap it is dropped, never a
reason to kill. A memory limit is applied where the platform can enforce one
(Linux: a limit on the data segment, which tracks a program's real heap
without counting the address space a runtime merely reserves) and the result records the cap actually in
force. Tool output is untrusted text: before it reaches a message it is
stripped of control characters (including newlines) and capped.
"""

from __future__ import annotations

import logging
import os
import re
import signal
import site
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any, Final

import iltero
from iltero.core.ci import is_ci
from iltero.core.exceptions import EvaluatorError, IntegrityError
from iltero.core.fs import program_replaceable_by_another_user, sha256_of
from iltero.core.process_isolation import start_isolated

if sys.platform.startswith("linux"):
    import resource

    _NO_LIMIT = resource.RLIM_INFINITY

    def _memory_hard_limit() -> int:
        return resource.getrlimit(resource.RLIMIT_DATA)[1]

    def _limit_memory(pid: int, cap: int) -> None:
        resource.prlimit(pid, resource.RLIMIT_DATA, (cap, cap))

else:
    _NO_LIMIT = -1

    def _memory_hard_limit() -> int:
        raise RuntimeError("no memory limit on this platform")

    def _limit_memory(pid: int, cap: int) -> None:
        raise RuntimeError("no memory limit on this platform")


logger = logging.getLogger(__name__)


# The only directories a program is looked up in, and the child's PATH.
SAFE_PATH: tuple[str, ...] = (
    (
        os.path.join(os.environ.get("SYSTEMROOT", "C:\\Windows"), "System32"),
        os.path.join(os.environ.get("PROGRAMFILES", "C:\\Program Files"), "Git", "cmd"),
    )
    if sys.platform == "win32"
    else (("/opt/homebrew/bin",) if sys.platform == "darwin" else ()) + ("/usr/local/bin", "/usr/bin", "/bin")
)
# Directories a program may live in and be trusted, besides this Python
# installation and the vendored copy.
_TRUSTED_PREFIXES: tuple[str, ...] = (
    tuple(
        os.environ[name] + os.sep
        for name in ("PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432", "SYSTEMROOT")
        if os.environ.get(name)
    )
    if sys.platform == "win32"
    else ("/usr/", "/opt/", "/bin/", "/sbin/", "/nix/store/", "/snap/")
)
# Only the literal ``1`` turns strict mode on; nothing is coerced.
_STRICT_ENV = "ILTERO_REFUSE_UNTRUSTED_PROGRAMS"

# Cap on tool output shown in a message; one program cannot bury the log.
_DEFAULT_OUTPUT_CAP = 64 * 1024
# C0 controls, DEL and C1 controls. LF is included on purpose: a bare newline
# is what a runner needs to see a workflow command at the start of a line.
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
TRUNCATED_MARK = "...[truncated]"
_KILL_GRACE_SECONDS = 2.0
# How the memory limit is applied where it is; recorded in provenance.
MEMORY_LIMIT_KIND = "rlimit_data"


@dataclass(frozen=True)
class Completed:
    """What a child process produced, and how it ended.

    Read the ending in this order: ``overflowed`` (standard output exceeded
    its cap; the result is unusable whatever else happened), then
    ``timed_out``, then ``signal`` (the child died by a signal that was not
    ours), then ``returncode``. ``stderr_truncated`` is informational only.
    ``memory_limit_bytes`` is the address-space limit actually applied, or
    ``None`` where none was; ``wall_time_seconds`` is for diagnostics, never for a
    digested field.
    """

    returncode: int
    signal: int | None
    stdout: bytes
    stderr: bytes
    timed_out: bool
    overflowed: bool
    stderr_truncated: bool
    memory_limit_bytes: int | None
    wall_time_seconds: float


def refuse_untrusted_programs() -> bool:
    """Strict mode: refuse, rather than warn about, a program outside a trusted location or one others could replace."""
    return is_ci() or os.environ.get(_STRICT_ENV) == "1"


def memory_limit_enforceable() -> bool:
    """Whether this platform can bound a child's memory."""
    return sys.platform.startswith("linux")


def assert_known_binary(name: str) -> None:
    """Refuse to spawn anything but the programs the CLI is built to run."""
    if name not in KNOWN_BINARIES:
        raise ValueError(f"{name!r} is not a program this CLI runs ({sorted(KNOWN_BINARIES)})")


def _program_name(program: Path) -> str:
    """The allowlist name of ``program``; on Windows only ``.exe`` files qualify."""
    if sys.platform == "win32":
        if program.suffix.lower() != ".exe":
            raise ValueError(f"{program.name!r} is not an executable image")
        return program.stem.lower()
    return program.name


# This interpreter, by its real path. Nothing else of its name is ever run.
THIS_INTERPRETER: Final = Path(os.path.realpath(sys.executable))
# The names this interpreter goes by: the one it was started as (often a link, such as ``python``) and the name of
# the file that name points to (such as ``python3.13``). Either is run only when it is this interpreter.
_INTERPRETER_NAMES: Final = frozenset({_program_name(Path(sys.executable)), _program_name(THIS_INTERPRETER)})
# The scanners the CLI runs only as the pinned program in its cache, checked by digest just before each run. It never
# looks one up on a path.
PINNED_PROGRAM_NAMES: Final = frozenset({"trivy", "grype"})
# The programs the CLI runs: the policy evaluator, git, and, in a run the server opened, the pinned scanner programs
# (Trivy, and Grype once the scanner pin holds it) and this Python interpreter, which runs the pinned Checkov.
KNOWN_BINARIES: frozenset[str] = frozenset({"opa", "git"}) | PINNED_PROGRAM_NAMES | _INTERPRETER_NAMES


def _python_roots() -> tuple[str, ...]:
    roots = {sys.prefix, sys.base_prefix, *site.getsitepackages(), site.getusersitepackages()}
    roots.add(str(Path(iltero.__file__).resolve().parent / "_vendor"))
    return tuple(os.path.realpath(root) + os.sep for root in roots)


def enforce_executable_trust(name: str, program: Path) -> Path:
    """Return the resolved path of ``program`` if it lives in a trusted location.

    Elsewhere it is reported; in strict mode it is refused.
    """
    resolved = Path(os.path.realpath(program))
    target = str(resolved)
    fold = str.lower if sys.platform == "win32" else str
    prefixes = _TRUSTED_PREFIXES + _python_roots()
    if any(fold(target).startswith(fold(prefix)) for prefix in prefixes):
        return resolved
    message = f"{name} resolved to a location the CLI does not trust: {target}."
    if refuse_untrusted_programs():
        raise EvaluatorError(message)
    logger.warning("%s", message)
    return resolved


def locate(name: str) -> Path | None:
    """Find a known program on the fixed system path, trust-checked; ``None`` if absent.

    The lookup is our own: it never consults the working directory or the
    job's ``PATH``, and on Windows only an ``.exe`` image qualifies.
    """
    assert_known_binary(name)
    if name in _INTERPRETER_NAMES:
        raise ValueError("the Python interpreter is never looked up; it is run as this interpreter only")
    if name in PINNED_PROGRAM_NAMES:
        raise ValueError(f"{name} is never looked up; the CLI runs only the pinned copy in its cache")
    filename = f"{name}.exe" if sys.platform == "win32" else name
    for directory in SAFE_PATH:
        candidate = Path(directory) / filename
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return enforce_executable_trust(name, candidate)
    return None


def minimal_env(*, home: Path, tmp: Path) -> dict[str, str]:
    """The environment a child gets: a fixed PATH and private HOME/temp, nothing inherited."""
    env = {"PATH": os.pathsep.join(SAFE_PATH), "HOME": str(home), "TMPDIR": str(tmp)}
    if sys.platform == "win32":
        env.update(
            {
                "SYSTEMROOT": os.environ.get("SYSTEMROOT", "C:\\Windows"),
                "USERPROFILE": str(home),
                "TEMP": str(tmp),
                "TMP": str(tmp),
            }
        )
    return env


def sanitize_tool_output(text: str | bytes, *, cap: int = _DEFAULT_OUTPUT_CAP) -> str:
    """Neutralise tool output before it is embedded in a message."""
    decoded = text.decode("utf-8", "replace") if isinstance(text, bytes) else text
    cleaned = _CONTROL_RE.sub("?", decoded)
    return cleaned[:cap] + TRUNCATED_MARK if len(cleaned) > cap else cleaned


class _Reader(threading.Thread):
    """Drain one pipe into memory up to ``cap`` bytes; past the cap, call ``on_overflow`` once."""

    def __init__(self, stream: IO[bytes], cap: int, on_overflow: Callable[[], None]) -> None:
        super().__init__(daemon=True)
        self._stream = stream
        self._cap = cap
        self._on_overflow = on_overflow
        self.data = bytearray()
        self.truncated = False

    def run(self) -> None:
        while chunk := self._stream.read(64 * 1024):
            if self.truncated:
                continue
            room = self._cap - len(self.data)
            if len(chunk) > room:
                self.data += chunk[:room]
                self.truncated = True
                self._on_overflow()
            else:
                self.data += chunk


def _kill_tree(proc: subprocess.Popen[bytes]) -> None:
    """Stop the child and, where the platform allows, every process it started.

    On POSIX the child leads its own process group, which is killed even after the child itself has exited: a scanner's
    workers outlive it. On Windows only the child is stopped.
    """
    if sys.platform == "win32":
        if proc.poll() is None:
            proc.kill()
        return
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        # The group is gone, or its number now belongs to another user's group: nothing of ours is left in it.
        pass


def effective_memory_limit(mem_bytes: int | None) -> int | None:
    """The cap that can actually be applied: never above the hard limit already in force.

    It is ``None`` when no limit is asked for or this platform cannot bound a child's memory.
    """
    if mem_bytes is None or not memory_limit_enforceable():
        return None
    hard = _memory_hard_limit()
    return mem_bytes if hard == _NO_LIMIT else min(mem_bytes, hard)


def _spawn_options() -> dict[str, Any]:
    if sys.platform == "win32":
        return {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
    return {"start_new_session": True}


def _check_not_replaceable(name: str, resolved: Path) -> None:
    """A digest-trusted program must not be replaceable between the check and the spawn.

    This interpreter is not held to the check. The CLI already runs on it, with the standard library beside it, so the
    check could add nothing for it.
    """
    if sys.platform == "win32" or resolved == THIS_INTERPRETER:
        return
    if not program_replaceable_by_another_user(os.stat(resolved), os.stat(resolved.parent)):
        return
    message = (
        f"{name} at {resolved} can be replaced by other users. Install it where only this user and root can change it."
    )
    if refuse_untrusted_programs():
        raise EvaluatorError(message)
    logger.warning("%s", message)


def _resolve_program(argv: Sequence[str], expected_sha256: str | None) -> list[str]:
    """Check ``argv[0]`` against the allowlist and either its digest or its location."""
    program = Path(argv[0])
    name = _program_name(program)
    assert_known_binary(name)
    if name in _INTERPRETER_NAMES and Path(os.path.realpath(program)) != THIS_INTERPRETER:
        raise ValueError(f"{program} is not this Python interpreter, the only one the CLI runs")
    if name in PINNED_PROGRAM_NAMES and expected_sha256 is None:
        raise ValueError(f"{name} runs only as the pinned copy, checked by its digest")
    if expected_sha256 is not None:
        resolved = Path(os.path.realpath(program))
        _check_not_replaceable(name, resolved)
        actual = sha256_of(resolved)
        if actual != expected_sha256.lower():
            raise IntegrityError(
                f"{name} at {resolved} does not match the expected digest. Its digest is sha256:{actual}."
            )
        return [str(resolved), *argv[1:]]
    if program.parent == Path("."):
        return list(argv)
    return [str(enforce_executable_trust(name, program)), *argv[1:]]


def run(
    argv: Sequence[str],
    *,
    env: Mapping[str, str],
    cwd: Path,
    timeout_seconds: float,
    mem_bytes: int | None,
    max_stdout: int,
    max_stderr: int,
    expected_sha256: str | None,
) -> Completed:
    """Run ``argv`` under the caps and return everything it produced.

    ``argv[0]`` must name one of :data:`KNOWN_BINARIES`. With
    ``expected_sha256`` the file is digested and must match before it runs;
    without it, a path must pass :func:`enforce_executable_trust`. The child
    never inherits stdin. On timeout or output overflow the child (and its process group
    where the platform has one) is killed and the result says which
    happened; the caller decides what that means.
    """
    argv = _resolve_program(argv, expected_sha256)
    cap = effective_memory_limit(mem_bytes)
    started = time.monotonic()

    def start() -> subprocess.Popen[bytes]:
        return subprocess.Popen(  # noqa: S603 — the one spawn point; argv[0] passed the allowlist above
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=dict(env),
            cwd=cwd,
            **_spawn_options(),
        )

    try:
        proc = start_isolated(start, stop=_kill_tree)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise EvaluatorError(f"The CLI cannot start {Path(argv[0]).name}: {exc}.") from exc
    if proc.stdout is None or proc.stderr is None:
        raise RuntimeError("child pipes were not created")
    if cap is not None:
        # Applied from the parent right after the spawn: no hook runs between
        # fork and exec, which is unsafe once the parent has other threads.
        _limit_memory(proc.pid, cap)
    overflowed = threading.Event()

    def on_overflow() -> None:
        overflowed.set()
        _kill_tree(proc)

    out = _Reader(proc.stdout, max_stdout, on_overflow)
    err = _Reader(proc.stderr, max_stderr, lambda: None)
    out.start()
    err.start()
    timed_out = False
    try:
        try:
            proc.wait(timeout=timeout_seconds)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_tree(proc)
        # A pipe can be held open by something the child started; never wait
        # on it past the budget.
        for reader in (out, err):
            reader.join(timeout=max(0.0, started + timeout_seconds - time.monotonic()) + _KILL_GRACE_SECONDS)
            if reader.is_alive():
                timed_out = True
                _kill_tree(proc)
        try:
            proc.wait(timeout=_KILL_GRACE_SECONDS)
        except subprocess.TimeoutExpired as exc:
            raise EvaluatorError(f"The program {Path(argv[0]).name} did not exit after the CLI stopped it.") from exc
    finally:
        _kill_tree(proc)
    code = proc.returncode
    return Completed(
        returncode=code,
        signal=-code if code < 0 and not timed_out and not overflowed.is_set() else None,
        stdout=bytes(out.data),
        stderr=bytes(err.data),
        timed_out=timed_out and not overflowed.is_set(),
        overflowed=overflowed.is_set(),
        stderr_truncated=err.truncated,
        memory_limit_bytes=cap,
        wall_time_seconds=time.monotonic() - started,
    )
