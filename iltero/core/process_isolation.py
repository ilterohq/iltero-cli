"""Isolating the programs the CLI starts from every process outside their own, on Linux.

The kernel's Landlock feature puts a process, and everything it starts, in a domain of its own. A process in a domain
cannot inspect or control one outside it. The restriction belongs to a single thread and is inherited by what that
thread starts, so the CLI starts each program from a short-lived thread that restricts itself first. The CLI's own
threads stay as they were.

The domain limits no access to files or to the internet. It stops the program from gaining privileges, for example
through ``sudo``. From Landlock version 6 on, it also keeps signals and Linux's abstract sockets inside the domain.

A kernel or container that has no usable Landlock is found once, before the first program starts, and the CLI then
starts its programs without a domain. Once Landlock was found, any failure to set a domain up stops the program from
starting: the CLI never falls back.
"""

from __future__ import annotations

import errno
import functools
import os
import platform
import struct
import sys
import threading
from collections.abc import Callable
from typing import Final, TypeVar

from iltero.core.exceptions import EvaluatorError

try:
    import ctypes
except ImportError:  # pragma: no cover - a Python built without it
    _HAS_CTYPES = False
else:
    _HAS_CTYPES = True

T = TypeVar("T")

# The machines the system call numbers below are right for, and the only Linux ones the CLI has a platform wheel for.
_MACHINES: Final = frozenset({"x86_64", "aarch64"})
# Version 1 cannot allow moving a file between folders, which a program may need, so it is not used.
_FIRST_USABLE_VERSION: Final = 2
# From this version a domain can be made of scopes alone, without naming any file access.
_FIRST_VERSION_WITH_SCOPES: Final = 6
# What the kernel or a container's filter answers when Landlock is missing, turned off or not allowed.
_NOT_AVAILABLE: Final = frozenset({errno.ENOSYS, errno.EOPNOTSUPP, errno.EPERM})


if sys.platform.startswith("linux"):
    _CREATE_RULESET: Final = 444
    _ADD_RULE: Final = 445
    _RESTRICT_SELF: Final = 446
    _ASK_VERSION: Final = 1
    _RULE_PATH_BENEATH: Final = 1
    _MOVE_BETWEEN_FOLDERS: Final = 1 << 13
    _SCOPE_ABSTRACT_SOCKETS_AND_SIGNALS: Final = 0b11
    _PR_SET_NO_NEW_PRIVS: Final = 38

    def _checked(result: int) -> int:
        if result < 0:
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code))
        return result

    def _system_call(libc: ctypes.CDLL, number: int, *arguments: object) -> int:
        libc.syscall.restype = ctypes.c_long
        return _checked(libc.syscall(ctypes.c_long(number), *arguments))

    def _create_ruleset(libc: ctypes.CDLL, attributes: bytes) -> int:
        size, flags = ctypes.c_size_t(len(attributes)), ctypes.c_uint32(0)
        return _system_call(libc, _CREATE_RULESET, ctypes.c_char_p(attributes), size, flags)

    def _landlock_version() -> int:
        """The Landlock version this process can use, or ``0``."""
        if platform.machine() not in _MACHINES or not _HAS_CTYPES:
            return 0
        libc = ctypes.CDLL(None, use_errno=True)
        try:
            return _system_call(libc, _CREATE_RULESET, None, ctypes.c_size_t(0), ctypes.c_uint32(_ASK_VERSION))
        except OSError as exc:
            if exc.errno in _NOT_AVAILABLE:
                return 0
            raise

    def _allow_moves_everywhere(libc: ctypes.CDLL, ruleset: int) -> None:
        root = os.open("/", os.O_PATH | os.O_CLOEXEC)
        try:
            rule = ctypes.c_char_p(struct.pack("=Qi", _MOVE_BETWEEN_FOLDERS, root))
            kind, flags = ctypes.c_int(_RULE_PATH_BENEATH), ctypes.c_uint32(0)
            _system_call(libc, _ADD_RULE, ctypes.c_int(ruleset), kind, rule, flags)
        finally:
            os.close(root)

    def _restrict_this_thread(version: int) -> None:
        libc = ctypes.CDLL(None, use_errno=True)
        if version >= _FIRST_VERSION_WITH_SCOPES:
            ruleset = _create_ruleset(libc, struct.pack("=QQQ", 0, 0, _SCOPE_ABSTRACT_SOCKETS_AND_SIGNALS))
        else:
            ruleset = _create_ruleset(libc, struct.pack("=Q", _MOVE_BETWEEN_FOLDERS))
        try:
            if version < _FIRST_VERSION_WITH_SCOPES:
                _allow_moves_everywhere(libc, ruleset)
            zero = ctypes.c_ulong(0)
            _checked(libc.prctl(ctypes.c_int(_PR_SET_NO_NEW_PRIVS), ctypes.c_ulong(1), zero, zero, zero))
            _system_call(libc, _RESTRICT_SELF, ctypes.c_int(ruleset), ctypes.c_uint32(0))
        finally:
            os.close(ruleset)

else:

    def _landlock_version() -> int:
        return 0

    def _restrict_this_thread(version: int) -> None:
        raise RuntimeError("no process isolation on this platform")


def _cannot_isolate(exc: Exception) -> EvaluatorError:
    return EvaluatorError(f"The CLI cannot isolate the program it is about to start: {exc}.")


@functools.cache
def _usable_version() -> int:
    """The Landlock version to use, or ``0``. The answer is kept for the whole process."""
    try:
        version = _landlock_version()
    except OSError as exc:
        raise _cannot_isolate(exc) from exc
    return version if version >= _FIRST_USABLE_VERSION else 0


def isolation_available() -> bool:
    """Whether the programs the CLI starts are isolated from other processes on this machine."""
    return _usable_version() > 0


def start_isolated(start: Callable[[], T], *, stop: Callable[[T], None]) -> T:
    """Return what ``start`` returns, called where the program it starts is isolated, if this machine can do that.

    An exception ``start`` raises is raised here. When the wait for ``start`` is interrupted, the program it started
    is given to ``stop``.
    """
    version = _usable_version()
    if version == 0:
        return start()
    started: list[T] = []
    failed: list[BaseException] = []
    interrupted = threading.Event()

    def restrict_and_start() -> None:
        try:
            try:
                _restrict_this_thread(version)
            except OSError as exc:
                raise _cannot_isolate(exc) from exc
            if interrupted.is_set():
                return
            program = start()
            started.append(program)
            # The caller stops a program it can see. After an interrupt it no longer looks, so the stop is made here.
            if interrupted.is_set():
                stop(program)
        except BaseException as exc:  # handed to the caller, which raises it
            failed.append(exc)

    thread = threading.Thread(target=restrict_and_start, name="start-isolated")
    try:
        try:
            thread.start()
        except RuntimeError as exc:
            raise _cannot_isolate(exc) from exc
        thread.join()
    except BaseException:
        interrupted.set()
        for program in started:
            stop(program)
        raise
    if failed:
        raise failed[0]
    return started[0]
