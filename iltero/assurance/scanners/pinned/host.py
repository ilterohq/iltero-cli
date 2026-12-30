"""The machine a pinned scanner is installed on and runs on, in the words the scanner pin uses."""

from __future__ import annotations

import sys
import sysconfig
from dataclasses import dataclass

from packaging.tags import sys_tags

from iltero.assurance.evaluation.opa_binary import host_platform


@dataclass(frozen=True)
class Host:
    """This machine as the scanner pin names it.

    ``platform`` is the policy evaluator's word for it, such as ``linux-x86_64``, so a scanner and the evaluator of
    one stage name the same platform. ``interpreter_tag`` is this Python as a hash lock names it, such as ``cp312``,
    or ``cp313t`` for a free-threaded build. It is ``None`` for a Python that is not CPython, which no lock covers.
    ``wheel_platforms`` are the wheel platforms this Python can install, such as ``manylinux_2_17_x86_64``.
    """

    platform: str
    interpreter_tag: str | None
    wheel_platforms: frozenset[str]


def this_host() -> Host:
    """This machine and this Python interpreter."""
    tag = None
    if sys.implementation.name == "cpython":
        free_threaded = "t" if sysconfig.get_config_var("Py_GIL_DISABLED") else ""
        tag = f"cp{sys.version_info.major}{sys.version_info.minor}{free_threaded}"
    return Host(host_platform(), tag, frozenset(wheel_tag.platform for wheel_tag in sys_tags()))
