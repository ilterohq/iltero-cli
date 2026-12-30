"""The scanners whose reports an IaC run reads, and how ``--scanner`` and ``--scanner-report`` pair up.

Each scanner has one adapter, registered here by the tool's name. Adding a
scanner means writing its adapter and adding it to ``_READERS``. No command
branches on a tool name.
"""

from __future__ import annotations

from pathlib import Path
from typing import Final

from iltero_schemas.models.common.assertion import Stage, stage_name
from iltero_schemas.models.iac.scanner_check_mapping import STAGE_INPUT_KINDS

from iltero.assurance.iac.adapters.scanners.checkov import Checkov
from iltero.assurance.iac.adapters.scanners.prowler import Prowler
from iltero.assurance.iac.adapters.scanners.report import ScannerReader
from iltero.assurance.iac.adapters.scanners.trivy import Trivy
from iltero.core.exceptions import UsageError
from iltero.core.validation import paired_once_each

_READERS: tuple[ScannerReader, ...] = (Checkov(), Prowler(), Trivy())
# Every scanner this CLI reads a report of, by the tool's name.
TOOLS: Final[dict[str, ScannerReader]] = {reader.tool: reader for reader in _READERS}


def tools_at(stage: Stage) -> list[str]:
    """The names of the scanners whose reports ``stage`` reads, sorted. A stage with no scanner input reads none."""
    kinds = STAGE_INPUT_KINDS.get(stage, frozenset())
    return sorted(tool for tool, reader in TOOLS.items() if reader.input_kind in kinds)


def _reads(stage: Stage) -> str:
    """What ``stage`` reads, as the end of a sentence."""
    tools = tools_at(stage)
    return f"reports of {' and '.join(tools)}" if tools else "no scanner reports"


def reader_at(tool: str, stage: Stage, *, named_by: str) -> ScannerReader:
    """The adapter for ``tool`` at ``stage``.

    A tool this CLI has no adapter for is a usage error, and so is a tool that checked another kind of input than the
    stage reads. Both messages name what the stage does read. ``named_by`` is the option or argument the user named
    the tool with, so the message points at it.
    """
    stage_words = f"The {stage_name(stage)} stage"
    reader = TOOLS.get(tool)
    if reader is None:
        raise UsageError(f"{named_by} {tool}: {stage_words} reads {_reads(stage)}.")
    if reader.input_kind not in STAGE_INPUT_KINDS.get(stage, frozenset()):
        raise UsageError(
            f"{named_by} {tool}: {stage_words} does not read this scanner's reports. It reads {_reads(stage)}."
        )
    return reader


def reader_of(tool: str, *, named_by: str) -> ScannerReader:
    """The adapter for ``tool`` at the plan stage.

    Scanner reports are given at the plan stage, and a later stage only names which of them it requires, so the plan
    stage is the stage every caller of this function means.
    """
    return reader_at(tool, Stage.PLAN, named_by=named_by)


def paired_reports(tools: list[str], files: list[Path]) -> tuple[tuple[str, Path], ...]:
    """The ``--scanner`` and ``--scanner-report`` pairs, matched in the order given.

    A stage keeps one report per tool. Two reports of one tool would both
    speak for that tool in the record, with nothing to choose between them.
    """
    pairs = paired_once_each(
        tools, files, left_flag="--scanner", right_flag="--scanner-report", subject="report per tool per stage"
    )
    return tuple((reader_of(tool, named_by="--scanner").tool, path) for tool, path in pairs)
