"""Where the CLI runs pinned scanners itself, in a run the server opened.

The CLI runs a pinned scanner at one stage of an activity only when it lists that stage here. Anywhere else it reads
the reports of scanners the pipeline already ran, or runs none. The run sessions and ``iltero scanners install`` both
read this one list, so they never disagree about it.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from enum import StrEnum
from types import MappingProxyType
from typing import Final

from iltero_schemas.change_types import ACTIVITIES, IAC_CHANGE, IMAGE_BUILD, Activity
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.change_type import (
    CHANGE_TYPE_OF,
    IAC_CHANGE_TYPE,
    IMAGE_RELEASE_TYPE,
    ActivityName,
    ChangeTypeName,
)

# The stages of each activity at which the CLI runs the pinned scanners the contract allows that activity. An
# activity not listed runs none.
PINNED_SCANNER_STAGES: Final[Mapping[ActivityName, frozenset[Stage]]] = MappingProxyType(
    {IAC_CHANGE.name: frozenset({Stage.PLAN}), IMAGE_BUILD.name: frozenset({Stage.PLAN})}
)


def runs_pinned_scanners(activity: Activity, stage: Stage) -> bool:
    """Whether the CLI runs pinned scanners itself at ``stage`` of ``activity``."""
    return stage in PINNED_SCANNER_STAGES.get(activity.name, frozenset())


class ChangeTypeWord(StrEnum):
    """The change types as a user names them in a command, such as ``iltero iac check``."""

    IAC = "iac"
    IMAGE = "image"


# The contract's name for each change type a user names.
CONTRACT_NAME_OF: Final[Mapping[ChangeTypeWord, ChangeTypeName]] = MappingProxyType(
    {ChangeTypeWord.IAC: IAC_CHANGE_TYPE, ChangeTypeWord.IMAGE: IMAGE_RELEASE_TYPE}
)
WORD_OF: Final[Mapping[ChangeTypeName, ChangeTypeWord]] = MappingProxyType(
    {name: word for word, name in CONTRACT_NAME_OF.items()}
)
INSTALL_COMMAND: Final = "iltero scanners install"
# Named in a message about a scanner that no stage runs: the CLI installs it at no stage.
NO_STAGE_COMMAND: Final = f"{INSTALL_COMMAND} --change-type <iac|image> --stage <stage>"


def install_command_for(tool: str) -> str:
    """The command that installs the pinned scanner ``tool`` for a stage that runs it, such as
    ``iltero scanners install --change-type iac --stage plan``. An option that the stages running it do not share is
    left as a choice between their values. When no stage runs it, both options are placeholders."""
    runs = [
        (WORD_OF[CHANGE_TYPE_OF[name]].value, stage.value)
        for name, stages in PINNED_SCANNER_STAGES.items()
        for stage in ACTIVITIES[name].stages
        if stage in stages and tool in ACTIVITIES[name].scanner_tools
    ]
    if not runs:
        return NO_STAGE_COMMAND
    change_types, stage_names = (list(dict.fromkeys(values)) for values in zip(*runs, strict=True))
    return f"{INSTALL_COMMAND} --change-type {_choice(change_types)} --stage {_choice(stage_names)}"


def _choice(values: Sequence[str]) -> str:
    return values[0] if len(values) == 1 else f"<{'|'.join(values)}>"


__all__ = [
    "CONTRACT_NAME_OF",
    "INSTALL_COMMAND",
    "PINNED_SCANNER_STAGES",
    "WORD_OF",
    "ChangeTypeWord",
    "install_command_for",
    "runs_pinned_scanners",
]
