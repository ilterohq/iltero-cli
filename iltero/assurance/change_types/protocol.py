"""The interface that every change type gives the CLI.

A change type is one kind of work a record describes, such as an
infrastructure-as-code (IaC) change. Each change type has its own options,
given as one object, and its own runner for each stage. A runner is the
function that runs one stage.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Protocol, TypeAlias, TypeVar

from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.run.request import AssureRequest
from iltero.assurance.run.stage import AssureOutcome
from iltero.core.exceptions import UsageError

# The options only one change type takes, such as an IaC change's plan file.
OptionsT = TypeVar("OptionsT")
OptionsT_contra = TypeVar("OptionsT_contra", contravariant=True)

# A function that runs one stage for one unit. It takes the options every change type shares and its own options.
StageRunner: TypeAlias = Callable[[AssureRequest, OptionsT_contra], AssureOutcome]


class ChangeTypeAdapter(Protocol[OptionsT_contra]):
    """One change type: the runner of each stage it has."""

    @property
    def stages(self) -> Mapping[Stage, StageRunner[OptionsT_contra]]:
        """The stages this version can run for the change type, and the runner of each."""
        ...


def check_stage(
    adapter: ChangeTypeAdapter[OptionsT], stage: Stage, request: AssureRequest, options: OptionsT
) -> AssureOutcome:
    """Run ``stage`` with the adapter's runner for it.

    If the adapter has no runner for that stage, raise a usage error instead of running another stage.
    """
    runner = adapter.stages.get(stage)
    if runner is None:
        supported = ", ".join(sorted(s.value for s in adapter.stages))
        raise UsageError(
            f"This version of the CLI does not evaluate the {stage.value!r} stage. It evaluates: {supported}."
        )
    return runner(request, options)
