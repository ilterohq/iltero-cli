"""Whether a unit's state outlives its working directory.

An IaC tool keeps a state: its list of what it deployed. When the tool keeps
the state in files inside the working directory, the state is lost when the
directory is removed. A CI job's directory is removed when the job ends. The
next deployment would then not know what already exists. The CLI refuses such
a unit, so a pipeline can stop before it deploys.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from iltero.assurance.iac.tool import IacTool
from iltero.core.exceptions import InvalidInputError


def check_state_store(tool: IacTool, directory: Path, environ: Mapping[str, str]) -> str:
    """The line that says where ``directory`` keeps its state.

    It raises ``InvalidInputError`` when the state is lost with the working directory.
    """
    store = tool.read_state_store(directory, environ)
    if store.local:
        raise InvalidInputError(
            f"{directory}: {tool.display_name} does not keep this unit's state outside the working directory "
            f"({store.described}). The state is lost when the directory is removed, as a CI job's directory is "
            f"when the job ends. Configure remote state storage, then run {tool.setup_command} again."
        )
    return (
        f"{directory}: {tool.display_name} keeps this unit's state outside the working directory ({store.described})."
    )
