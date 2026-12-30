"""The infrastructure-as-code tools the CLI can read.

Each tool is an ``IacTool`` in ``IAC_TOOLS``. Adding one means writing its
adapter and adding it to the source tuple below. The rest of the CLI asks
this registry for a tool and never imports an adapter for one.
"""

from __future__ import annotations

from collections.abc import Iterable

from iltero_schemas.models.common.vocabulary import SCHEME_UNIT

from iltero.assurance.iac.adapters.terraform.tool import Terraform
from iltero.assurance.iac.tool import IacTool
from iltero.config.load import LoadedConfig
from iltero.core.exceptions import IntegrityError, InvalidInputError, UsageError

__all__ = ["DEFAULT_IAC_TOOL", "IAC_TOOLS", "plan_tool_of", "project_tool", "tool_named"]

# Every IaC tool the CLI can read.
_TOOLS: tuple[IacTool, ...] = (Terraform(),)


def _registry(tools: tuple[IacTool, ...]) -> dict[str, IacTool]:
    """The tools by name. The import stops if two tools share a name or a subject scheme.

    It also stops if a tool takes the scheme a deployment's subject is named in.
    A subject's scheme decides how events and coverage count it, so each one
    must belong to one tool only.
    """
    registry: dict[str, IacTool] = {}
    schemes = {SCHEME_UNIT}
    for tool in tools:
        if tool.name in registry:
            raise ValueError(f"two IaC tools have the name {tool.name!r}")
        if tool.subject_scheme in schemes:
            raise ValueError(f"the subject scheme {tool.subject_scheme!r} of {tool.name!r} is taken")
        registry[tool.name] = tool
        schemes.add(tool.subject_scheme)
    return registry


IAC_TOOLS: dict[str, IacTool] = _registry(_TOOLS)

# The tool an IaC check reads when it runs with no configuration file, on the options it is given alone.
DEFAULT_IAC_TOOL = Terraform.name


def tool_named(name: str) -> IacTool:
    """The registered tool a record names.

    The contract may name a tool this build has no reader for, when the record
    came from a newer version. The record is not damaged, so this is an input
    the build cannot read.
    """
    tool = IAC_TOOLS.get(name)
    if tool is None:
        raise InvalidInputError(f"The record names the IaC tool {name!r}, which this version of the CLI cannot read.")
    return tool


def plan_tool_of(name: str, collectors: Iterable[str]) -> IacTool:
    """The tool a record names, held to its evidence: the record keeps a plan that this tool collected.

    ``collectors`` is the collector of every entry in the record's evidence list.
    A record that keeps no plan its own tool collected tells two stories about
    its plan, so it is refused as damaged.
    """
    tool = tool_named(name)
    if tool.plan_collector not in set(collectors):
        raise IntegrityError(f"The record names the IaC tool {name!r} but keeps no plan that this tool collected.")
    return tool


def project_tool(config: LoadedConfig | None) -> IacTool:
    """The tool whose files the project's IaC checks read: the one its configuration names, or the default when the
    check runs with no configuration file.

    A configuration that names no tool is a project that checks no IaC change, so an IaC check refuses it rather than
    guess. A configuration that names a tool this build cannot read is an input error, so a check never reads one
    tool's files as another's.
    """
    if config is None:
        return IAC_TOOLS[DEFAULT_IAC_TOOL]
    name = config.config.iac_tool
    if name is None:
        raise UsageError(
            f"{config.path}: The project names no infrastructure-as-code (IaC) tool, so the CLI cannot check an "
            f"IaC change. Add iac_tool with one of these values: {', '.join(sorted(IAC_TOOLS))}."
        )
    tool = IAC_TOOLS.get(name)
    if tool is None:
        raise InvalidInputError(
            f"{config.path}: iac_tool names {name!r}, which this version of the CLI cannot read. "
            f"The CLI reads {', '.join(sorted(IAC_TOOLS))}."
        )
    return tool
