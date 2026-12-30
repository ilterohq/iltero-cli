"""``iltero init``: write a project configuration from the values you give it.

The file says which infrastructure-as-code (IaC) tool the project uses, where
its assertions are, and which git ref means which environment. It also says which stages the project's records leave out
on purpose. The post-verify stage is left out unless you ask for it, because
it needs the pipeline to read the deployed resources back twice after the
apply. Nothing else is written — no example
values, no placeholder to delete, no link to a server. A
configuration you did not ask for is one you have to read before you can
trust it.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.iac.tool_names import IAC_TOOLS

from iltero.config.write import paired_rules, project_root, write_config
from iltero.core.console import print_info, print_styled
from iltero.core.exceptions import UsageError

_ASSERTIONS = typer.Option(
    "--assertions", help="A file or folder of this project's assertions, relative to the project. Repeatable."
)
_INCLUDE_STARTER_ASSERTIONS = typer.Option(
    "--include-starter-assertions",
    help="Also check the starter assertions shipped with iltero-schemas, in runs the server did not open.",
)
_ENVIRONMENT = typer.Option(
    "--environment", help="An environment name. Repeatable. Each one pairs with a --git-ref in order."
)
_GIT_REF = typer.Option(
    "--git-ref",
    help="The git ref that selects an environment, such as branch:main, tag:v1 or pattern:feature/.* (a regular "
    "expression). Repeatable.",
)
_EXPECT_POST_VERIFY = typer.Option(
    "--expect-post-verify",
    help="Expect the post-verify stage. Use it when your pipeline reads the deployed resources back twice after the "
    "apply.",
)
# The stage a new project leaves out unless asked. It needs the pipeline to read the deployed resources back twice
# after the apply, which a pipeline set up before this stage existed does not do.
POST_VERIFY = Stage.POST_VERIFY.value
_IAC_TOOL = typer.Option(
    "--iac-tool",
    help=(
        f"The infrastructure-as-code (IaC) tool whose files the checks read: {' or '.join(sorted(IAC_TOOLS))}. "
        "Leave it out for a project that checks only images."
    ),
)
_PROJECT_DIR = typer.Option(
    "--project-dir", help="The project folder to write the configuration in (default: the current folder)."
)


def init(
    assertions: Annotated[list[str] | None, _ASSERTIONS] = None,
    include_starter_assertions: Annotated[bool, _INCLUDE_STARTER_ASSERTIONS] = False,
    environment: Annotated[list[str] | None, _ENVIRONMENT] = None,
    git_ref: Annotated[list[str] | None, _GIT_REF] = None,
    expect_post_verify: Annotated[bool, _EXPECT_POST_VERIFY] = False,
    iac_tool: Annotated[str | None, _IAC_TOOL] = None,
    project_dir: Annotated[Path | None, _PROJECT_DIR] = None,
) -> None:
    """Set up a project: write .iltero/config.yml from the options you give. It never overwrites a file."""
    if iac_tool is not None and iac_tool not in IAC_TOOLS:
        raise UsageError(f"--iac-tool {iac_tool} is not supported. Use {' or '.join(sorted(IAC_TOOLS))}.")
    rules = paired_rules(environment or [], git_ref or [])
    left_out = [] if expect_post_verify else [POST_VERIFY]
    path = write_config(
        project_root(project_dir), iac_tool, assertions or [], include_starter_assertions, rules, left_out
    )
    print_info(f"Wrote {path}.")
    print_info(f"IaC tool: {iac_tool or 'none, so the project checks no IaC change'}")
    print_info(f"Starter assertions: {'checked' if include_starter_assertions else 'not checked'}")
    if rules:
        print_info("Environments:")
    for rule in rules:
        print_styled(f"{rule.name}: {rule.ref_type} {rule.ref_name}", indent=2)
    print_info(f"Stages left out on purpose: {', '.join(left_out) or 'none'}")
    if POST_VERIFY in left_out:
        print_info(
            "post_verify is left out. When your pipeline reads the deployed resources back twice after the apply, "
            "remove it from stages.out_of_scope."
        )
