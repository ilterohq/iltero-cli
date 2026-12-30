"""``iltero environment detect``: which environment the current git ref maps to.

Local and offline. Exit codes are this command's own contract, which a runner
branches on: ``0`` matched, ``3`` no environment maps to the ref, ``2``
anything else — no configuration, a malformed one, an undeterminable ref, an
unwritable output. With ``--format text`` stdout carries the environment name
alone; ``json`` adds the rule and the ref that chose it and the configuration
that was read. Each CI system in the registry adds a format of its own,
which hands ``environment=NAME`` to later steps of the job. Diagnostics go
to stderr.
"""

from __future__ import annotations

import os
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from iltero.commands._params import CONFIG, Format
from iltero.config.environment import EnvironmentMatch, resolve_environment, resolve_ref_name
from iltero.config.load import LoadedConfig
from iltero.config.sources import loaded_config
from iltero.core.ci import CI_PROVIDERS, CiOutputUnsetError, CiProvider, current_ref
from iltero.core.console import print_error, print_info, print_json, print_warning
from iltero.core.exceptions import IlteroError, UsageError, sanitize_error_message
from iltero.core.exit_codes import ExitCode

app = typer.Typer(no_args_is_help=True)

# Each CI system by the ``--format`` value that writes its job output.
_CI_FORMATS: dict[str, CiProvider] = {provider.cli_format: provider for provider in CI_PROVIDERS.values()}
# The shared formats, and one more for each CI system: a job output that later steps read.
# The members come from the registry, so mypy cannot list them.
DetectFormat = StrEnum(  # type: ignore[misc]
    "DetectFormat", {name: name for name in (*(f.value for f in Format), *_CI_FORMATS)}
)

_DEFAULT_FORMAT = DetectFormat(Format.TEXT)
_REF = typer.Option(
    "--current-git-ref",
    help=(
        "The git ref of the job: refs/heads/NAME, refs/tags/NAME or a bare name. Use it when the CI system does not "
        "give the ref."
    ),
)
_CI_FORMATS_HELP = " ".join(
    f"{name} writes the name to {provider.output_target}." for name, provider in _CI_FORMATS.items()
)
_FORMAT = typer.Option(
    "--format",
    help=(
        "Output format. text prints the environment name. json adds the rule it matched, the current git ref and the "
        f"configuration. {_CI_FORMATS_HELP}"
    ),
)


def _emit(match: EnvironmentMatch, loaded: LoadedConfig, output_format: DetectFormat) -> None:
    provider = _CI_FORMATS.get(output_format.value)
    if provider is not None:
        try:
            provider.write_output(os.environ, "environment", match.name)
        except CiOutputUnsetError as exc:
            message = (
                f"--format {provider.cli_format} works only in {provider.display_name}, "
                f"and {provider.output_target} is not set."
            )
            raise UsageError(message) from exc
    elif output_format.value == Format.JSON:
        print_json(
            {
                "environment": match.name,
                "rule": {"type": match.git_ref.type, "name": match.git_ref.name},
                "current_git_ref": {"name": match.ref.name, "type": match.ref.type, "source": match.ref.source},
                "config": {"path": loaded.path.relative_to(loaded.root).as_posix(), "digest": loaded.digest},
            }
        )
    else:
        print_info(match.name)


# What detect says when the ref deploys to several environments: it never chooses, so the step that uses the
# environment names it.
_SEVERAL = "The command does not choose between them. Name the environment in the pipeline step that uses it."


@app.command("detect")
def detect(
    config: Annotated[Path | None, CONFIG] = None,
    ref: Annotated[str | None, _REF] = None,
    output_format: Annotated[DetectFormat, _FORMAT] = _DEFAULT_FORMAT,
) -> None:
    """Find the environment for the current git ref, using the rules in .iltero/config.yml."""
    try:
        loaded = loaded_config(config)
        if loaded is None:
            raise UsageError(
                "The CLI found no .iltero/config.yml from the current folder. Pass --config with its path."
            )
        ref_name = resolve_ref_name(ref_override=ref, ci_ref=current_ref(os.environ))
        if ref_name is None:
            raise UsageError("The CLI could not find the git ref of this job. Pass --current-git-ref.")
        match = resolve_environment(loaded.config.environments, ref_name, remedy=_SEVERAL)
        if match is None:
            print_warning(f"No environment in {loaded.path} maps to the {ref_name.type} ref {ref_name.name!r}.")
            raise typer.Exit(int(ExitCode.NO_MATCH))
        _emit(match, loaded, output_format)
    except typer.Exit:
        raise
    except IlteroError as exc:
        print_error(exc.message)
        raise typer.Exit(int(ExitCode.USAGE_ERROR)) from exc
    except Exception as exc:  # the runner branches on a fixed set; anything unexpected is a hard failure
        print_error(
            f"The CLI could not detect the environment: {sanitize_error_message(f'{type(exc).__name__}: {exc}')}"
        )
        raise typer.Exit(int(ExitCode.USAGE_ERROR)) from exc
    raise typer.Exit(int(ExitCode.OK))
