"""Filling a reviewed scanner run with the values the CLI chose for one scan.

A reviewed run names every path the CLI chooses as a placeholder, such as ``{input_file}``. ``{name}`` stands for the
value given and ``{name!r}`` for its Python ``repr``. This module replaces each placeholder, so the scanner process
gets exactly the arguments, environment, files and working folder the run describes.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

from iltero_schemas.models.common.scanners import OutboundNetwork
from iltero_schemas.scanners import ScannerRun

# This must match the placeholder pattern of the contract's scanner run format.
# A placeholder in a run's text: its name, and "!r" when the value is written as Python code.
_PLACEHOLDER = re.compile(r"\{([a-z][a-z_]*)(!r)?\}")
# What a filled value may not hold. A leading dash would read as an option. A NUL would cut the argument short. A line
# break would split a line of the code or of the files a scanner reads.
_REFUSED_IN_VALUES = re.compile(r"^-|[\x00\r\n]")


@dataclass(frozen=True, repr=False)
class FilledScannerRun:
    """A run with every placeholder filled. This is what the CLI passes to the scanner process. Its environment can hold
    a proxy address with a password, so it is never shown."""

    arguments: tuple[str, ...]
    environment: Mapping[str, str]
    # The contents to write at each filled path the run names, before the scanner starts.
    files: Mapping[str, str]
    working_folder: str
    # The contents to write in the working folder at each fixed relative name, before the scanner starts. Then the
    # names of the files the scanner writes there, the files a database run writes in its stage folder, and whether
    # the process may reach the network.
    working_folder_files: Mapping[str, str]
    output_files: tuple[str, ...]
    database_files: tuple[str, ...]
    network: OutboundNetwork


def _fill(text: str, values: Mapping[str, str]) -> str:
    return _PLACEHOLDER.sub(lambda m: repr(values[m.group(1)]) if m.group(2) else values[m.group(1)], text)


def _passed_on_environment(run: ScannerRun, optional: Mapping[str, str]) -> dict[str, str]:
    """Return the variables the job set, named as the scanner receives them.

    ``optional`` is keyed by the placeholder of each variable, as the run's ``optional_environment`` names it. A
    placeholder the run does not name raises ``ValueError``. So does a value that is empty, starts with a dash or holds
    a NUL or a line break. The message never repeats the value.
    """
    names = {placeholder.strip("{}"): name for name, placeholder in run.optional_environment.items()}
    if not set(optional) <= set(names):
        raise ValueError(f"the run passes on from the job only: {sorted(names)}")
    for placeholder, value in optional.items():
        if not value or _REFUSED_IN_VALUES.search(value):
            raise ValueError(
                f"the environment variable {names[placeholder]} is empty, starts with a dash, or holds a NUL or a "
                "line break"
            )
    return {names[placeholder]: value for placeholder, value in sorted(optional.items())}


def fill_scanner_run(
    run: ScannerRun, values: Mapping[str, str], windows: bool, run_description: str, optional: Mapping[str, str]
) -> FilledScannerRun:
    """Replace each placeholder of ``run`` with its value.

    ``run_description`` names the run in a refusal. The environment is the Windows one when ``windows`` is true, and
    the one for Linux and macOS otherwise. The variables of ``optional`` that the job set are added to the
    environment, and a variable the job did not set is left out.

    Raises ``ValueError`` for a value that is missing, unused, empty, starts with a dash, or holds a NUL or a line
    break. It also raises for one value given to two placeholders, because two roles never share a path, and for an
    ``optional`` variable the run does not pass on.
    """
    needed = run.placeholders(windows)
    if set(values) != needed:
        raise ValueError(f"{run_description} needs a value for exactly: {sorted(needed)}")
    for name, value in values.items():
        if not value or _REFUSED_IN_VALUES.search(value):
            raise ValueError(f"{name} is empty, starts with a dash or holds a NUL or a line break")
    if len(set(values.values())) != len(values):
        raise ValueError(f"{run_description} is given one value for two placeholders")
    environment = {name: _fill(value, values) for name, value in run.environment_on(windows).items()}
    passed_on = _passed_on_environment(run, optional)
    return FilledScannerRun(
        arguments=tuple(_fill(argument, values) for argument in run.arguments),
        environment=MappingProxyType({**environment, **passed_on}),
        files=MappingProxyType({values[name]: contents for name, contents in run.files.items()}),
        working_folder=_fill(run.working_folder, values),
        working_folder_files=run.working_folder_files,
        output_files=run.output_files,
        database_files=run.database_files,
        network=run.network,
    )
