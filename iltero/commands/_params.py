"""Typer glue shared by command modules: validated options, the output format, and the root options object."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

import typer

from iltero.assurance.bundle.signing_keys import SIGNING_KEYS_FILE_OPTION, SigningKeysSource
from iltero.assurance.car.loaded_record import Record
from iltero.assurance.car.run_statement_file import statement_beside
from iltero.core.exceptions import UsageError
from iltero.core.settings import IlteroSettings


class Format(StrEnum):
    """How a command prints its result: text for a person, json for a runner."""

    TEXT = "text"
    JSON = "json"


FORMAT = typer.Option("--format", help="Output format: text for a person, or json for a script or CI system.")
CONFIG = typer.Option("--config", help="Path to .iltero/config.yml (default: found from the current folder).")
SIGNING_KEYS_FILE = typer.Option(
    SIGNING_KEYS_FILE_OPTION,
    help="The server's signing keys file, which lists the public keys that server signs with. Get it from the server's "
    "operator. Overrides ILTERO_SIGNING_KEYS_FILE.",
    show_default=False,
)


@dataclass(frozen=True)
class RootOptions:
    """Options accepted by every command, read from the root callback."""

    scratch_dir: Path | None
    allow_scratch_in_working_tree: bool


def validated(validator: Callable[..., str], field: str) -> Callable[[str | None], str | None]:
    """Turn a validator that raises ``UsageError`` into a Typer option callback."""

    def callback(value: str | None) -> str | None:
        if value is None:
            return None
        try:
            return validator(value, field=field)
        except UsageError as exc:
            raise typer.BadParameter(exc.message) from exc

    return callback


def root_options(ctx: typer.Context) -> RootOptions:
    """The root options stored by the root callback."""
    options = ctx.find_root().obj
    if not isinstance(options, RootOptions):
        raise RuntimeError("root options were not initialised")
    return options


STATEMENT = typer.Option(
    "--statement",
    help="The run statement the server signed when the record's run ended. Without it, the CLI reads the one beside "
    "a record package, if there is one.",
    exists=True,
    dir_okay=False,
    show_default=False,
)
REPORT_STATEMENT = typer.Option(
    "--statement",
    help="The run statement the server signed when the record's run ended. The report reads no statement beside a "
    "record package.",
    exists=True,
    dir_okay=False,
    show_default=False,
)


def run_statement_path(statement: Path | None, record: Record, *, pick_up: bool) -> Path | None:
    """The run statement's file: the one ``--statement`` names, else, with ``pick_up``, the one kept beside the
    record package ``record`` was read from, else ``None``."""
    if statement is not None:
        return statement
    if pick_up and record.manifest is not None:
        return statement_beside(record.root)
    return None


def signing_keys_source(
    signing_keys_file: Path | None, *read: Path | None, config_file: Path | None = None
) -> SigningKeysSource:
    """The signing keys file a command with the option was given: ``--signing-keys-file``, else the one
    ``ILTERO_SIGNING_KEYS_FILE`` names.

    ``read`` names the records, run statements, run lists, audit packages, manifests and expectations files the command
    reads, the folders it reads them from and ``--out``. ``None`` stands for one that was not given. A given file inside
    such a folder, or in the same folder as such a file, is refused. ``config_file`` is the
    configuration file ``--config`` names, when the command reads one.
    """
    path = signing_keys_file if signing_keys_file is not None else IlteroSettings().signing_keys_file
    source = SigningKeysSource(path, option_offered=True, config_file=config_file)
    source.keep_apart_from(*(each for each in read if each is not None))
    return source
