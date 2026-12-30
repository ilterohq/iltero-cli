"""Write a project configuration the loader accepts, from the values it was given.

``iltero init`` writes ``.iltero/config.yml`` and nothing else. What goes in
it is what the caller passed: the assertion paths, and one rule per
environment. The rest of the document is the shape the loader requires —
empty lists where a project has nothing to say yet — never a guess at what
someone might want. No link to a server is written. Linking a
project is a separate, deliberate act.

The file is built as data and checked against the same model that reads it,
so a configuration this command writes is one the next command can load. A
value that model refuses came from a flag, so it is reported as one: the
option, the rule it broke, and nothing else.

It is written where a project keeps it, so it is an ordinary project file —
readable by whatever runs next, unlike the private state and output this CLI
writes elsewhere — and it is created in one step that fails if anything is
already there.
"""

from __future__ import annotations

import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from iltero.config.load import CONFIG_DIR, CONFIG_FILE
from iltero.config.schema import CONFIG_VERSION, POSTPONE, ProjectConfig
from iltero.core.exceptions import RecordNotSavedError, UsageError, contract_problems
from iltero.core.fs import create_new, is_link
from iltero.core.validation import paired_once_each

# How a rule is written on the command line: ``branch:main``, ``tag:v1``, ``pattern:feature/.*``.
RULE_SEPARATOR = ":"
REF_TYPES = ("branch", "tag", "pattern")
# A project file, not private state: whatever runs next has to be able to read it.
CONFIG_MODE = 0o644


@dataclass(frozen=True)
class EnvironmentRule:
    """One environment and the git ref that selects it."""

    name: str
    ref_type: str
    ref_name: str


def parse_git_ref(value: str) -> tuple[str, str]:
    """``branch:main`` as the two parts the configuration stores; anything else is a usage error."""
    kind, separator, name = value.partition(RULE_SEPARATOR)
    if not separator or not name:
        raise UsageError(f"--git-ref {value}: Write the value like {RULE_SEPARATOR.join(('branch', 'main'))}.")
    if kind not in REF_TYPES:
        raise UsageError(f"--git-ref {value}: The kind must be one of {', '.join(REF_TYPES)}.")
    return kind, name


def paired_rules(names: list[str], refs: list[str]) -> tuple[EnvironmentRule, ...]:
    """The ``--environment``/``--git-ref`` pairs, matched by the order they were given."""
    pairs = paired_once_each(
        names, refs, left_flag="--environment", right_flag="--git-ref", subject="rule per environment"
    )
    return tuple(EnvironmentRule(name, *parse_git_ref(ref)) for name, ref in pairs)


def config_document(
    iac_tool: str | None,
    assertions: list[str],
    include_starter_assertions: bool,
    rules: tuple[EnvironmentRule, ...],
    out_of_scope: list[str],
) -> dict[str, Any]:
    """The configuration as data: the values that were passed, and the empty shape around them. ``iac_tool`` is
    written only for a project that checks IaC changes."""
    if not assertions and not include_starter_assertions:
        raise UsageError(
            "Pass --assertions or --include-starter-assertions. A project must say which assertions it checks."
        )
    if not rules:
        raise UsageError("Pass --environment and --git-ref. A project must say which branch is which environment.")
    return {
        "version": CONFIG_VERSION,
        **({} if iac_tool is None else {"iac_tool": iac_tool}),
        "assertions": {
            "paths": assertions,
            "include_starter_assertions": include_starter_assertions,
            "custom_policies": [],
            "scanner_check_mapping": None,
            "iac_scanner_requirements": [],
            "image_scanner_requirements": [],
            "local_exceptions": None,
            "values_known_after_deployment": POSTPONE,
        },
        "redaction": {"additional_paths": [], "exempt_paths": []},
        "environments": {rule.name: {"git_ref": {"type": rule.ref_type, "name": rule.ref_name}} for rule in rules},
        "stages": {"out_of_scope": out_of_scope},
    }


def _checked(written: dict[str, Any]) -> dict[str, Any]:
    """The document, when the model that reads a configuration accepts it; a usage error naming the rule otherwise."""
    try:
        ProjectConfig.model_validate(written)
    except ValidationError as exc:
        problems = contract_problems(exc, show_document_keys=True)
        raise UsageError(f"The CLI does not accept this as a configuration: {problems}") from None
    return written


def project_root(root: Path | None) -> Path:
    """The project to write in: the path as the shell meant it, and it has to be a directory that exists."""
    chosen = (root or Path.cwd()).expanduser().resolve(strict=False)
    if not chosen.is_dir():
        raise UsageError(f"--project-dir {chosen}: This is not a folder.")
    return chosen


def write_config(
    root: Path,
    iac_tool: str | None,
    assertions: list[str],
    include_starter_assertions: bool,
    rules: tuple[EnvironmentRule, ...],
    out_of_scope: list[str],
) -> Path:
    """Write ``<root>/.iltero/config.yml``; an existing configuration is never overwritten."""
    written = _checked(config_document(iac_tool, assertions, include_starter_assertions, rules, out_of_scope))
    directory = root / CONFIG_DIR
    try:
        directory.mkdir(exist_ok=True)
        st = directory.lstat()
    except OSError as exc:
        raise UsageError(f"The CLI cannot create {directory}: {exc.strerror}.") from None
    if is_link(st) or not stat.S_ISDIR(st.st_mode):
        raise UsageError(f"{directory} is a link or a file. Replace it with a folder.")
    path = directory / CONFIG_FILE
    text = yaml.safe_dump(written, sort_keys=False, default_flow_style=False)
    try:
        create_new(path, text.encode("utf-8"), mode=CONFIG_MODE)
    except RecordNotSavedError as exc:
        raise UsageError(f"{exc.message} Edit it, or remove it first.") from None
    return path
