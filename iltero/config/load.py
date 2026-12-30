"""Finding and reading ``.iltero/config.yml``.

The configuration lives at ``<project root>/.iltero/config.yml``. It is found
by walking up from a starting directory and stopping at the repository
(the first directory holding ``.git``), never above the user's profile and
never across a filesystem boundary. It is read through the guarded input
path (no links, for the file or the ``.iltero`` directory), capped in size,
and parsed with a YAML loader that accepts no anchors, aliases, custom tags
or repeated keys — the file is data, and a small file must not expand into a
large object graph or quietly override an earlier section. A malformed file
is a usage error that names the path and the offending key. The bytes that
were read are digested so a record can say which configuration produced it.
"""

from __future__ import annotations

import hashlib
import os
import stat
from collections.abc import Hashable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from iltero.config.schema import ProjectConfig
from iltero.core.exceptions import IlteroError, UsageError, contract_problems
from iltero.core.fs import (
    open_ro,
    open_to_every_user,
    replaceable_by_another_user,
    user_home,
    writable_by_another_user,
)

CONFIG_DIR = ".iltero"
CONFIG_FILE = "config.yml"
# A project configuration is a few kilobytes; this is a generous ceiling.
MAX_CONFIG_BYTES = 256 * 1024


class _DataLoader(yaml.SafeLoader):
    """A YAML loader for plain data: no anchors, aliases or repeated keys."""

    def compose_node(self, parent: yaml.Node | None, index: Any) -> yaml.Node | None:
        if self.check_event(yaml.AliasEvent):
            raise yaml.YAMLError("aliases are not allowed")
        node = super().compose_node(parent, index)
        if self.anchors:
            raise yaml.YAMLError(f"anchors are not allowed ({node.start_mark if node else ''})")
        return node

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        keys = [self.construct_object(key_node, deep=deep) for key_node, _ in node.value]
        if not all(isinstance(key, Hashable) for key in keys):
            raise yaml.YAMLError(f"a mapping key is not a plain value at {node.start_mark}")
        if len(keys) != len(set(keys)):
            raise yaml.YAMLError(f"a key is repeated in the mapping at {node.start_mark}")
        return super().construct_mapping(node, deep)


@dataclass(frozen=True)
class LoadedConfig:
    """A validated configuration, the project root its paths are relative to, and the file's digest."""

    root: Path
    path: Path
    digest: str
    config: ProjectConfig


def project_root_of(config_path: Path) -> Path:
    """The project root a configuration file belongs to; the file must be ``<root>/.iltero/config.yml``."""
    if config_path.name != CONFIG_FILE or config_path.parent.name != CONFIG_DIR:
        raise UsageError(f"{config_path}: The configuration file must be named {CONFIG_DIR}/{CONFIG_FILE}.")
    return config_path.parent.parent


def _is_repository(directory: Path) -> bool:
    return (directory / ".git").exists()


def _repository_root(directory: Path, home: Path) -> Path | None:
    """The repository root at ``directory`` or above it, before home or the filesystem root, or ``None``.

    A folder every user may write to (``/tmp``) is never taken for one: anyone
    could have made the ``.git`` in it.
    """
    for level in (directory, *directory.parents):
        if level in (home, Path(level.anchor)):
            return None
        if _is_repository(level) and not open_to_every_user(os.lstat(level)):
            return level
    return None


def enclosing_repository(directory: Path) -> Path | None:
    """The nearest folder at or above ``directory`` that holds a ``.git``, before home or the filesystem root.

    Unlike :func:`repository_root`, it never walks past a repository. A repository in a folder every user may write to
    is refused, because anyone could have made it, and walking past it would name an outer repository's commit.
    """
    home = user_home()
    try:
        for level in (directory, *directory.parents):
            if level in (home, Path(level.anchor)):
                return None
            if _is_repository(level):
                if open_to_every_user(os.lstat(level)):
                    raise UsageError(
                        f"{level}: Every user may write to this folder, so the CLI does not trust its git repository."
                    )
                return level
    except OSError as exc:
        raise UsageError(f"The CLI cannot search for a git repository from {directory}: {exc.strerror}.") from exc
    return None


def repository_of_current_folder() -> Path | None:
    """The git repository that holds the current folder, or ``None`` outside one."""
    return enclosing_repository(Path.cwd().resolve(strict=False))


def repository_root(directory: Path) -> Path | None:
    """The root of the repository that holds ``directory``, or ``None`` when no repository does."""
    try:
        return _repository_root(directory.resolve(strict=False), user_home())
    except OSError as exc:
        raise UsageError(f"The CLI cannot search for a git repository from {directory}: {exc.strerror}.") from exc


@dataclass(frozen=True)
class Found:
    """A project root the walk found, and whether it lies outside every repository."""

    root: Path
    outside_repository: bool


def _find(start: Path) -> Found | None:
    current = start.resolve(strict=False)
    home = user_home()
    try:
        device = os.stat(current).st_dev
        for candidate in (current, *current.parents):
            if candidate in (home, Path(candidate.anchor)) or os.stat(candidate).st_dev != device:
                return None
            if (candidate / CONFIG_DIR / CONFIG_FILE).is_file():
                return Found(candidate, outside_repository=_repository_root(candidate, home) is None)
            if _is_repository(candidate):
                return None
    except OSError as exc:
        raise UsageError(f"The CLI cannot search for a configuration file from {start}: {exc.strerror}.") from exc
    return None


def find_config(start: Path) -> Path | None:
    """The project root whose ``.iltero/config.yml`` governs ``start``, or ``None``.

    The nearest configuration wins. The walk stops at the repository root
    (inclusive), before the user's home directory, before the filesystem root,
    and at a filesystem boundary. The home directory holds no project: on
    Linux and macOS the tool keeps its own state there.
    """
    found = _find(start)
    return None if found is None else found.root


def load_found(start: Path) -> LoadedConfig | None:
    """The configuration the walk from ``start`` finds, read, or ``None`` when there is none.

    One found above every repository, in a shared parent such as ``/tmp``, is
    refused if another user could have written it, because it decides which
    checks run. The check is made on the file as it is opened, so nothing can
    be swapped in between. One inside a repository came with the checkout, and
    its digest is recorded like every other input's.
    """
    found = _find(start)
    return None if found is None else _load(found.root, check_writers=found.outside_repository)


def parse_yaml(data: bytes, *, source: str) -> Any:
    """Parse YAML data under the loader's restrictions."""
    try:
        return yaml.load(data, Loader=_DataLoader)  # noqa: S506 — a SafeLoader subclass, further restricted
    except (yaml.YAMLError, RecursionError, UnicodeError) as exc:
        raise UsageError(f"{source}: The file is not valid YAML: {exc}") from exc


def _foreign(path: Path) -> str:
    return (
        f"{path} lies outside any repository, and another user owns it or every user may write to it. "
        "The CLI does not use a configuration someone else could have placed there. "
        "Move the project into a repository, or name the file with --config."
    )


def load(root: Path) -> LoadedConfig:
    """Read and validate ``<root>/.iltero/config.yml``, a file the user named."""
    return _load(root, check_writers=False)


def _load(root: Path, *, check_writers: bool) -> LoadedConfig:
    directory = root / CONFIG_DIR
    path = directory / CONFIG_FILE
    try:
        folder = os.lstat(directory)
        if stat.S_ISLNK(folder.st_mode):
            raise UsageError(f"{directory} is a link. The configuration folder must be part of the project.")
        if check_writers and replaceable_by_another_user(os.lstat(root)):
            raise UsageError(
                f"{root} lies outside any repository, and every user may replace what is in it. "
                "The CLI does not use a configuration someone else could have placed there. "
                "Move the project into a repository, or name the file with --config."
            )
        if check_writers and writable_by_another_user(folder):
            raise UsageError(_foreign(directory))
        with open_ro(path) as handle:
            if check_writers and writable_by_another_user(os.fstat(handle.fileno())):
                raise UsageError(_foreign(path))
            data = handle.read(MAX_CONFIG_BYTES + 1)
    except IlteroError as exc:
        raise UsageError(exc.message) from exc
    except OSError as exc:
        raise UsageError(f"The CLI cannot read {path}: {exc.strerror}.") from exc
    if len(data) > MAX_CONFIG_BYTES:
        raise UsageError(f"{path}: The file is larger than {MAX_CONFIG_BYTES} bytes.")
    raw = parse_yaml(data, source=str(path))
    if not isinstance(raw, dict):
        raise UsageError(f"{path}: The top level of the file must be a mapping.")
    try:
        config = ProjectConfig.model_validate(raw)
    except ValidationError as exc:
        raise UsageError(f"{path}: {contract_problems(exc, show_document_keys=True)}") from exc
    digest = "sha256:" + hashlib.sha256(data).hexdigest()
    return LoadedConfig(root=root.resolve(), path=path, digest=digest, config=config)
