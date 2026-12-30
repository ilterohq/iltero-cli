"""Find the line of Terraform code that declares a resource.

A plan names each resource by its address, such as ``aws_s3_bucket.logs`` or
``module.network.aws_subnet.private[0]``. It does not say in which file or
on which line the resource is written. This module searches the unit's
``.tf`` files for the block that declares it: ``resource "aws_s3_bucket"
"logs" {``. A resource inside a module lives in the module's own folder. The
module's ``source`` names that folder when it is a local path. For a module
from a registry or another remote source, the line is the one that calls the
module.

The search reads only regular files, within size caps, and never leaves the
folder it is given as its boundary. It reads each folder once and keeps only
where each block starts. It is a best effort: an address it cannot place has
no line.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from itertools import islice
from pathlib import Path
from typing import TypeAlias

from iltero.assurance.iac.tool import SourceLine
from iltero.core.exceptions import InvalidInputError
from iltero.core.fs import read_capped

# The largest .tf file the search reads, the most .tf files it reads in one folder, and the most bytes it reads in
# all. Real configurations are far smaller. The caps bound the work a repository can cause.
MAX_SOURCE_BYTES = 4 * 1024 * 1024
MAX_SOURCE_FILES = 1000
MAX_SEARCH_BYTES = 32 * 1024 * 1024
# The most entries the search lists in one folder. A folder with more is not searched.
MAX_FOLDER_ENTRIES = 10_000
_LABEL = r'"?([A-Za-z_][A-Za-z0-9_-]*)"?'
# The first line of a block, such as ``resource "aws_s3_bucket" "logs" {``. A label may be written bare.
_DECLARED = re.compile(rf"\s*(resource|data|module)\s+{_LABEL}(?:\s+{_LABEL})?\s*\{{")
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
_SOURCE = re.compile(r'\s*source\s*=\s*"([^"]+)"')
_LOCAL = ("./", "../")
# A block by its keyword and its labels: ("resource", "aws_s3_bucket", "logs") or ("module", "network").
Key: TypeAlias = tuple[str, ...]


def _parts(address: str) -> list[str] | None:
    """The address split at its dots, without the instance keys in brackets, which may hold dots of their own.

    ``None`` for brackets or quotes that do not close.
    """
    parts: list[str] = []
    current: list[str] = []
    depth = 0
    quoted = escaped = False
    for char in address:
        if quoted:
            quoted, escaped = (True, False) if escaped else (char != '"', char == "\\")
        elif char == '"' and depth > 0:
            quoted = True
        elif char in "[]":
            depth += 1 if char == "[" else -1
            if depth < 0:
                return None
        elif depth == 0 and char == ".":
            parts.append("".join(current))
            current = []
        elif depth == 0:
            current.append(char)
    if quoted or depth != 0:
        return None
    parts.append("".join(current))
    return parts


def _split(address: str) -> tuple[list[str], Key] | None:
    """The module names of a resource's address, and the key of its block. ``None`` for any other address."""
    parts = _parts(address)
    if parts is None:
        return None
    modules: list[str] = []
    while len(parts) > 2 and parts[0] == "module":
        modules.append(parts[1])
        parts = parts[2:]
    mode = "resource"
    if len(parts) == 3 and parts[0] == "data":
        mode, parts = "data", parts[1:]
    if len(parts) != 2 or not all(_NAME.fullmatch(name) for name in (*modules, *parts)):
        return None
    return modules, (mode, *parts)


def _module_source(lines: list[str], start: int) -> str | None:
    """The ``source`` written directly in the block that opens on line ``start``, which may close on that line."""
    opening = lines[start]
    rest = opening[opening.index("{") + 1 :]
    if found := re.search(r'(?:^|[\s{,;])source\s*=\s*"([^"]+)"', rest):
        return found.group(1)
    depth = 1 + rest.count("{") - rest.count("}")
    for line in lines[start + 1 :]:
        if depth <= 0:
            return None
        if depth == 1 and (found := _SOURCE.match(line)):
            return found.group(1)
        depth += line.count("{") - line.count("}")
    return None


@dataclass(frozen=True)
class _Folder:
    """Where each block of one folder starts, and the source each module block names."""

    blocks: dict[Key, SourceLine]
    sources: dict[str, str]


class _Code:
    """The .tf files of the folders one search reads, each folder indexed once."""

    def __init__(self, boundary: Path) -> None:
        self._boundary = boundary
        self._folders: dict[Path, _Folder] = {}
        self._read = 0

    def folder(self, folder: Path) -> _Folder:
        if folder not in self._folders:
            self._folders[folder] = self._index(folder)
        return self._folders[folder]

    def _lines(self, path: Path) -> list[str] | None:
        if self._read >= MAX_SEARCH_BYTES:
            return None
        try:
            data = read_capped(path, min(MAX_SOURCE_BYTES, MAX_SEARCH_BYTES - self._read))
        except InvalidInputError:
            return None
        self._read += len(data)
        try:
            return data.decode("utf-8").splitlines()
        except UnicodeDecodeError:
            return None

    def _index(self, folder: Path) -> _Folder:
        indexed = _Folder({}, {})
        try:
            entries = list(islice(folder.iterdir(), MAX_FOLDER_ENTRIES + 1))
        except OSError:
            return indexed
        if len(entries) > MAX_FOLDER_ENTRIES:
            return indexed
        names = sorted(path for path in entries if path.suffix == ".tf")[:MAX_SOURCE_FILES]
        for path in names:
            lines = self._lines(path)
            for index, line in enumerate(lines or []):
                declared = _DECLARED.match(line)
                if declared is None:
                    continue
                key: Key = tuple(label for label in declared.groups() if label is not None)
                if key in indexed.blocks:
                    continue
                indexed.blocks[key] = SourceLine(path, index + 1)
                if key[0] == "module" and len(key) == 2 and (source := _module_source(lines or [], index)):
                    indexed.sources[key[1]] = source
        return indexed

    def inside(self, folder: Path) -> Path | None:
        """``folder`` once its links are followed, when it is a folder within the boundary."""
        try:
            resolved = folder.resolve(strict=False)
            return resolved if resolved.is_relative_to(self._boundary) and resolved.is_dir() else None
        except (OSError, ValueError):
            # A path the system cannot use, such as one holding a NUL character.
            return None


def _locate(code: _Code, folder: Path, address: str) -> SourceLine | None:
    split = _split(address)
    if split is None:
        return None
    modules, key = split
    for module in modules:
        indexed = code.folder(folder)
        call = indexed.blocks.get(("module", module))
        if call is None:
            return None
        source = indexed.sources.get(module)
        inner = code.inside(folder / source) if source is not None and source.startswith(_LOCAL) else None
        if inner is None:
            return call
        folder = inner
    return code.folder(folder).blocks.get(key)


def locate(directory: Path, addresses: Iterable[str], boundary: Path) -> dict[str, SourceLine]:
    """The line that declares each address the search can place, among the code of ``directory``."""
    code = _Code(boundary.resolve(strict=False))
    start = code.inside(directory)
    if start is None:
        return {}
    found = {address: _locate(code, start, address) for address in dict.fromkeys(addresses)}
    return {address: line for address, line in found.items() if line is not None}
