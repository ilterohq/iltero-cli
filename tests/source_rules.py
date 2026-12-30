"""Read the CLI's source as syntax trees, for the tests that check its structure.

The layering tests, the IaC rules and the rules between change types all read the source the same way, so they
share these helpers.
"""

from __future__ import annotations

import ast
from collections.abc import Iterator
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "iltero"


def modules() -> Iterator[tuple[Path, ast.Module]]:
    """Every module of the package, with its syntax tree. The vendored binary's folder is left out."""
    for path in sorted(PACKAGE.rglob("*.py")):
        if "_vendor" in path.parts:
            continue
        yield path, ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def imports(tree: ast.Module, path: Path | None = None) -> Iterator[tuple[str, ast.stmt]]:
    """Every imported module name, with relative imports resolved against ``path``."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name, node
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level and path is not None:
                package = ("iltero", *path.relative_to(PACKAGE).parent.parts)
                prefix = ".".join(package[: len(package) - node.level + 1])
                base = f"{prefix}.{node.module}" if node.module else prefix
            for alias in node.names:
                yield f"{base}.{alias.name}", node


def dotted(path: Path) -> str:
    """The module name of a folder or file below the package, such as ``iltero.assurance.iac.adapters``."""
    return ".".join(("iltero", *path.with_suffix("").parts))


def names_module(name: str, module: str) -> bool:
    """Whether an imported name is ``module`` itself or one of its members."""
    return name == module or name.startswith(module + ".")


def module_exists(name: str) -> bool:
    """Whether a dotted name such as ``iltero.assurance.iac.tool`` is a module or a package of the CLI."""
    relative = Path(*name.split(".")[1:])
    return (PACKAGE / relative).with_suffix(".py").is_file() or (PACKAGE / relative / "__init__.py").is_file()
