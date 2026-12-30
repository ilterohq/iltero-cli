"""Version information.

Derived from installed package metadata rather than a second literal.
``pyproject.toml`` is the single source of truth: a hardcoded copy here drifts
the moment a release bumps one and not the other, and this value is stamped
into every CAR's provenance as ``cli_version`` — so the drift lands in the
record, claiming a record was produced by a version that did not produce it.

A source checkout with nothing installed reports ``0.0.0+unknown``. That is
deliberate: an honest "unknown" is better evidence than a confidently wrong
version number.
"""

from importlib.metadata import PackageNotFoundError, version
from typing import Final

# The name every document this tool writes gives as its writer.
TOOL_NAME: Final = "iltero"

try:
    __version__ = version("iltero-cli")
except PackageNotFoundError:  # pragma: no cover - source checkout, not installed
    __version__ = "0.0.0+unknown"
