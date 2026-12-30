"""Hiding the scratch folder's path in what the command prints.

The command checks the package's files in a private scratch folder that it removes afterwards, so a path under that
folder means nothing to a reader. Wherever one appears, in a message, a problem, a note or the verification report, it
is shown as the path inside the package.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Final

from iltero.core.exceptions import sanitize_error_message

# What stands in for the scratch folder itself, when a text names it with nothing after it.
THE_PACKAGE: Final = "the audit package"
# A separator after the folder's path: either slash, whichever system wrote it.
_SEPARATOR: Final = r"[/\\]"
# The rest of a path under the folder: it runs until a space, a quote or punctuation that ends a path in a message.
_REST_OF_THE_PATH: Final = r"([^\s\"':;,()]*)"


def _spellings(folder: Path) -> list[str]:
    """Every way the folder may be written, longest first. A message names the folder as the CLI's message cleaning
    leaves it, which hides the user's name in a home folder path."""
    plain = {str(folder), str(folder.absolute()), str(folder.resolve(strict=False))}
    forms = plain | {sanitize_error_message(form, max_length=4096) for form in plain}
    return sorted(forms, key=len, reverse=True)


def _inside_the_package(found: re.Match[str]) -> str:
    """The path after the scratch folder, written as a path inside the package: with ``/`` between its parts, as the
    package names its files on every system."""
    return found.group(1).replace("\\", "/")


def hidden(text: str, folder: Path) -> str:
    """``text`` with the path of ``folder`` removed, so a path under it reads as a path inside the package."""
    for form in _spellings(folder):
        text = re.sub(re.escape(form) + _SEPARATOR + _REST_OF_THE_PATH, _inside_the_package, text)
        text = text.replace(form, THE_PACKAGE)
    return text


def hidden_in(value: Any, folder: Path) -> Any:
    """``value``, a JSON document, with the path of ``folder`` removed from every text in it."""
    if isinstance(value, str):
        return hidden(value, folder)
    if isinstance(value, list):
        return [hidden_in(item, folder) for item in value]
    if isinstance(value, dict):
        return {key: hidden_in(item, folder) for key, item in value.items()}
    return value
