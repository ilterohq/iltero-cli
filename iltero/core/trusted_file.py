"""Reading a file that decides what the CLI trusts, such as a signing keys file or admission expectations."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Final

from iltero.core.exceptions import InvalidInputError
from iltero.core.fs import open_ro, program_replaceable_by_another_user

# The status of a file only its owner may write, owned by root, which the rule accepts whoever runs the CLI. It
# stands for a file that is about to be written, so that only its folder is judged.
_NEW_FILE: Final = os.stat_result((stat.S_IFREG | 0o600, 0, 0, 1, 0, 0, 0, 0, 0, 0))


def folder_replaceable_by_another_user(folder: Path) -> bool:
    """Whether ``read_capped_unreplaceable`` would refuse a new file in ``folder`` because of the folder."""
    return program_replaceable_by_another_user(_NEW_FILE, os.stat(folder))


def read_capped_unreplaceable(path: Path, cap: int) -> bytes:
    """The whole file, as ``read_capped`` reads it, when no other user could replace it, or an input error.

    The file decides what the CLI trusts, so it is held to the rule for a program the CLI starts: no other user owns
    it or its folder, and no group or other user may write to it, or to its folder unless that folder is sticky.
    """
    with open_ro(path) as handle:
        if program_replaceable_by_another_user(os.fstat(handle.fileno()), os.stat(path.parent)):
            raise InvalidInputError(f"{path}: Another user could replace this file, so the CLI does not trust it.")
        data = handle.read(cap + 1)
    if len(data) > cap:
        raise InvalidInputError(f"{path}: The file is larger than {cap} bytes.")
    return data
