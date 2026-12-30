"""Reading a run statement: the file ``--statement`` names, or the one kept beside a record package.

The server signs one statement when a run ends, and the one-run download places it beside the record's package, under
a fixed name. Only ``image statement`` asks the server for a statement, and it writes its own copy under the
contract's fixed name (``RUN_STATEMENT_FILE_NAME``). Everything here reads a statement from a file, as untrusted
bytes: a regular file, reached through no link, no larger than the contract allows. The contract's verifier decides
what the bytes are.
"""

from __future__ import annotations

import os
from pathlib import Path

from iltero_schemas.statement import MAX_RUN_STATEMENT_BYTES, RUN_STATEMENT_FILE_NAME

from iltero.core.exceptions import InvalidInputError
from iltero.core.fs import open_ro


def statement_bytes(path: Path) -> bytes:
    """The bytes of the run statement at ``path``, or an input error: a link, a file that is not regular, or a file
    larger than the contract allows is refused, never read in part."""
    with open_ro(path) as handle:
        data = handle.read(MAX_RUN_STATEMENT_BYTES + 1)
    if len(data) > MAX_RUN_STATEMENT_BYTES:
        raise InvalidInputError(
            f"{path}: This file is larger than {MAX_RUN_STATEMENT_BYTES} bytes, so it is not a run statement."
        )
    return data


def statement_beside(package: Path) -> Path | None:
    """The path of the run statement kept beside the record package at ``package``, or ``None`` when there is none.

    The statement sits in the folder that holds the package, never inside it. Something at that name that is not a
    regular file is refused, as it is for ``--statement``.
    """
    path = package.absolute().parent / RUN_STATEMENT_FILE_NAME
    try:
        os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise InvalidInputError(f"Cannot open {path}: {exc.strerror}.") from exc
    return path
