"""The other-record files an audit package holds, as the contract looks for them.

The contract asks for such a file by its path in the package. This module opens the file in the folder the package
was unpacked to, and only when the contract asks for it. A file is read to at most one byte more than the contract
accepts as a record, so a larger file is seen as too large and is never read whole.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from pathlib import Path

from iltero_schemas.audit_package import MAX_OTHER_RECORD_BYTES, OTHER_RECORDS_FOLDER, RUNS_FOLDER

from iltero.core.fs import open_ro

# A path in a package is runs/<run id>/other-records/<unit>/<file>. This is the place of the folder's name.
_FOLDER_PLACE = 2


def _is_other_record_file(path: str) -> bool:
    parts = path.split("/")
    return len(parts) > _FOLDER_PLACE + 1 and parts[0] == RUNS_FOLDER and parts[_FOLDER_PLACE] == OTHER_RECORDS_FOLDER


class OtherRecordFiles(Mapping[str, bytes]):
    """The other-record files of an unpacked audit package, by their paths in the package.

    A file is opened only when its path is asked for. A path that is not an other-record file the package lists
    raises ``KeyError``. A file that cannot be opened safely raises the input error ``open_ro`` gives.
    """

    def __init__(self, folder: Path, listed: frozenset[str]) -> None:
        self._folder = folder
        self._names = frozenset(name for name in listed if _is_other_record_file(name))

    def __getitem__(self, key: str) -> bytes:
        if key not in self._names:
            raise KeyError(key)
        with open_ro(self._folder / key) as handle:
            return handle.read(MAX_OTHER_RECORD_BYTES + 1)

    def __contains__(self, key: object) -> bool:
        return key in self._names

    def __iter__(self) -> Iterator[str]:
        return iter(sorted(self._names))

    def __len__(self) -> int:
        return len(self._names)
