"""The resources a runtime check's record resolves to its unit, as its resolution files gave them.

The checks of a record read each resolution file once. Everything after them, such as the comparison of a replay and the
report, takes what they read, so no file is read again. A record whose files do not give every resolution has none.
"""

from __future__ import annotations

from iltero_schemas.models.iac.runtime_resolution_reading import ResolutionsRead
from iltero_schemas.models.iac.runtime_resolutions import RuntimeResolution

# Every resolution of the record, in order.
Resolutions = list[RuntimeResolution]


def resolutions_of(read: ResolutionsRead | None) -> Resolutions | None:
    """Every resolution the files gave, or ``None`` when nothing was read (the record is not a runtime check, or its
    integrity does not hold) or the files did not give them all."""
    return read.resolutions if read is not None and read.files_read == "complete" else None
