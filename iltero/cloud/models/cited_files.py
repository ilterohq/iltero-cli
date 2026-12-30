"""The server's refusals to give a scan file that a deployment's accepted build cites.

The success answer is the file's exact bytes, so it has no model.
"""

from __future__ import annotations

from typing import Literal

from iltero_schemas.models.common.base import StrictModel


class CitedScanFileNoLongerHeld(StrictModel):
    """The server accepted the file once, and has no copy of it any more."""

    status: Literal["error"]
    status_code: Literal[410]
    error: Literal["cited_scan_file_no_longer_held"]
    metadata: dict[str, str]


class CitedScanFileNeverAccepted(StrictModel):
    """The server has no record of accepting the file, although the build it accepted cites it."""

    status: Literal["error"]
    status_code: Literal[409]
    error: Literal["cited_scan_file_never_accepted"]
    metadata: dict[str, str]
