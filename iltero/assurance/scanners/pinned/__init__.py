"""The scanner releases the CLI installs and runs itself, in a run the server opened."""

from iltero.assurance.scanners.pinned.host import Host, this_host
from iltero.assurance.scanners.pinned.registry import PINNED_SCANNERS, pinned_scanner
from iltero.assurance.scanners.pinned.scanner import (
    DirectLink,
    IndexPage,
    InstalledScanner,
    NeededFile,
    PinnedScanner,
)

__all__ = [
    "PINNED_SCANNERS",
    "DirectLink",
    "Host",
    "IndexPage",
    "InstalledScanner",
    "NeededFile",
    "PinnedScanner",
    "pinned_scanner",
    "this_host",
]
