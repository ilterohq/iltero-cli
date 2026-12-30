"""What a kept scanner report names of the scanner that wrote it.

A report from a scanner the CLI ran names the scanner's digest, the platform of the runner it ran on, its Python
version, the configuration digest of the pinned run and whether the scanner could reach the network. A report the
pipeline gave names none of them, because the CLI does not know how the pipeline ran its scanner.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from iltero_schemas.canonical.common.encoding import DIGEST_PREFIX
from iltero_schemas.models.common.scanners import OutboundNetwork

from iltero.assurance.scanners.pinned.scanner import InstalledScanner

# The fields of a scanner report that name what ran.
RUN_DETAIL_FIELDS: Final = (
    "scanner_digest",
    "scanner_platform",
    "python_version",
    "configuration_digest",
    "outbound_network",
)
# The run details of a report the pipeline gave: every field null.
NO_RUN_DETAILS: Final[Mapping[str, None]] = MappingProxyType(dict.fromkeys(RUN_DETAIL_FIELDS))


def run_details(
    scanner: InstalledScanner, configuration_digest: str, network: OutboundNetwork
) -> dict[str, str | None]:
    """The five run details a kept report names. They come from ``scanner``, and from the configuration digest and
    network its change type gives."""
    return {
        "scanner_digest": DIGEST_PREFIX + scanner.digest,
        "scanner_platform": scanner.platform,
        "python_version": scanner.python_version,
        "configuration_digest": configuration_digest,
        "outbound_network": network,
    }
