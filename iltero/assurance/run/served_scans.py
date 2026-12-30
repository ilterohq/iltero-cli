"""What the server fixed for the vulnerability scans the CLI runs itself in a build run."""

from __future__ import annotations

from dataclasses import dataclass

from iltero_schemas.models.image.served_databases import ServedVulnerabilityDatabase

from iltero.assurance.scanners.pinned.deadline import ScanDeadline


@dataclass(frozen=True)
class ServedImageScans:
    """The vulnerability databases the server chose for the run, how many days old one may be, and when the scans must
    have ended so that the job can still send its record."""

    databases: tuple[ServedVulnerabilityDatabase, ...]
    age_limit_days: int
    deadline: ScanDeadline
