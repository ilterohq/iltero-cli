"""Run settings with chosen vulnerability databases and age limit, for the tests of the vulnerability notes."""

from __future__ import annotations

from pathlib import Path

from iltero_schemas.models.common.run_settings import RunSettings
from iltero_schemas.models.image.served_databases import ServedVulnerabilityDatabase, VulnerabilityDatabaseAgeLimit
from iltero_schemas.statement import read_envelope, read_run_statement
from iltero_schemas.vectors.paths import VECTORS

_STATEMENT = Path(str(VECTORS)) / "run_statements" / "image" / "tracked_run_build.json"


def run_settings(limit: VulnerabilityDatabaseAgeLimit | None, served: list[ServedVulnerabilityDatabase]) -> RunSettings:
    """The settings of the contract's tracked image build statement, with the given databases and age limit."""
    base = read_run_statement(read_envelope(_STATEMENT.read_bytes()).payload).predicate.settings
    document = base.model_dump(mode="json", by_alias=True)
    document["vulnerability_databases"] = [database.model_dump(mode="json") for database in served]
    document["vulnerability_database_age_limit"] = None if limit is None else limit.model_dump(mode="json")
    return RunSettings.model_validate(document)
