"""The change part of a runtime check's record holds the identities and resolutions it is given."""

from __future__ import annotations

from pathlib import Path

from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.car.build import EvidenceEntry
from iltero.assurance.iac.runtime.check.reading import keep_reading
from iltero.assurance.iac.runtime.check.record import change_of
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.stage import StageFiles
from tests.unit.assurance.iac.runtime.check.local_samples import NO_SECRETS, OBSERVED_AT


def test_the_change_part_holds_the_identities_and_resolutions_it_is_given(tmp_path: Path) -> None:
    files = StageFiles(OutLayout(tmp_path, "database"), Stage.RUNTIME, OBSERVED_AT)
    reading = keep_reading(files, tool="prowler", report=None, project_mapping=None, redaction=NO_SECRETS)
    unresolved = EvidenceEntry(
        ref_id="unresolved",
        media_type="application/json",
        digest="sha256:" + "0" * 64,
        size_bytes=1,
        path="unresolved.json",
        collected_at=OBSERVED_AT,
        collector={},
    )
    identities = [{"unit": "database"}]
    resolutions = {"count": 1, "files": []}
    change = change_of(reading, unresolved, applied_identities=identities, evaluations={}, resolutions=resolutions)
    assert change["applied_identities"] == identities
    assert change["resolutions"] == resolutions
    assert change["unresolved_resources_digest"] == unresolved.digest
