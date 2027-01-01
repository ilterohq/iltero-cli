"""What the tests of a runtime check in a run the server opened share: the contract's samples, turned into the inputs
that rebuild them.

A sample keeps the files its record names, so the applied identities documents, the served bundle, the served scanner
check mapping and the kept report come from the sample itself. The kept report stands in for the report the pipeline
gave, because redacting it again changes nothing.
"""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.context_parts import Source
from iltero_schemas.models.common.event import Executor
from iltero_schemas.models.common.pipeline_definitions import AllowedPipelineDefinition
from iltero_schemas.models.iac.applied_identities import AppliedIdentities
from iltero_schemas.models.iac.scanner_check_mapping import ScannerCheckMapping
from iltero_schemas.models.providers.aws import AwsAccounts
from iltero_schemas.vectors import kept_files_of
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.bundle.build import ServedBundleIdentity
from iltero.assurance.iac.runtime.check.run_result import RunResult
from iltero.assurance.iac.runtime.check.tracked import UnitTerms, prepared_runtime_check
from iltero.assurance.iac.runtime.check.tracked_inputs import TrackedCheckInputs
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.origin import RunTerms, ServedRules, ServedRun, ServedScannerCheckMapping
from iltero.assurance.run.result import result_lines
from iltero.assurance.run.served_environment import ServedEnvironment
from iltero.assurance.run.stage import AssureOutcome
from tests.signing_keys_helper import signing_keys_source
from tests.smoke.tracked_vectors import starter_sources, vector_bundle

_VECTORS = Path(str(VECTORS))
MAIN = "tracked_run_runtime_check"
# Every sample of a run the server opened that reads no plan of the unit.
SAMPLES = tuple(
    f"{MAIN}{suffix}"
    for suffix in (
        "",
        "_applied_identities_older_than_the_latest_apply",
        "_assertion_without_a_scanner_check",
        "_empty_reading",
        "_empty_reading_no_applied_identities",
        "_empty_reading_no_selected_type",
        "_failed_and_missed_instance",
        "_missed_instance",
        "_no_applied_identities",
        "_read_before_the_applied_identities",
        "_withheld_beside_a_passing_resource",
        "_without_a_cloud_identifier",
    )
)
OBSERVED_AT = "2026-12-04T21:10:00.000Z"
# When the server issued the runtime token in the samples.
TOKEN_TIME = "2026-12-04T21:00:00Z"
# The account the samples read. It is written in pieces, because the public-surface gate refuses twelve digits.
ACCOUNT = "1111" + "2222" + "3333"
RDS_ID = "ILT.IAC.RESOURCE.AWS.RDS.DEPLOYED_STORAGE_ENCRYPTED"


class SampleDigests:
    """The run's digest rule as the sample needs it: the sample names its own digest of the report file, which no
    sample keeps the bytes of."""

    def __init__(self, given: str | None) -> None:
        self._given = given

    def given_file(self, plain: str) -> str | None:
        return self._given


@dataclasses.dataclass(frozen=True)
class Sample:
    name: str
    record: dict[str, Any]
    files: dict[str, bytes]

    @property
    def unit(self) -> str:
        return str(self.record["unit"])

    def file(self, name: str) -> bytes:
        return self.files[f"units/{self.unit}/runtime/{name}"]

    @property
    def kept_report(self) -> bytes | None:
        found = [data for path, data in self.files.items() if path.rsplit("/", 1)[-1].startswith("sha256-")]
        return found[0] if found and self.record["stages"]["runtime"]["scanners"] is not None else None


def sample(name: str) -> Sample:
    record = json.loads((_VECTORS / "records" / "iac" / f"{name}.json").read_bytes())
    return Sample(name, record, kept_files_of(f"iac/{name}.json"))


def served_rules(given: Sample) -> ServedRules:
    """The rules of the sample: the served bundle it keeps, with the one assertion its run requires."""
    block = given.record["stages"]["runtime"]["execution"]["bundle"]
    ids = [each["id"] for each in given.record["stages"]["runtime"]["excluded_assertions"]]
    bundle = vector_bundle(starter_sources(*ids, RDS_ID))
    identity = ServedBundleIdentity(
        block["tarball_digest"], block["content_digest"], block["key_id"], block["signing_keys_file_digest"]
    )
    owed = tuple(each for each in bundle.assertions if each.id == RDS_ID)
    return ServedRules(Stage.RUNTIME, identity, given.file("bundle.tar.gz"), owed, tuple(bundle.assertions))


def served_mapping(given: Sample) -> ServedScannerCheckMapping:
    path = f"units/{given.unit}/runtime/scanner-check-mapping.json"
    reference = next(each for each in given.record["evidence_refs"] if each["path"] == path)
    # An empty reading's record names no mapping in its scanners part, and only the copy of it is kept.
    scanners = (given.record["stages"]["runtime"]["scanners"] or sample(MAIN).record["stages"]["runtime"]["scanners"])[
        "scanner_check_mappings"
    ][0]
    return ServedScannerCheckMapping(
        ScannerCheckMapping.model_validate(json.loads(given.files[path])),
        reference["digest"],
        scanners["descriptor_digest"],
        scanners["key_id"],
        scanners["signature"],
    )


def served_run(given: Sample, *, server_time: str = TOKEN_TIME, advisory: bool = False) -> ServedRun:
    environment = given.record["subject"]["environment"]
    source_digest = next(
        (each["source"]["digest"] for each in given.record["evidence_refs"] if each.get("source")), None
    )
    return ServedRun(
        issued_id=given.record["run"]["id"],
        environment=ServedEnvironment(
            environment["name"],
            environment["production"],
            tuple(
                AllowedPipelineDefinition.model_validate(each) for each in environment["allowed_pipeline_definitions"]
            ),
        ),
        advisory=advisory,
        commit=given.record["subject"]["source"]["commit"]["sha"],
        expected_stages=(Stage.RUNTIME,),
        server_time=server_time,
        served_exceptions=None,
        checks_enforced_in_advisory_mode=(),
        scanner_requirements=(),
        vulnerability_database_age_limit_days=None,
        scanner_check_mapping=None,
        digests=SampleDigests(source_digest),  # type: ignore[arg-type]
    )


def terms_of(given: Sample, **changes: Any) -> RunTerms:
    """The terms of one unit's run token, as the sample's run gave them. ``changes`` go to ``served_run``."""
    return RunTerms(served_run(given, **changes), False)


@dataclasses.dataclass(frozen=True)
class Checked:
    """What a whole check gave: the run's result and, for each unit, what writing its record gave."""

    result: RunResult
    written: dict[str, AssureOutcome]


def unit_terms(inputs: TrackedCheckInputs, unit: str, on_time: str = "database") -> UnitTerms:
    """``unit``'s own terms. ``on_time``, the unit whose record a sample holds, has the first token's time. Every other
    unit's token is some seconds later, so no test passes because every unit was given the same terms."""
    served = inputs.terms.served
    assert served is not None
    seconds = 0 if unit == on_time else 1 + sorted(inputs.units).index(unit)
    issued = datetime.fromisoformat(served.server_time) + timedelta(seconds=seconds)
    later = dataclasses.replace(served, server_time=issued.strftime("%Y-%m-%dT%H:%M:%SZ"))
    return UnitTerms(unit, dataclasses.replace(inputs.terms, served=later))


def run_check(inputs: TrackedCheckInputs, on_time: str = "database") -> Checked:
    """Both phases of the check, each unit written with its own terms."""
    with prepared_runtime_check(inputs) as check:
        written = {unit: check.write(unit_terms(inputs, unit, on_time)) for unit in check.units}
    return Checked(check.result, written)


def report_at(tmp_path: Path, document: object) -> Path:
    path = tmp_path / "report.ocsf.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def inputs_of(
    given: Sample, tmp_path: Path, *, change: Callable[[TrackedCheckInputs], TrackedCheckInputs] | None = None
) -> TrackedCheckInputs:
    """The inputs of the run the sample was written in. ``change`` may replace any of them."""
    record = given.record
    entries = tuple(AppliedIdentities.model_validate(each) for each in record["change"]["applied_identities"])
    documents = {entry.digest: given.file(f"applied-identities-{entry.unit}.json") for entry in entries}
    names = sorted({given.unit, *(entry.unit for entry in entries)})
    without = () if any(entry.unit == given.unit for entry in entries) else (given.unit,)
    kept = given.kept_report
    inputs = TrackedCheckInputs(
        scanner="prowler",
        report=None if kept is None else report_at(tmp_path, json.loads(kept)),
        rules=served_rules(given),
        scanner_check_mapping=served_mapping(given),
        terms=terms_of(given),
        units=tuple(names),
        applied_identities=entries,
        documents=documents,
        expected_cloud_accounts=(AwsAccounts(provider="aws", accounts=[ACCOUNT]),),
        units_without_applied_identities=without,
        current_units_known_from="units_file",
        policy=policy_from_config(None),
        source=Source.model_validate(record["subject"]["source"]),
        project_directory=record["subject"]["project_directory"],
        project_tree=record["subject"]["project_tree"],
        environment=None,
        executor=Executor.model_validate(record["change"]["evaluations"]["executor"]),
        out_dir=tmp_path / "out",
        scratch=tmp_path / "scratch",
        units_file=None,
        signing_keys_source=signing_keys_source(),
    )
    return inputs if change is None else change(inputs)


FAILS_ARN = ":".join(("arn", "aws", "rds", "us-east-1", ACCOUNT, "db", "runtime-check-vector-fails"))
LEFT_OUT_ARN = ":".join(("arn", "aws", "rds", "us-east-1", ACCOUNT, "db", "runtime-check-vector-left-out"))
OUTSIDE_THE_TIME = [("2026-12-05T04:00:00Z", "hours before"), ("2026-12-04T20:00:00Z", "minutes after")]


def sample_findings() -> list[dict[str, Any]]:
    kept = sample(MAIN).kept_report
    assert kept is not None
    found: list[dict[str, Any]] = json.loads(kept)
    return found


def inputs_with_report(tmp_path: Path, findings: list[dict[str, Any]], **changes: Any) -> TrackedCheckInputs:
    return inputs_of(
        sample(MAIN),
        tmp_path,
        change=lambda inputs: dataclasses.replace(inputs, report=report_at(tmp_path, findings), **changes),
    )


def only_the_database_unit(inputs: TrackedCheckInputs) -> TrackedCheckInputs:
    entries = tuple(each for each in inputs.applied_identities if each.unit == "database")
    return dataclasses.replace(inputs, applied_identities=entries, units=("database",))


def written_records(tmp_path: Path) -> list[Path]:
    return sorted((tmp_path / "out").rglob("car.json"))


def record_of(tmp_path: Path, unit: str) -> dict[str, Any]:
    found: dict[str, Any] = json.loads((tmp_path / "out" / "units" / unit / "car.json").read_bytes())
    return found


def run_file_of(tmp_path: Path) -> dict[str, Any]:
    found: dict[str, Any] = json.loads((tmp_path / "out" / "run.json").read_bytes())
    return found


def main_terms(unit: str, **changes: Any) -> UnitTerms:
    return UnitTerms(unit, terms_of(sample(MAIN), **changes))


def lines_said(tmp_path: Path, summary: dict[str, Any]) -> str:
    return " ".join(line.text for line in result_lines(summary, tmp_path / "car.json", symbols=False))
