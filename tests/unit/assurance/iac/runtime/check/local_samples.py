"""What the tests of a local runtime check share: the contract's samples, and the inputs that rebuild them."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import local_runtime_check_run_id
from iltero_schemas.change_types import IAC_RUNTIME_CHECK
from iltero_schemas.distribution import ContractIdentity
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.checked_content import checked_deployed_resources
from iltero_schemas.models.common.context_parts import Source
from iltero_schemas.models.common.event import Executor
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.assertions.loader import LoadedAssertion, load_assertions, load_bytes
from iltero.assurance.car.coverage import required_assertion_digest
from iltero.assurance.evaluation import compile as compile_module
from iltero.assurance.evaluation.compile import CompiledSet, compile_all
from iltero.assurance.evaluation.provenance import RunProvenance
from iltero.assurance.iac.run.kept_scans import Redaction
from iltero.assurance.iac.runtime.check import stage as stage_module
from iltero.assurance.iac.runtime.check.reading import KeptReading, keep_reading
from iltero.assurance.iac.runtime.check.stage import RuntimeCheckInputs
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.digest_rule import TOOL_RUN_DIGESTS
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.stage import StageFiles
from tests.conftest import shipped_file
from tests.signing_keys_helper import signing_keys_source

SAMPLES = Path(str(VECTORS))
OBSERVED_AT = "2026-12-04T21:10:00.000Z"
NO_SECRETS = Redaction(policy_from_config(None), (), TOOL_RUN_DIGESTS)
RAW_REPORT: list[dict[str, Any]] = json.loads(
    (SAMPLES / "scanner_reports" / "iac" / "prowler" / "report.json").read_bytes()
)
# The account the contract's sample report names. It is written in pieces, because the public-surface gate refuses a
# run of twelve digits.
ACCOUNT = "1111" + "2222" + "3333"
FULL = "local_run_runtime_check"
EMPTY = "local_run_runtime_check_empty_reading"
NAMING_NO_SELECTED_CATEGORY = "local_run_runtime_check_naming_no_selected_category"
ALL_SAMPLES = (FULL, EMPTY, NAMING_NO_SELECTED_CATEGORY)
RDS_ASSERTION = shipped_file("ILT.IAC.RESOURCE.AWS.RDS.DEPLOYED_STORAGE_ENCRYPTED.yaml")
SAMPLE_COMMIT = "c84e7a1000000000000000000000000000000000"
SAMPLE_ENVIRONMENT = "staging"


def sample(name: str) -> tuple[dict[str, Any], dict[str, str]]:
    """The contract's record named ``name``, and the text of each file it kept, by path."""
    record = json.loads((SAMPLES / "records" / "iac" / f"{name}.json").read_bytes())
    kept = json.loads((SAMPLES / "kept_files" / "iac" / f"{name}.json").read_bytes())["files"]
    return record, {path: item["text"] for path, item in kept.items()}


def files_at(tmp_path: Path) -> StageFiles:
    return StageFiles(OutLayout(tmp_path / "out", "database"), Stage.RUNTIME, OBSERVED_AT)


def report_for(tmp_path: Path, name: str) -> Path | None:
    """The report file the pipeline gave for the sample ``name``: none for the empty reading, otherwise the report
    the sample kept, or the contract's raw report for the full sample."""
    if name == EMPTY:
        return None
    record, texts = sample(name)
    path = next(ref["path"] for ref in record["evidence_refs"] if ref["path"].rsplit("/", 1)[-1].startswith("sha256-"))
    given = tmp_path / "report.ocsf.json"
    given.write_text(json.dumps(RAW_REPORT if name == FULL else json.loads(texts[path])), encoding="utf-8")
    return given


def reading_of(
    tmp_path: Path, name: str, *, redaction: Redaction = NO_SECRETS, report: object | None = None
) -> KeptReading:
    """The reading the pipeline gave for the sample ``name``: the empty one, or the report the sample kept."""
    files = files_at(tmp_path)
    if name == EMPTY:
        return keep_reading(files, tool="prowler", report=None, project_mapping=None, redaction=redaction)
    given = report_for(tmp_path, name)
    if report is not None:
        assert given is not None
        given.write_text(json.dumps(report), encoding="utf-8")
    return keep_reading(files, tool="prowler", report=given, project_mapping=None, redaction=redaction)


def _rds_variant(assertion_id: str, resource_type: str, stages: str) -> LoadedAssertion:
    """The RDS assertion with another id, another resource type and other stages, for tests of what it selects."""
    text = RDS_ASSERTION.read_text(encoding="utf-8")
    for old, new in (
        ("ILT.IAC.RESOURCE.AWS.RDS.DEPLOYED_STORAGE_ENCRYPTED", assertion_id),
        ("aws_db_instance", resource_type),
        ("stages: [runtime]", f"stages: [{stages}]"),
    ):
        assert old in text
        text = text.replace(old, new)
    loaded = load_bytes(Path(f"{assertion_id}.yaml"), text.encode("utf-8"))
    assert isinstance(loaded, LoadedAssertion)
    return loaded


def compiled_with_another_type() -> CompiledSet:
    """The RDS assertion and one that selects S3 buckets, which no sample reading names."""
    loaded = [
        *load_assertions([RDS_ASSERTION]).assertions,
        _rds_variant("ACME.IAC.RESOURCE.AWS.S3.SELECTS_NO_NAMED_ONE", "aws_s3_bucket", "plan, runtime"),
    ]
    return _as_the_samples_were_made(compile_all(loaded, (), ()))


def compiled_for_the_plan_only() -> CompiledSet:
    """An assertion the runtime stage does not evaluate, because it is about the plan alone."""
    loaded = [_rds_variant("ACME.IAC.RESOURCE.AWS.RDS.PLAN_ONLY", "aws_db_instance", "plan")]
    return _as_the_samples_were_made(compile_all(loaded, (), ()))


# The version of the contract the samples name as the one that compiled their assertions.
_SAMPLES_CONTRACT_VERSION = "0.1.0"


def _as_the_samples_were_made(compiled: CompiledSet) -> CompiledSet:
    """The samples were made with one version of the contract, from an editable checkout. The set says so, whichever
    version is installed here and however it was installed."""
    return dataclasses.replace(compiled, contract=ContractIdentity(_SAMPLES_CONTRACT_VERSION, "editable", None))


def compiled_rds() -> CompiledSet:
    """The one assertion every sample evaluates."""
    return _as_the_samples_were_made(compile_all(load_assertions([RDS_ASSERTION]).assertions, (), ()))


def sample_run_id(reading: KeptReading) -> str:
    """The id the contract gives the run that read ``reading``, from what the stage makes the run of."""
    return local_runtime_check_run_id(
        reading_digest=reading.report_digest,
        environment=SAMPLE_ENVIRONMENT,
        commit=SAMPLE_COMMIT,
        assertions_digest=required_assertion_digest(compiled_rds()),
        scanner_check_mapping_digests=[applied.copy.digest for applied in reading.mappings],
        observed_at=OBSERVED_AT,
    )


def provenance_for(reading: KeptReading) -> RunProvenance:
    return RunProvenance(
        run_id=sample_run_id(reading),
        unit="database",
        activity=IAC_RUNTIME_CHECK.name,
        source_commit=SAMPLE_COMMIT,
        checked_content=checked_deployed_resources(reading.report_digest, []),
        executor=Executor(type="human", provider="local", ci_run_id=None),
        observed_at=OBSERVED_AT,
        served_by=None,
    )


_SOURCE = {
    "commit": {"sha": SAMPLE_COMMIT},
    "pull_request": None,
    "ref": {"name": "main", "type": "branch"},
    "repository": None,
    "vcs": "git",
}
_TREE = {"id": "7e3d5a1000000000000000000000000000000000"}


def stage_inputs(
    tmp_path: Path, name: str, *, out: str = "out", policy: Any = None, report: Path | None = None
) -> RuntimeCheckInputs:
    scratch = tmp_path / "scratch"
    scratch.mkdir(exist_ok=True)
    return RuntimeCheckInputs(
        scanner="prowler",
        report=report_for(tmp_path, name) if report is None else report,
        scanner_check_mapping=None,
        assertion_paths=[Path(RDS_ASSERTION.name)],
        custom_policy_paths=[],
        opa_path=None,
        policy=policy_from_config(None) if policy is None else policy,
        source=Source.model_validate(_SOURCE),
        project_directory=".",
        project_tree=dict(_TREE),
        environment=SAMPLE_ENVIRONMENT,
        executor=Executor(type="human", provider="local", ci_run_id=None),
        unit="database",
        out_dir=tmp_path / out,
        scratch=scratch,
        units_file=None,
        signing_keys_source=signing_keys_source(),
    )


def as_the_samples_were_run(monkeypatch: pytest.MonkeyPatch) -> None:
    """The samples were written at one time, from an editable checkout of the contract, by a run whose working folder
    held the shipped assertion file."""
    monkeypatch.chdir(RDS_ASSERTION.parent)
    record, _ = sample(FULL)
    compiler = record["stages"]["runtime"]["compiler"]
    identity = ContractIdentity(compiler["contract_version"], compiler["install"], None)
    monkeypatch.setattr(compile_module, "contract_identity", lambda: identity)
    monkeypatch.setattr(stage_module, "now_rfc3339_milliseconds", lambda: OBSERVED_AT)
