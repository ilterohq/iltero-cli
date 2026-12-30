"""The files a record kept, which a reader checks the record's evaluations, scanner verdicts, excepted failures and
postponed checks against.

A scanner verdict stands on files the stage kept: the scanner check mapping
it read the results with, the report and the observations read from it, the plan,
and the assertion's document. A suppressed result also stands on the copy of
the project's exceptions file, kept as its bytes. The shared contract checks
every scanner verdict against them. A stage of a run the server opened keeps
a copy of the exceptions the server served it, and the contract checks the
failures the stage says they cover against that copy. One contract call makes
every one of these checks (``kept_file_problems``). This module finds the
files in the record and reads each one.

An image deployment's record keeps the files that the scans of its accepted build cite: the same reports, platform
image manifests and package counts. It names them in the accepted build's citations, and the contract finds each in the
record's evidence register.

An image build's record keeps the build tool's metadata file when the build read its tag or its commit from it. The
contract checks that this file names the image, the tag and the commit the record gives. It also keeps the image's raw
index, and the files of each vulnerability scan: the report, the platform image's manifest, the package counts and the
database metadata. The contract works out each scan's outcome again from them.

A file the record names but that cannot be read is left out. The contract
then reports the verdict that needed it, so nothing is trusted on a file
that is not there.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any, Final

from iltero_schemas.ast.document import DocumentError
from iltero_schemas.canonical import digest_of
from iltero_schemas.change_types.common.kept_file_problems import KeptFileFindings, kept_file_findings
from iltero_schemas.change_types.iac.change import IacChange
from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
from iltero_schemas.change_types.image.build import ImageBuild
from iltero_schemas.change_types.image.cited_scan_checks import register_entry
from iltero_schemas.change_types.image.deploy import ImageDeploy
from iltero_schemas.change_types.image.kept_build_metadata import build_metadata_reference
from iltero_schemas.change_types.image.scan import ExternalImageScan
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.context import MAX_INPUT_BYTES
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.kept_files import NO_EVALUATION_FILES, NO_RESOLUTION_FILES, KeptFiles
from iltero_schemas.models.common.numbered_files import FileNotGiven
from iltero_schemas.models.iac.post_verify_identities import POST_VERIFY_IDENTITIES_REF_ID
from iltero_schemas.models.iac.runtime_evaluation_reading import EvaluationObserver
from iltero_schemas.models.iac.scanner_evaluator import ScannerEvaluator
from iltero_schemas.models.iac.tool_names import PLAN_COLLECTORS
from iltero_schemas.models.image.cited_scans import CitedField, cited_files
from iltero_schemas.models.image.deploy import accepted_image_scans
from iltero_schemas.trust import SigningKey

from iltero.assurance.bundle.build import SERVED_KIND
from iltero.assurance.bundle.trust import es256_signature_verifies
from iltero.assurance.car.assertion_index import cited_index
from iltero.assurance.car.kept_inputs import input_problems
from iltero.assurance.car.loaded_record import Problem, Record, read_cited
from iltero.assurance.car.record_package import read_member
from iltero.assurance.documents import parsed_document
from iltero.assurance.evaluation.compile import CompiledIndex
from iltero.assurance.iac.runtime.kept_files import runtime_kept_files
from iltero.core.exceptions import InvalidInputError
from iltero.core.strict_json import strict_loads

# What the register says produced a kept plan, for every IaC tool.
_PLAN_COLLECTORS = frozenset(PLAN_COLLECTORS.values())


# The fields of ``KeptFiles`` that hold an image build's raw index and the files of its vulnerability scans. An image
# build keeps no IaC scanner report, so its ``reports`` are its scans' reports, each as its bytes.
_IMAGE_BUILD_FIELDS: Final = (
    "image_indexes",
    "reports",
    "platform_manifests",
    "package_counts",
    "vulnerability_database_metadata",
)


# The field of ``KeptFiles`` that holds each file a cited scan names, by the field of the scan that cites it.
CITED_FIELDS: Final[dict[CitedField, str]] = {
    "report": "reports",
    "platform_manifest": "platform_manifests",
    "package_counts": "package_counts",
}


def decided_by_scanner(event: AssuranceEvent) -> bool:
    """Whether a scanner's results decided this evaluation, rather than an evaluator the CLI ran.

    Such an evaluation cites the scanner's report, not an evaluation input, so nothing can run it again.
    """
    return isinstance(event.provenance.evaluator, ScannerEvaluator)


def kept_findings(
    record: Record, files: KeptFiles, keys: Mapping[str, SigningKey], observer: EvaluationObserver | None = None
) -> KeptFileFindings:
    """Every check of the record against the files its stages kept: the ones the contract makes in one call
    (``kept_file_findings``), with what reading a runtime check's files gave. Each file of a runtime check is read
    once, and each evaluation of each evaluation file is given to ``observer`` once, when there is one.

    That covers the counts and verdicts, every evaluation input the policy evaluator read, every scanner verdict, the
    failures served exceptions cover, and every check the plan stage postponed. ``keys`` are the keys a served bundle
    is checked against. What ``observer`` keeps holds for the record only when the findings list no problem and say the
    evaluation files were read completely.
    """
    return kept_file_findings(record.car, files, keys, es256_signature_verifies, observer)


def kept_problems(record: Record, files: KeptFiles, keys: Mapping[str, SigningKey]) -> list[Problem]:
    """The problems of ``kept_findings`` and of the evaluation inputs (``input_problems``), as problems of the record.
    Empty when every check holds."""
    found = kept_findings(record, files, keys).problems
    return as_problems(record.car, [*found, *input_problems(record.car, files.inputs)])


def as_problems(car: CAR, pairs: Iterable[tuple[str, str]]) -> list[Problem]:
    """The (where, what) pairs the contract gives for the kept files, as problems. A file not given is named by its
    path."""
    return [
        not_given_problem(car, where, what) if isinstance(what, FileNotGiven) else Problem(where, what)
        for where, what in pairs
    ]


def not_given_problem(car: CAR, where: str, what: FileNotGiven) -> Problem:
    """The problem of a file of a runtime check that the record lists and that is not given: the file's path, and the
    digest the record names it by. The register entry with the name the contract gives the file (``ref_id``) and that
    digest gives the path."""
    ref = next((ref for ref in car.evidence_refs if ref.ref_id == what.ref_id and ref.digest == what.digest), None)
    named = FileNotGiven(f"is not given. The record names it by {what.digest}", what.digest, what.ref_id)
    # A record whose register lacks that entry gives no path, so the problem keeps the contract's place in the body.
    return Problem(where if ref is None else ref.path, named)


def record_kept_files(record: Record) -> KeptFiles:
    """Every kept file of ``record``, read and parsed, with each stage's assertion index as the record cites it."""
    indexes = [index for stage in record.car.stages if isinstance(index := cited_index(record, stage), CompiledIndex)]
    return kept_files(record, indexes)


def kept_files(record: Record, indexes: Iterable[CompiledIndex]) -> KeptFiles:
    """Every kept file a check of ``record`` may stand on, read and parsed: what its scanner verdicts, its excepted
    failures and its postponed checks rest on.

    ``indexes`` are the stages' assertion indexes, as the record cites them. They name each assertion's document.
    """
    paths = {ref.digest: ref.path for ref in record.car.evidence_refs}
    by_name = {ref.ref_id: ref.path for ref in record.car.evidence_refs}
    scanners = [entry.scanners for entry in record.car.stages.values() if entry.scanners is not None]
    scanner_check_mappings = {
        applied.copy_path: _json(record, applied.copy_path) for s in scanners for applied in s.scanner_check_mappings
    }
    reports = [report for s in scanners for report in s.reports]
    plans = {
        ref.digest: _json(record, ref.path)
        for ref in record.car.evidence_refs
        if ref.collector.tool in _PLAN_COLLECTORS
    }
    documents = [
        _yaml(record, by_name[item.document_file])
        for index in indexes
        for item in index.assertions
        if item.document_file in by_name
    ]
    # Every input the policy evaluator read, as the record kept it, so a reader checks each against the record. It is
    # the contract's own rule for which evaluations name an input (``kept_input_problems``).
    wanted = {
        event.provenance.input_digest
        for event in record.car.events_if_listed
        if event.provenance.input_digest is not None and not decided_by_scanner(event)
    }
    inputs = {
        ref.digest: data
        for ref in record.car.evidence_refs
        if ref.digest in wanted and (data := kept_input(record, ref.path)) is not None
    }
    # The resource identities the post-verify stage read, by the name its register line gives them, which a record
    # package keeps wherever it moves the file.
    identities = {
        ref.digest: data
        for ref in record.car.evidence_refs
        if ref.ref_id == POST_VERIFY_IDENTITIES_REF_ID and (data := read_cited(record, ref.path)) is not None
    }
    # A runtime check keeps its report and observations as sent files, which the contract reads with its own limits.
    runtime = runtime_kept_files(record, record.car.change) if isinstance(record.car.change, IacRuntimeCheck) else None
    if runtime is not None:
        identities.update(runtime.identities)
    # The tarball of each served bundle a stage ran over, by the digest the stage names it by.
    tarballs = {
        entry.execution.bundle.tarball_digest
        for entry in record.car.stages.values()
        if entry.execution.bundle is not None and entry.execution.bundle.kind == SERVED_KIND
    }
    served_bundles = {
        ref.digest: data
        for ref in record.car.evidence_refs
        if ref.digest in tarballs and (data := read_cited(record, ref.path)) is not None
    }
    # The build tool's metadata file an image build kept, keyed by the digest the record lists for it.
    named = build_metadata_reference(record.car.change) if isinstance(record.car.change, ImageBuild) else None
    build_metadata = (
        {}
        if named is None
        else {
            ref.digest: data
            for ref in record.car.evidence_refs
            if ref.ref_id == named[1] and (data := read_cited(record, ref.path)) is not None
        }
    )
    change = record.car.change
    if isinstance(change, ImageBuild | ExternalImageScan):
        image_build = _image_build_files(record, change)
    elif isinstance(change, ImageDeploy):
        image_build = _cited_scan_files(record, change)
    else:
        image_build = {}
    # The attestation an image build kept, keyed by the digest the record lists for it.
    attestations = (
        {
            ref.digest: data
            for ref in record.car.evidence_refs
            if ref.ref_id == change.attestation.evidence_ref and (data := read_cited(record, ref.path)) is not None
        }
        if isinstance(change, ImageBuild) and change.attestation is not None
        else {}
    )
    if runtime is not None:
        kept_reports, kept_observations = runtime.reports, runtime.observations
    else:
        kept_observations = _read({report.observations: _json(record, report.observations) for report in reports})
        if "reports" in image_build:
            kept_reports = image_build["reports"]
        else:
            kept_reports = _read(
                {
                    report.report_digest: _json(record, paths[report.report_digest])
                    for report in reports
                    if report.report_digest in paths
                }
            )
    return KeptFiles(
        evaluation_files=NO_EVALUATION_FILES if runtime is None else runtime.evaluation_files,
        resolution_files=NO_RESOLUTION_FILES if runtime is None else runtime.resolution_files,
        image_indexes=image_build.get("image_indexes", {}),
        platform_manifests=image_build.get("platform_manifests", {}),
        package_counts=image_build.get("package_counts", {}),
        vulnerability_database_metadata=image_build.get("vulnerability_database_metadata", {}),
        identities=identities,
        build_metadata=build_metadata,
        attestations=attestations,
        served_bundles=served_bundles,
        scanner_check_mappings=_read(scanner_check_mappings),
        observations=kept_observations,
        reports=kept_reports,
        plans=_read(plans),
        plan_readings=_plan_readings(record),
        assertions={digest_of(document): document for document in documents if document is not None},
        local_exceptions=_read(
            {
                s.local_exceptions.digest: read_cited(record, s.local_exceptions.copy_path)
                for s in scanners
                if s.local_exceptions is not None
            }
        ),
        inputs=inputs,
        served_exceptions=_read(
            {
                entry.served_exceptions.digest: read_cited(record, entry.served_exceptions.copy_path)
                for entry in record.car.stages.values()
                if entry.served_exceptions is not None
            }
        ),
    )


def _plan_readings(record: Record) -> dict[str, bytes]:
    """The plan stage's reading of the plan, as its bytes, by the digest an infrastructure change names it by. Empty for
    a record of another change, or when the file cannot be read."""
    change = record.car.change
    if not isinstance(change, IacChange):
        return {}
    named = change.plan.context_digest
    return {
        ref.digest: data
        for ref in record.car.evidence_refs
        if ref.digest == named and (data := read_cited(record, ref.path)) is not None
    }


def kept_input(record: Record, path: str) -> bytes | None:
    """One kept evaluation input, read with the cap the contract allows an input, and one byte over so the contract
    can say it is too large. ``None`` when it cannot be read; the contract then reports it as not given."""
    try:
        return read_member(record.root, path, max_bytes=MAX_INPUT_BYTES + 1)
    except (OSError, InvalidInputError):
        return None


def _read(found: dict[str, Any]) -> dict[str, Any]:
    """The files that could be read, by the name they were found under."""
    return {name: document for name, document in found.items() if document is not None}


def _json(record: Record, path: str) -> Any:
    data = read_cited(record, path)
    if data is None:
        return None
    try:
        return strict_loads(data)
    except (ValueError, RecursionError):
        return None


def _yaml(record: Record, path: str) -> dict[str, Any] | None:
    data = read_cited(record, path)
    if data is None:
        return None
    try:
        return parsed_document(data.decode("utf-8"))
    except (DocumentError, UnicodeDecodeError, ValueError):
        return None


def _image_build_files(record: Record, build: ImageBuild | ExternalImageScan) -> dict[str, dict[str, bytes]]:
    """The raw index and the files of the vulnerability scans an image build or an external image scan kept, by their
    field of ``KeptFiles``, each keyed by the digest the record's register lists for it, as its bytes."""
    named: dict[str, list[str | None]] = {field: [] for field in _IMAGE_BUILD_FIELDS}
    named["image_indexes"].append(build.index_evidence_ref)
    for scan in build.vulnerability_scans.scans if build.vulnerability_scans is not None else []:
        named["reports"].append(scan.report_evidence_ref)
        named["platform_manifests"].append(scan.platform_manifest_evidence_ref)
        named["package_counts"].append(scan.package_counts_evidence_ref)
        named["vulnerability_database_metadata"] += [database.metadata_evidence_ref for database in scan.databases]
    refs = {ref.ref_id: ref for ref in record.car.evidence_refs}
    return {
        field: {
            refs[ref_id].digest: data
            for ref_id in ref_ids
            if ref_id is not None and ref_id in refs and (data := read_cited(record, refs[ref_id].path)) is not None
        }
        for field, ref_ids in named.items()
    }


def _cited_scan_files(record: Record, deploy: ImageDeploy) -> dict[str, dict[str, bytes]]:
    """The files the vulnerability scans of an image deployment's accepted build or accepted external image cite, by
    their field of ``KeptFiles``, each keyed by the digest the record's register lists for it, as its bytes. A
    deployment that cites no scan has none.

    The deployment names each file by its digest, media type and size, and the contract finds the register entry the
    same way (``register_entry``).
    """
    accepted = accepted_image_scans(deploy)
    if accepted is None or accepted.vulnerability_scans is None:
        return {}
    found: dict[str, dict[str, bytes]] = {"reports": {}, "platform_manifests": {}, "package_counts": {}}
    for cited in cited_files(accepted.vulnerability_scans):
        ref = register_entry(record.car, cited.file)
        if ref is not None and (data := read_cited(record, ref.path)) is not None:
            found[CITED_FIELDS[cited.field]][ref.digest] = data
    return found
