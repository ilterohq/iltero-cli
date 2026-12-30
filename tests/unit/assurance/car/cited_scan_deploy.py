"""An image deployment record whose accepted build cites a vulnerability scan, laid out as a record's folder.

No record the CLI writes cites scans yet, so this one is built from the contract's tracked deployment sample and the
captured Grype and Trivy reports of the ``wolfi_base`` image. Every file the scans cite sits in the record's own
folder, at the path the record's evidence register names. Grype cites a package counts file and Trivy does not.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.change_types import ImageDeploy
from iltero_schemas.change_types.image.scan_files import tool_scan_of
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.events_file import events_file_bytes
from iltero_schemas.models.common.register_order import in_register_order
from iltero_schemas.models.image.cited_scans import CitedScan
from iltero_schemas.models.image.package_counts import PackageCounts
from iltero_schemas.models.image.platform_manifest import platform_manifest_of
from iltero_schemas.models.image.scan_outcome import ToolScan
from iltero_schemas.models.image.scanner_reports.grype import GrypeReport
from iltero_schemas.models.image.scanner_reports.grype_embedded import decoded
from iltero_schemas.models.image.scanner_reports.trivy import TrivyReport
from iltero_schemas.models.image.vulnerability_findings_input import accepted_image_findings
from iltero_schemas.redaction.common.policy import BUILT_IN_REDACTION_POLICY
from iltero_schemas.scanners import SCANNER_PIN_DIGEST
from iltero_schemas.scanners.common.pin import SCANNER_PIN
from iltero_schemas.scanners.image.runs import image_scanner_configuration_digest
from iltero_schemas.vectors import kept_files_of
from iltero_schemas.vectors.paths import VECTORS

from tests.unit.assurance.car.conftest import write_kept_files

SAMPLE = "image/tracked_run_deploy_rolled_out.json"
GRYPE_REPORT_PATH = "units/root/pre_deploy/scans/grype.json"
COUNTS_PATH = "units/root/pre_deploy/scans/packages.json"
_CAPTURED = Path(str(VECTORS)) / "scanner_reports" / "image" / "kept"
# The deployment's reference time: a day after the captured database was built.
_REFERENCE_TIME = "2026-11-26T12:00:00Z"
_MANIFEST_TYPE = "application/vnd.oci.image.manifest.v1+json"
_SCANNER_PLATFORM = "darwin-aarch64"
_AGE_LIMIT_DAYS = 7


def _captured(name: str) -> bytes:
    return canonical_bytes(json.loads((_CAPTURED / name).read_bytes()))


REPORT = _captured("wolfi_base_grype.json")
TRIVY_REPORT = _captured("wolfi_base_trivy.json")
COUNTS = _captured("wolfi_base_package_counts.json")
_TRIVY_BUILT = json.loads(_captured("trivy_database_metadata.json"))["built"]
MANIFEST = decoded(json.loads(REPORT)["manifest"], "the kept Grype report's manifest")
PLATFORM = digest(MANIFEST)
# The platform the build's image index names for the platform image.
PLATFORM_NAME = "linux/amd64"
# The files the scan cites, by the path inside the record's folder, with their media type.
SCAN_FILES = {
    GRYPE_REPORT_PATH: (REPORT, "application/json"),
    "units/root/pre_deploy/scans/trivy.json": (TRIVY_REPORT, "application/json"),
    COUNTS_PATH: (COUNTS, "application/json"),
    "units/root/pre_deploy/scans/manifest.json": (MANIFEST, _MANIFEST_TYPE),
}


def _cited(data: bytes, media_type: str) -> dict[str, Any]:
    return {"digest": digest(data), "media_type": media_type, "size_bytes": len(data)}


def _scan(tool: str) -> dict[str, Any]:
    """The build's scan of the platform image by ``tool``, as the server serves it."""
    grype = json.loads(REPORT)["database"]
    program = SCANNER_PIN.programs[tool]
    database = {
        "database": "vulnerability_database",
        "registry": "mirror.gcr.io/aquasec/trivy-db" if tool == "trivy" else "https://grype.anchore.io/databases",
        "digest": "sha256:" + ("1" if tool == "trivy" else "2") * 64,
        "size_bytes": 1_048_576,
        "schema_version": "2" if tool == "trivy" else grype["schema_version"],
        "built": _TRIVY_BUILT if tool == "trivy" else grype["built"],
        "metadata_evidence_ref": None,
    }
    return {
        "tool": tool,
        "run_details": {
            "tool": tool,
            "tool_version": program.version,
            "ran_by": "iltero_cli",
            "scanner_digest": "sha256:" + program.platforms[_SCANNER_PLATFORM].program_sha256,
            "scanner_platform": _SCANNER_PLATFORM,
            "python_version": None,
            "outbound_network": "not_blocked",
            "configuration_digest": image_scanner_configuration_digest(tool, "container_image"),
        },
        "report": _cited(TRIVY_REPORT if tool == "trivy" else REPORT, "application/json"),
        "platform_manifest": _cited(MANIFEST, _MANIFEST_TYPE),
        "package_counts": None if tool == "trivy" else _cited(COUNTS, "application/json"),
        "databases": [database],
        "scan_read": True,
        "reasons": [],
    }


def _register_entry(path: str, data: bytes, media_type: str, policy: dict[str, Any]) -> dict[str, Any]:
    """The entry of the evidence register for a file of the scan: a document kept as canonical JSON, a manifest as the
    registry gave it."""
    as_given = media_type != "application/json"
    return {
        "ref_id": path.removeprefix("units/root/"),
        "media_type": media_type,
        "digest": digest(data),
        "size_bytes": len(data),
        "path": path,
        "collected_at": _REFERENCE_TIME,
        "collector": {"tool": "iltero", "version": "0.1.0"},
        "source": {"digest": digest(data), "name": path.rpartition("/")[2]} if as_given else None,
        "canonicalization": None if as_given else "RFC8785",
        "redaction_policy": None if as_given else policy,
    }


def _tool_scan(scan: CitedScan) -> ToolScan:
    """``scan`` as the contract reads it from the captured files."""
    manifest = platform_manifest_of(MANIFEST, BUILT_IN_REDACTION_POLICY, "the manifest")
    if scan.tool == "trivy":
        return tool_scan_of(
            "trivy",
            TrivyReport.model_validate_json(TRIVY_REPORT),
            manifest,
            None,
            scan.databases,
            package_counts_refused=False,
        )
    counts = PackageCounts.model_validate_json(COUNTS)
    return tool_scan_of(
        "grype", GrypeReport.model_validate_json(REPORT), manifest, counts, scan.databases, package_counts_refused=False
    )


def _findings(document: dict[str, Any]) -> list[dict[str, Any]]:
    """The part ``vulnerability_findings`` the captured files give the record's pre-deploy stage, as JSON."""
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    deploy = car.change
    assert isinstance(deploy, ImageDeploy) and deploy.build is not None and deploy.vulnerability_scan_settings
    assert deploy.build.vulnerability_scans is not None
    scans = {
        entry.platform_digest: [_tool_scan(scan) for scan in entry.scans]
        for entry in deploy.build.vulnerability_scans
        if isinstance(entry.scans, list)
    }
    settings = deploy.vulnerability_scan_settings
    part = accepted_image_findings(
        deploy.image.digest,
        deploy.build,
        scans,
        reference_time=car.stages[Stage.PRE_DEPLOY].reference_time.value,
        age_limit_days=settings.vulnerability_database_age_limit_days,
        scanner_requirements=settings.scanner_requirements,
    )
    assert isinstance(part, list)
    return [entry.model_dump(mode="json") for entry in part]


def write_scanned_deploy(folder: Path) -> Path:
    """Lay out the tracked deployment sample under ``folder`` with its accepted build citing a Grype and a Trivy scan,
    holding the scans' files and the findings part its pre-deploy inputs carry. Return the path of the record."""
    root = write_kept_files(folder, kept_files_of(SAMPLE))
    document = json.loads((Path(str(VECTORS)) / "records" / SAMPLE).read_text(encoding="utf-8"))
    change = document["change"]
    change["build"] = {
        **change["build"],
        "platform_digests": [PLATFORM],
        "platforms": [{"digest": PLATFORM, "platform": PLATFORM_NAME}],
        "vulnerability_scans": [{"platform_digest": PLATFORM, "scans": [_scan("grype"), _scan("trivy")]}],
        "scanner_pin_digest": SCANNER_PIN_DIGEST,
    }
    change["vulnerability_scan_settings"] = {
        "scanner_requirements": [{"any_of": ["grype", "trivy"]}],
        "vulnerability_database_age_limit_days": _AGE_LIMIT_DAYS,
    }
    document["stages"]["pre_deploy"]["reference_time"]["value"] = _REFERENCE_TIME
    refs = document["evidence_refs"]
    policy = refs[0]["redaction_policy"]
    for path, (data, media_type) in SCAN_FILES.items():
        refs.append(_register_entry(path, data, media_type, policy))
        write_kept_files(root, {path: data})
    # A register lists its entries in order of their paths.
    refs[:] = in_register_order(refs, lambda ref: (ref["path"], ref["ref_id"]))
    # Every input the pre-deploy stage read names the accepted build and carries the findings part of its scans.
    part = _findings(document)
    inputs = {
        event["provenance"]["input_digest"]
        for event in document["events"]
        if event["evaluation"]["stage"] == "pre_deploy"
    }
    by_digest = {ref["digest"]: ref for ref in refs}
    for old in inputs:
        ref = by_digest[old]
        context = json.loads((root / ref["path"]).read_bytes())
        context["reference_time"] = document["stages"]["pre_deploy"]["reference_time"]
        context["change"]["build"] = change["build"]
        context["change"]["platform_digests"] = change["build"]["platform_digests"]
        context["vulnerability_findings"] = part
        data = canonical_bytes(context)
        ref.update(digest=digest(data), size_bytes=len(data))
        write_kept_files(root, {ref["path"]: data})
        for event in document["events"]:
            if event["provenance"]["input_digest"] == old:
                event["provenance"]["input_digest"] = digest(data)
    # The stage's events file names each input by its digest, so it is written again, and the record names the new file.
    stage = document["stages"]["pre_deploy"]
    events = events_file_bytes(
        [
            AssuranceEvent.model_validate(event)
            for event in document["events"]
            if event["evaluation"]["stage"] == "pre_deploy"
        ]
    )
    write_kept_files(root, {stage["events"]["path"]: events})
    stage["events"]["digest"] = digest(events)
    events_ref = {ref["path"]: ref for ref in refs}[stage["events"]["path"]]
    events_ref.update(digest=digest(events), size_bytes=len(events))
    (root / "car.json").write_bytes(canonical_bytes(document))
    return root / "car.json"
