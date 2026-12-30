"""A scanned image deployment record whose vulnerability check failed, built in memory from the sample deployment.

The record's pre-deploy input is changed so findings of chosen ids have a chosen severity, the check's events read
``fail``, and the exceptions the server served the stage are replaced by the ones given. Nothing is written to disk
except the sample's own files, so the record does not verify. It is only read for the lines beside the failed check.
"""

from __future__ import annotations

import copy
import dataclasses
import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.kept_files import KeptFiles

from iltero.assurance.car.kept_files import record_kept_files
from iltero.assurance.car.loaded_record import Record, load_record
from tests.unit.assurance.car.cited_scan_deploy import write_scanned_deploy

NO_CRITICAL_OR_HIGH_AT_DEPLOY = "ILT.IMAGE.CHANGE.VULNERABILITIES.NO_CRITICAL_OR_HIGH_AT_DEPLOY"
NO_FIXABLE_CRITICAL_OR_HIGH = "ILT.IMAGE.CHANGE.VULNERABILITIES.NO_FIXABLE_CRITICAL_OR_HIGH"
# The finding ids of the sample's one platform image, in the order its input lists them.
FINDING_IDS = ("CVE-2026-100290", "CVE-2026-115819", "CVE-2026-121758", "CVE-2026-124024")
PACKAGE_URL = "pkg:apk/wolfi/glibc-2.44"
INSTALLED_VERSION = "2.44-r26"
REPOSITORY = {"host": "github", "instance": "github.com", "repository_id": "7001"}
# The images an exception covers: the builds of the sample's source repository.
BUILDS = {"kind": "builds", "source_repository": REPOSITORY}
# The digest of the shipped assertion that fails on critical or high vulnerabilities (NO_CRITICAL_OR_HIGH_AT_DEPLOY).
ASSERTION_DIGEST = "sha256:8829be93fd2c2492d50555d880687a11d6d496554949f7587359a2f63aa49905"
REFERENCE_TIME = "2026-11-26T12:00:00Z"
_REQUESTER = {"provider": "iltero_user_id", "id": "1f2e3d4c-5b6a-4978-8a9b-0c1d2e3f4a5b"}
_APPROVER = {"provider": "iltero_user_id", "id": "3a9e2b7c-1d4f-4c6a-8e5b-9d0c1f2e3a4b"}


def exception(
    exception_id: str,
    vulnerability_id: str,
    *,
    environment: str = "production",
    valid_from: str = "2026-11-01T00:00:00Z",
    expires_at: str = "2027-02-01T00:00:00Z",
    approved_at: str = "2026-10-30T14:12:00Z",
    assertion_digest: str = ASSERTION_DIGEST,
    images: Mapping[str, Any] = BUILDS,
) -> dict[str, Any]:
    """A served exception about one finding of the sample's package, as the server serves it."""
    return {
        "id": exception_id,
        "status": "approved",
        "scope": {
            "kind": "vulnerability_findings",
            "assertion": {"id": NO_CRITICAL_OR_HIGH_AT_DEPLOY, "version": "1.0.0", "digest": assertion_digest},
            "images": dict(images),
            "environment": environment,
            "excepted_findings": [
                {
                    "vulnerability_id": vulnerability_id,
                    "package_url": PACKAGE_URL,
                    "installed_version": INSTALLED_VERSION,
                }
            ],
        },
        "valid_from": valid_from,
        "expires_at": expires_at,
        "requested_by": _REQUESTER,
        "approved_by": _APPROVER,
        "approved_at": approved_at,
        "requester_and_run_starter": "different_users",
        "approver_and_run_starter": "different_users",
        "reason": "The fix ships in the next base image.",
        "tracking_reference": None,
    }


def _served_bytes(record: Record, exceptions: Sequence[Mapping[str, Any]]) -> bytes:
    document = {
        "apiVersion": "iltero.com/v1",
        "kind": "ServedExceptions",
        "metadata": {"run_id": str(record.car.run.id), "stage": "pre_deploy"},
        "spec": {"exceptions": list(exceptions)},
    }
    return canonical_bytes(document)


def failed_deploy(
    folder: Path,
    *,
    severity: str = "high",
    severities: Mapping[str, str] | None = None,
    exceptions: Sequence[Mapping[str, Any]] = (),
    fix_state: str | None = None,
) -> tuple[Record, KeptFiles]:
    """The scanned deployment whose check of critical or high findings failed, and the files it kept.

    Every finding has ``severity`` unless ``severities`` gives its id another. ``exceptions`` are the ones the server
    served the stage. ``fix_state`` replaces every finding's fix state when given.
    """
    record = load_record(write_scanned_deploy(folder))
    files = record_kept_files(record)
    car = record.car
    events = list(car.events)
    inputs = dict(files.inputs)
    for position, event in enumerate(events):
        if event.assertion.id not in {NO_CRITICAL_OR_HIGH_AT_DEPLOY, NO_FIXABLE_CRITICAL_OR_HIGH}:
            continue
        context = json.loads(files.inputs[event.provenance.input_digest or ""])
        for finding in context["vulnerability_findings"][0]["findings"]:
            finding["severity"] = (severities or {}).get(finding["vulnerability_id"], severity)
            if fix_state is not None:
                finding["fix_state"] = fix_state
                finding["vendor_says_not_affected"] = fix_state == "vendor_says_not_affected"
        data = canonical_bytes(context)
        inputs[digest(data)] = data
        evaluation = event.evaluation
        if event.assertion.id == NO_CRITICAL_OR_HIGH_AT_DEPLOY:
            evaluation = evaluation.model_copy(update={"status": "fail", "status_reason": None, "policy_reason": None})
        provenance = event.provenance.model_copy(update={"input_digest": digest(data)})
        events[position] = event.model_copy(update={"evaluation": evaluation, "provenance": provenance})
    served = _served_bytes(record, exceptions)
    pre_deploy = car.stages[Stage.PRE_DEPLOY]
    assert pre_deploy.served_exceptions is not None
    stages = {
        **car.stages,
        Stage.PRE_DEPLOY: pre_deploy.model_copy(
            update={"served_exceptions": pre_deploy.served_exceptions.model_copy(update={"digest": digest(served)})}
        ),
    }
    document = copy.deepcopy(record.document)
    for document_event in document["events"]:
        if document_event["assertion"]["id"] == NO_CRITICAL_OR_HIGH_AT_DEPLOY:
            document_event["evaluation"].update(status="fail", status_reason=None, policy_reason=None)
    changed = dataclasses.replace(
        record, car=car.model_copy(update={"events": events, "stages": stages}), document=document
    )
    kept = dataclasses.replace(
        files, inputs=inputs, served_exceptions={**files.served_exceptions, digest(served): served}
    )
    return changed, kept
