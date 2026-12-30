"""What ``record verify`` checks of an image build's record against the files the record keeps.

An image build's record names the image's platforms, the tag the pipeline
gave it, the commit its build tool names, and what its attestation is about.
Each is read from a file the record keeps: the raw index, whose digest is the
image's, the build tool's metadata file and the attestation. Anyone who edits the
record could change them and repair every digest in it, so the CLI reads
them again from the kept files and compares. Each kept evaluation input holds
the server's answer about the attestation, and the CLI checks that the answer
is about the attestation the record keeps.
"""

from __future__ import annotations

import base64
from typing import Final

from iltero_schemas.change_types.image.build import ImageBuild, check_attestation_outcome, check_build_metadata
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.server_held_parts import AttestationOutcome
from iltero_schemas.models.common.unknown_markers import NotSuppliedByTheServer
from pydantic import TypeAdapter

from iltero.assurance.adapters._io import parse_json
from iltero.assurance.car.change import not_shown
from iltero.assurance.car.loaded_record import Problem, Record
from iltero.assurance.car.scope import cited_inputs
from iltero.assurance.image.build.build_files import METADATA_FILE, role_ref
from iltero.assurance.image.build.build_tool import PushedImage
from iltero.assurance.image.build.build_tools import BUILD_TOOLS, DEFAULT_BUILD_TOOL, names_image
from iltero.assurance.image.build.reports import TEST_REPORT_FORMATS
from iltero.assurance.image.platform_index import (
    kept_file,
    platform_images_read,
    platform_problems,
    platforms_phrase,
)
from iltero.assurance.image.reference import ImageReference
from iltero.assurance.run.explain import plural
from iltero.core.exceptions import IlteroError

_OTHER_ATTESTATION: Final = (
    "the server's answer in a kept evaluation input is not about the attestation the record keeps"
)
_OUTCOME: Final = TypeAdapter[AttestationOutcome | NotSuppliedByTheServer](AttestationOutcome | NotSuppliedByTheServer)
# The build tool whose metadata file a record keeps. Buildx is the only tool today.
_BUILD_TOOL: Final = BUILD_TOOLS[DEFAULT_BUILD_TOOL]


def image_build_problems(record: Record) -> list[Problem]:
    """What the record says about its image that the files it keeps do not support. Empty for any other record."""
    build = record.car.change
    if not isinstance(build, ImageBuild):
        return []
    problems = platform_problems(record, build.index_evidence_ref, build.platform_digests)
    metadata_ref = _metadata_ref(record, build)
    metadata = None if metadata_ref is None else kept_file(record, metadata_ref)
    if metadata is not None:
        pushed = _metadata_supports(build, metadata, record)
        if pushed is None:
            problems.append(
                Problem(
                    "change.image",
                    "the kept metadata file does not name this image, its tag and its build commit as the record does",
                )
            )
        elif pushed.pushed_index and build.index_evidence_ref is None:
            problems.append(Problem("change.index_evidence_ref", "the kept metadata file says an index was pushed"))
    problems.extend(_attestation_problems(record, build))
    problems.extend(_attestation_outcome_problems(record))
    return problems


def _attestation_problems(record: Record, build: ImageBuild) -> list[Problem]:
    """The kept attestation file, and the statement it signs, must read as plain JSON the CLI accepts: no key
    reserved for redaction markers, no key given twice and no nesting too deep. The contract checks the rest."""
    data = None if build.attestation is None else kept_file(record, build.attestation.evidence_ref)
    if data is None:
        return []
    try:
        bundle = parse_json(data, "the kept attestation", markers_allowed=False)
        payload = base64.b64decode(bundle["dsseEnvelope"]["payload"], validate=True)
        parse_json(payload, "the kept attestation's statement", markers_allowed=False)
    except IlteroError as exc:
        return [Problem("change.attestation", exc.message)]
    except (KeyError, TypeError, ValueError):
        # A bundle without a statement is reported by the contract's check of the attestation.
        return []
    return []


def _attestation_outcome_problems(record: Record) -> list[Problem]:
    """The server's answer about the attestation, in each kept evaluation input, must be about the attestation the
    record keeps. An input the server did not supply holds no answer."""
    wanted = {event.provenance.input_digest for event in record.car.listed_events if event.provenance.input_digest}
    try:
        inputs = cited_inputs(record, wanted)
    except IlteroError:
        # A cited input that cannot be read is reported where every cited file is checked.
        return []
    for document in inputs.values():
        try:
            outcome = _OUTCOME.validate_python(
                document.get("attestation_outcome") if isinstance(document, dict) else None
            )
            if not isinstance(outcome, NotSuppliedByTheServer):
                check_attestation_outcome(record.car, outcome)
        except ValueError:
            return [Problem("change.attestation", _OTHER_ATTESTATION)]
    return []


def _metadata_ref(record: Record, build: ImageBuild) -> str | None:
    """The name the record keeps the build tool's metadata file under, when it keeps one, whatever it was read for."""
    if build.image.tag_resolution is not None:
        return build.image.tag_resolution.read_from_evidence_ref
    if build.build_commit is not None:
        return build.build_commit.evidence_ref
    kept = role_ref(METADATA_FILE)
    return kept if any(ref.ref_id == kept for ref in record.car.evidence_refs) else None


def _metadata_supports(build: ImageBuild, metadata: bytes, record: Record) -> PushedImage | None:
    """What the kept metadata file says was pushed, when it names the image, its tag and its build commit as the
    record does; ``None`` when it does not.

    The contract's own check reads the digest, the tag and the commit. The CLI also requires the image's repository
    and tag as one of the names the file lists, as it did when it wrote the record.
    """
    try:
        check_build_metadata(build, metadata)
        pushed = _BUILD_TOOL.read_metadata(metadata, record.root)
    except (ValueError, IlteroError):
        return None
    resolution = build.image.tag_resolution
    if resolution is not None and not names_image(
        pushed, ImageReference(build.image.repository, resolution.tag, build.image.digest)
    ):
        return None
    return pushed


def image_line(car: CAR) -> str:
    """What the record says about the image: its digest, its platforms and its tag, and where each came from."""
    build = car.change
    if not isinstance(build, ImageBuild):
        return not_shown("an image build", build.activity)
    platforms = platforms_phrase(build.platform_digests)
    resolution = build.image.tag_resolution
    tag = (
        "no tag"
        if resolution is None
        else f"tag {resolution.tag}, tied by the build tool's metadata file; no registry was consulted"
    )
    return f"{build.image.repository}@{build.image.digest}; {platforms}; {tag}"


def build_line(record: Record) -> str:
    """What the record says about how the image was built and checked, and what nobody verified."""
    build = record.car.change
    if not isinstance(build, ImageBuild):
        return not_shown("an image build", build.activity)
    commit = (
        "NO COMMIT — the build tool names none"
        if build.build_commit is None
        else f"commit {build.build_commit.commit}, as the build tool's provenance names it, not verified"
    )
    if build.attestation is None:
        attestation = "no attestation"
    elif build.attestation.sent_to_server:
        attestation = (
            "attestation kept and sent to the server; the server's answer is in the evaluation inputs the record "
            "keeps, and the CLI did not check its signature"
        )
    else:
        attestation = "attestation kept, not sent to the server; the CLI did not check its signature"
    tests = sum(1 for report in build.reports if report.format in TEST_REPORT_FORMATS)
    return (
        f"{commit}; {attestation}; {plural(tests, 'test report', 'test reports')}, "
        "tied to the image by the pipeline only; "
        f"{_scan_coverage(build)}"
    )


def _scan_coverage(build: ImageBuild) -> str:
    """How many of the image's platform images a vulnerability scan read."""
    if build.vulnerability_scans is None:
        return "the record keeps no vulnerability scan"
    return platform_images_read(build.vulnerability_scans, build.platform_digests)
