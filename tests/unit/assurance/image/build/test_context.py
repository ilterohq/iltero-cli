"""The input of an image build's assertions: the image, the reports about it, and the facts no server gave."""

from __future__ import annotations

import dataclasses
import json

import pytest
from iltero_schemas.change_types import IMAGE_BUILD
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.context import AssuranceContext
from iltero_schemas.models.common.context_parts import OrganizationScope, Source
from iltero_schemas.models.common.server_held_parts import AttestationNotSent, AttestationOutcome
from iltero_schemas.models.common.unknown_markers import NotSuppliedByTheServer
from iltero_schemas.models.image.naming import ImageArtifact
from iltero_schemas.models.image.report_matches_platform import platform_images_of
from iltero_schemas.models.image.vulnerability_findings_input import findings_with_no_scan
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.context.builder import EvaluationRun
from iltero.assurance.context.not_reported import NOT_REPORTED
from iltero.assurance.evaluation.compile import CompiledSet
from iltero.assurance.image.artifact_context import ArtifactEnvelope, artifact_contexts, observation_redaction
from iltero.assurance.image.build.context import OBSERVED_PARTS, artifact_envelope
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.rules import load_rules
from iltero.assurance.run.stage import runner_time
from iltero.assurance.server_reply import NOT_SUPPLIED
from iltero.core.exceptions import InvalidInputError
from tests.conftest import IMAGE_FIXTURES
from tests.unit.assurance.image.build.test_build_files import INDEX_IMAGE, PLATFORMS

COMMIT = "c84e7a1000000000000000000000000000000000"
OBSERVED_AT = "2026-11-02T18:00:00.000Z"
SOURCE = {"vcs": "git", "commit": {"sha": COMMIT}, "repository": None, "ref": None, "pull_request": None}


def _built_in() -> CompiledSet:
    return load_rules([], [], activity=IMAGE_BUILD, stage=Stage.PLAN, read=None).compiled


def _envelope(
    unit: str = "api",
    repository: str = "127.0.0.1:5000/acme/api",
    attestation_outcome: AttestationOutcome | NotSuppliedByTheServer = NOT_SUPPLIED,
) -> ArtifactEnvelope:
    return artifact_envelope(
        run=EvaluationRun("run-1", IMAGE_BUILD.name, OBSERVED_AT),
        unit=unit,
        reference_time=runner_time(OBSERVED_AT),
        scope=OrganizationScope.model_validate({"environment": None}),
        source=Source.model_validate(SOURCE),
        artifact=ImageArtifact(
            repository=repository, digest=INDEX_IMAGE, platform_digests=PLATFORMS, build_commit=COMMIT
        ),
        tests=[],
        vulnerability_findings=findings_with_no_scan(
            platform_images_of(INDEX_IMAGE, (IMAGE_FIXTURES / "image-index.json").read_bytes())
        ),
        verified_source=NOT_SUPPLIED,
        attestation_outcome=attestation_outcome,
    )


def test_the_one_input_is_about_the_image_of_the_unit_and_meets_the_contract() -> None:
    (built_in,) = _built_in().assertions
    (context,) = artifact_contexts(built_in, _envelope())
    document = AssuranceContext.model_validate(context.document)
    assert document.subject is not None and document.subject.kind.value == "artifact"
    assert document.artifact is not None and document.artifact.digest == INDEX_IMAGE
    assert document.verified_source == NOT_SUPPLIED and document.attestation_outcome == NOT_SUPPLIED
    assert document.evaluation.activity == "image_build" and document.organization_scope.environment is None


def test_the_input_carries_the_attestation_outcome_it_is_given() -> None:
    (built_in,) = _built_in().assertions
    not_sent = AttestationNotSent(outcome="not_sent")
    (context,) = artifact_contexts(built_in, _envelope(attestation_outcome=not_sent))
    assert AssuranceContext.model_validate(context.document).attestation_outcome == not_sent


def test_the_image_s_subject_is_named_as_the_contract_names_it() -> None:
    """The contract's sample input of a build of unit ``api`` names its subject by the same key."""
    sample = json.loads((VECTORS / "contexts" / "image" / "plan_artifact.json").read_bytes())
    (built_in,) = _built_in().assertions
    (context,) = artifact_contexts(built_in, _envelope(unit="api"))
    assert context.document["subject"] == sample["subject"]


def test_a_deployment_assertion_has_no_image_input() -> None:
    wrong = dataclasses.replace(_built_in().assertions[0], stages=(Stage.POST_DEPLOY,))
    with pytest.raises(ValueError, match="not a plan-stage artifact assertion"):
        artifact_contexts(wrong, _envelope())


def test_the_image_and_reports_pass_the_redaction_check_as_they_are() -> None:
    envelope = _envelope()
    checked = observation_redaction(envelope, policy_from_config(None), OBSERVED_PARTS)
    assert checked.report.redacted == []
    assert checked.tree == {name: envelope.common[name] for name in OBSERVED_PARTS}


def test_a_value_the_redaction_policy_would_hide_is_refused() -> None:
    envelope = _envelope()
    envelope.common["artifact"]["repository"] = "AKIA" + "Z" * 16
    with pytest.raises(
        InvalidInputError, match=r"would hold a value the redaction policy hides, at artifact.repository"
    ):
        observation_redaction(envelope, policy_from_config(None), OBSERVED_PARTS)


def test_a_build_that_names_no_commit_reads_as_not_reported() -> None:
    artifact = ImageArtifact(
        repository="127.0.0.1:5000/acme/api", digest=INDEX_IMAGE, platform_digests=PLATFORMS, build_commit=NOT_REPORTED
    )
    assert artifact.model_dump(mode="json", by_alias=True)["build_commit"] == {
        "__unknown": True,
        "reason": "not_reported_by_tool",
    }
