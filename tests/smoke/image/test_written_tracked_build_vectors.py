"""The CLI's writer reproduces, byte for byte, the contract's sample record of a tracked run of an image build.

The run is one the server opened, against the CLI's own stand-in for the server. The stand-in serves run settings
pinned to a bundle of the build's assertions, signed by a development key the same way every time. The
stand-in's reply name the commit the server verified, and a repository that stands in for the real one. They say the
server refused the build's attestation, because a throwaway key signed it. This is a fixed answer, and nothing checks
the signature. The image comes from a real build of a folder of a public Git repository, and its provenance names the
commit. The run names no environment, because a build has none. The commit, the project tree and the clock are fixed.
The record takes its reference time from the server, as the time the stand-in issued the run's token.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from iltero_schemas.canonical import change_digest, digest
from iltero_schemas.change_types import IMAGE_BUILD
from iltero_schemas.models.common.checked_content import checked_image
from iltero_schemas.vectors import kept_files_of

from iltero.assurance.image import artifact_stage
from iltero.assurance.run import attribution
from iltero.core.exit_codes import ExitCode
from tests.conftest import IMAGE_FIXTURES
from tests.smoke.conftest import OVERRIDE, requires_opa
from tests.smoke.tracked_vectors import (
    TREE,
    name_the_image_repository,
    starter_sources,
    trust_the_vector_keys,
    vector_bundle,
)
from tests.unit.cloud.conftest import json_response
from tests.unit.cloud.signing import pinned_settings
from tests.unit.commands.image.test_image_check_tracked import Build
from tests.written_vectors import assert_reproduced, named_contract, on_its_platform, sample_record

pytestmark = [requires_opa, pytest.mark.usefixtures("written_as_the_samples")]
NAME = "image/tracked_run_build.json"
TWO_REPORTS_NAME = "image/tracked_run_build_with_two_test_reports.json"
INTEGRATION_DIGEST = "2c2aa46e8b5635fba5eab76e7746cb4b6dc8ca02767c38da3780bc2c0d922da1"
OBSERVED_AT = "2026-11-10T08:30:00.000Z"
# The stand-in says the server checked the attestation and then issued its reply, both just before OBSERVED_AT.
VERIFIED_AT = "2026-11-10T08:29:58Z"
TOKEN_EXPIRES_AT = "2026-11-10T09:30:00Z"
REPLY_ISSUED_AT = "2026-11-10T08:29:59Z"
# A real build of a public Git repository's folder for one platform: what Buildx wrote, and the registry's index. The
# attestation of it was signed separately, with a throwaway key.
_METADATA = IMAGE_FIXTURES / "buildx-metadata-git-context-attested.json"
_INDEX = IMAGE_FIXTURES / "image-index-git-context-attested.json"
_ATTESTATION = IMAGE_FIXTURES / "attestation-image-git-context-attested.sigstore.json"
_REPOSITORY = "127.0.0.1:5000/acme/hello"
_STARTERS = (
    "ILT.IMAGE.ARTIFACT.TESTS.AT_LEAST_ONE_RAN",
    "ILT.IMAGE.ARTIFACT.SOURCE.BUILT_FROM_RUN_COMMIT",
)


def write_tracked_build(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    test_reports: tuple[Path, ...] = (IMAGE_FIXTURES / "junit-passing.xml",),
) -> Path:
    """Run the plan stage of a tracked image build, given these test reports, and return the unit's record folder."""
    metadata = json.loads(_METADATA.read_bytes())
    image_digest = metadata["containerimage.digest"]
    # The commit the image was built from. The server's reply name the same commit.
    commit = metadata["buildx.build.provenance"]["invocation"]["configSource"]["digest"]["sha1"]
    monkeypatch.setattr(attribution, "head_commit", lambda repo, *, scratch: commit)
    name_the_image_repository(monkeypatch)
    # This repository does not hold that commit, so its tree is fixed.
    monkeypatch.setattr(attribution, "folder_tree", lambda repo, commit, directory, *, scratch: TREE)
    monkeypatch.setattr(artifact_stage, "now_rfc3339_milliseconds", lambda: OBSERVED_AT)
    if OVERRIDE:
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    evaluator = artifact_stage.resolve_opa
    build = Build(tmp_path, monkeypatch, capsys)
    # The stand-in turns the evaluator off; this run uses the real one.
    monkeypatch.setattr(artifact_stage, "resolve_opa", evaluator)
    trust_the_vector_keys(monkeypatch)
    served = vector_bundle(starter_sources(*_STARTERS))
    build.commit = commit
    # The server issued the run's token at the time the sample gives as the record's reference time.
    build.terms["server_time"] = OBSERVED_AT
    build.terms["expires_at"] = TOKEN_EXPIRES_AT
    build.terms["ci_identity"] |= {"commit": commit, "job_workflow_commit": commit}
    build.terms["run_settings"] |= pinned_settings(served, served.assertions)
    build.server.routes[("GET", "/v1/assurance/bundle")] = lambda request: json_response(
        200, served.model_dump(mode="json", by_alias=True)
    )
    checked = checked_image(_REPOSITORY, image_digest).model_dump(mode="json")
    refused = {
        "outcome": "refused",
        "reason": "signature_invalid",
        "attestation_digest": digest(_ATTESTATION.read_bytes()),
        "trust_root": {"name": "sigstore_public_good", "digest": "sha256:" + "4" * 64},
        "verifier": {"name": "iltero", "version": "0.1.0"},
        "verified_at": VERIFIED_AT,
    }
    build.reply_changes = {
        "issued_at": REPLY_ISSUED_AT,
        "scope": build.reply()["scope"]
        | {"change_digest": change_digest(IMAGE_BUILD.change_type, "root", None, checked)},
        "attestation_outcome": refused,
    }
    given = (
        *("--image", f"{_REPOSITORY}:attested@{image_digest}"),
        *("--build-metadata", str(_METADATA)),
        *("--image-index", str(_INDEX)),
        *("--attestation", str(_ATTESTATION)),
        *(argument for report in test_reports for argument in ("--test-report", str(report))),
    )
    code, output = build.check(build=given)
    assert code == ExitCode.OK, output
    return tmp_path / "out" / "units" / "root"


def test_the_writer_reproduces_the_record_of_a_tracked_run_of_an_image_build(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    vector = sample_record(NAME)
    on_its_platform(vector)
    named_contract(monkeypatch, vector)
    assert_reproduced(write_tracked_build(tmp_path, monkeypatch, capsys), NAME, vector)


def test_the_writer_reproduces_the_record_of_a_tracked_run_of_an_image_build_given_two_test_reports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The sample's two reports are given in the reverse of the order its record lists them in."""
    vector = sample_record(TWO_REPORTS_NAME)
    on_its_platform(vector)
    named_contract(monkeypatch, vector)
    integration = tmp_path / "junit-integration.xml"
    integration.write_bytes(kept_files_of(TWO_REPORTS_NAME)[f"units/root/plan/reports/sha256-{INTEGRATION_DIGEST}.xml"])
    # The record lists the integration report first, so the pipeline gives it last.
    given = (IMAGE_FIXTURES / "junit-passing.xml", integration)
    unit = write_tracked_build(tmp_path, monkeypatch, capsys, given)
    assert_reproduced(unit, TWO_REPORTS_NAME, vector)
