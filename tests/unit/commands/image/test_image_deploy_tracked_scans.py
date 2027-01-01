"""A deployment in a linked project whose accepted build cites vulnerability scans: the CLI downloads the scan files the
build cites, and the pre-deploy checks read what the scans found.

The files are the ones a contract sample keeps, for one platform image that Grype and Trivy scanned. No evaluator runs
here, so the tests read the findings the checks are given.
"""

from __future__ import annotations

import copy
import json
import re
import subprocess
from pathlib import Path
from typing import Any

import httpx
import pytest
from iltero_schemas.canonical.common.encoding import digest as digest_of_bytes
from iltero_schemas.models.image.deploy import AcceptedBuild
from iltero_schemas.redaction.common.policy import BUILT_IN_REDACTION_POLICY
from iltero_schemas.vectors import kept_files_of
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.verified import verify_record
from iltero.assurance.image.deploy.cited_scans import read_cited_scans
from iltero.assurance.image.deploy.run import pre_deploy
from iltero.assurance.redaction.policy import policy_from_config
from iltero.config.schema import RedactionConfig
from iltero.core.exceptions import IntegrityError, InvalidInputError
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import signing_keys_source
from tests.unit.cloud.conftest import json_response, raw_response
from tests.unit.commands.image.test_image_deploy_tracked import ACCEPTED_BUILD, Deployment
from tests.unit.commands.image.test_image_deploy_tracked import _head as head_of

SAMPLE = "tracked_run_deploy_accepted_by_its_digest_with_a_scan"
_FILES = "/v1/assurance/image/scan/files/"
UNSCANNED = "sha256:" + "2" * 64
# The scans' databases were built on 2026-11-25.
SOON_AFTER, LONG_AFTER = "2026-11-27T09:00:00Z", "2026-12-12T09:00:00Z"


def _sample_scan(sample: str) -> dict[str, Any]:
    record = json.loads((Path(str(VECTORS)) / "records" / "image" / f"{sample}.json").read_bytes())
    scan: dict[str, Any] = record["change"]["accepted_external_image"]["scan"]
    return scan


def accepted_build_of(sample: str) -> tuple[dict[str, Any], dict[str, bytes]]:
    """An accepted build that cites the scans of ``sample``, and the cited files' bytes by digest."""
    scan = copy.deepcopy(_sample_scan(sample))
    (images,) = scan["vulnerability_scans"]
    platform = images["platform_digest"]
    build = ACCEPTED_BUILD | {
        "scanner_pin_digest": scan["scanner_pin_digest"],
        "platform_digests": [platform],
        "platforms": [{"digest": platform, "platform": "linux/amd64"}],
        "vulnerability_scans": [images],
    }
    kept = kept_files_of(f"image/{sample}")
    return build, {digest_of_bytes(data): data for path, data in kept.items() if "/pre_deploy/scans/" in path}


class ScannedBuild:
    """A deployment whose accepted build has one platform image that both scanners scanned, and a server that holds the
    files the build cites."""

    def __init__(self, deployment: Deployment, sample: str = SAMPLE) -> None:
        self.deployment = deployment
        self.build, self.held = accepted_build_of(sample)
        (images,) = self.build["vulnerability_scans"]
        self.platform: str = images["platform_digest"]
        self.scans: list[dict[str, Any]] = images["scans"]
        self.grype, self.trivy = self.scans
        # What the server answers for a file instead of its bytes, by digest.
        self.answers: dict[str, httpx.Response] = {}
        deployment.reply_changes = {"accepted_build": self.build, "issued_at": SOON_AFTER}
        settings = self.settings = {"scanner_requirements": [{"any_of": ["grype", "trivy"]}]}
        real = deployment.token

        def token(request: httpx.Request) -> httpx.Response:
            answer = json.loads(real(request).read())
            answer["run_settings"] |= settings
            return json_response(200, answer)

        deployment.server.routes[("POST", "/v1/runs/tokens")] = token
        for file_digest in self.held:
            deployment.server.routes[("GET", _FILES + file_digest)] = self.file

    def file(self, request: httpx.Request) -> httpx.Response:
        file_digest = request.url.path.removeprefix(_FILES)
        return self.answers.get(file_digest) or raw(self.held[file_digest])

    @property
    def asked_for(self) -> list[str]:
        """The digests of the files the CLI asked the server for, in order."""
        paths = [request.url.path for request in self.deployment.server.requests]
        return [path.removeprefix(_FILES) for path in paths if path.startswith(_FILES)]

    def pre_deploy(self, *extra: str) -> tuple[int, str]:
        code, output = self.deployment.pre_deploy(*extra)
        return code, " ".join(output.split())

    def refused(self, code: ExitCode, *said: str) -> None:
        """The stage stops with ``code``, says each of ``said``, and writes nothing under ``--out``."""
        got, output = self.pre_deploy()
        assert got == code, output
        for words in said:
            assert words in output, output
        out = self.deployment.tmp_path / "out"
        assert not out.exists() or not any(out.iterdir())

    def findings(self) -> list[dict[str, Any]]:
        """The vulnerability findings the stage's checks are given."""
        built: list[Any] = []
        real = pre_deploy.evaluate_stage

        def evaluate_stage(inputs: Any, rules: Any, envelope: Any, **named: Any) -> Any:
            built.append(envelope)
            return real(inputs, rules, envelope, **named)

        self.deployment.monkeypatch.setattr(pre_deploy, "evaluate_stage", evaluate_stage)
        _, output = self.deployment.pre_deploy()
        assert built, output
        found: list[dict[str, Any]] = built[0].parts["vulnerability_findings"]
        return found


def raw(data: bytes, media_type: str = "application/octet-stream") -> httpx.Response:
    return raw_response(200, data, {"Content-Type": media_type})


def refusal(status: int, code: str) -> httpx.Response:
    """A refusal as the server words it."""
    body = {"status": "error", "status_code": status, "error": code, "metadata": {"error_code": "http_error"}}
    return json_response(status, body)


def problems_of(scanned: ScannedBuild) -> tuple[str, ...]:
    """What ``record verify`` finds wrong with the deployment's record."""
    record = load_record(scanned.deployment.tmp_path / "out" / "units" / "root")
    return verify_record(
        record,
        signing_keys_source(),
        None,
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    ).problems


@pytest.fixture
def scanned(deployment: Deployment) -> ScannedBuild:
    return ScannedBuild(deployment)


def test_the_checks_read_what_the_scans_of_the_accepted_build_found(scanned: ScannedBuild) -> None:
    (entry,) = scanned.findings()
    assert entry["platform_digest"] == scanned.platform and entry["scan_read"] is True
    assert entry["findings"] and not any("__unknown" in finding for finding in entry["findings"])


def test_each_cited_file_is_downloaded_once_with_the_run_token(scanned: ScannedBuild) -> None:
    """Both scanners cite the platform image's one manifest."""
    scanned.pre_deploy()
    assert sorted(scanned.asked_for) == sorted(scanned.held)
    (request, *_) = [each for each in scanned.deployment.server.requests if each.url.path.startswith(_FILES)]
    assert request.headers["Authorization"].startswith("Bearer ")
    assert request.headers["Accept"] == "application/octet-stream, application/json"


def test_the_record_keeps_an_exact_copy_of_each_file_and_holds_together(scanned: ScannedBuild) -> None:
    scanned.pre_deploy()
    out = scanned.deployment.tmp_path / "out"
    refs = [ref for ref in scanned.deployment.record().evidence_refs if "/pre_deploy/scans/" in ref.path]
    assert {ref.digest: (out / ref.path).read_bytes() for ref in refs} == scanned.held
    assert all(ref.digest.removeprefix("sha256:") in ref.path for ref in refs)
    settings = scanned.deployment.record().change.vulnerability_scan_settings  # type: ignore[union-attr]
    assert settings is not None and [group.any_of for group in settings.scanner_requirements] == [["grype", "trivy"]]
    assert problems_of(scanned) == ()


def test_the_upload_of_a_deployment_sends_none_of_the_files(scanned: ScannedBuild) -> None:
    scanned.pre_deploy("--upload")
    (record,) = [each for each in scanned.deployment.server.requests if each.url.path == "/v1/assurance/records"]
    assert record.headers["Content-Type"] == "application/json"


def test_a_database_too_old_at_the_deployment_leaves_its_findings_unknown(scanned: ScannedBuild) -> None:
    """The build passed on a recent database. The deployment is judged by its own time."""
    scanned.deployment.reply_changes["issued_at"] = LONG_AFTER
    (entry,) = scanned.findings()
    assert {"__unknown": True, "reason": "vulnerability_database_older_than_limit"} in entry["findings"]


def test_a_platform_image_the_build_did_not_scan_reads_as_not_scanned(scanned: ScannedBuild) -> None:
    unscanned = {"__unknown": True, "reason": "platform_image_not_scanned"}
    scanned.build["platform_digests"] = sorted([scanned.platform, UNSCANNED])
    scanned.build["platforms"] = sorted(
        [*scanned.build["platforms"], {"digest": UNSCANNED, "platform": "linux/arm64"}], key=lambda each: each["digest"]
    )
    scanned.build["vulnerability_scans"] = sorted(
        [*scanned.build["vulnerability_scans"], {"platform_digest": UNSCANNED, "scans": unscanned}],
        key=lambda each: each["platform_digest"],
    )
    read = {entry["platform_digest"]: entry["scan_read"] for entry in scanned.findings()}
    assert read == {scanned.platform: True, UNSCANNED: False}


def test_the_later_stages_download_no_scan_file(scanned: ScannedBuild) -> None:
    # No evaluator runs, so each stage has assertions it could not evaluate.
    assert scanned.deployment.all_stages() == [ExitCode.COVERAGE_GAP] * 3
    assert len(scanned.asked_for) == len(scanned.held)
    assert problems_of(scanned) == ()


def test_a_file_the_server_no_longer_holds_stops_the_stage_with_4(scanned: ScannedBuild) -> None:
    cited = scanned.grype["report"]["digest"]
    scanned.answers[cited] = refusal(410, "cited_scan_file_no_longer_held")
    scanned.refused(ExitCode.EVALUATOR_ERROR, "no longer holds", cited, "grype", scanned.platform, "Build the image")


def test_a_file_the_server_says_it_never_accepted_stops_the_stage_with_9(scanned: ScannedBuild) -> None:
    cited = scanned.grype["package_counts"]["digest"]
    scanned.answers[cited] = refusal(409, "cited_scan_file_never_accepted")
    scanned.refused(ExitCode.INTEGRITY_FAILED, "never accepted the package counts", cited, "grype", scanned.platform)


@pytest.mark.parametrize("changed", [b"", b"longer", None])
def test_other_bytes_than_the_cited_file_stop_the_stage_with_9(scanned: ScannedBuild, changed: bytes | None) -> None:
    cited = scanned.trivy["report"]["digest"]
    data = scanned.held[cited]
    # ``None`` keeps the size and changes one byte.
    scanned.answers[cited] = raw(data[:-1] + b" " if changed is None else changed and data + changed)
    scanned.refused(
        ExitCode.INTEGRITY_FAILED, "a different file than the scanner report", cited, "trivy", scanned.platform
    )


def test_a_file_served_as_another_type_stops_the_stage_with_4(scanned: ScannedBuild) -> None:
    cited = scanned.trivy["report"]["digest"]
    scanned.answers[cited] = raw(scanned.held[cited], "text/html")
    scanned.refused(ExitCode.EVALUATOR_ERROR, "is not of type application/octet-stream")


@pytest.mark.parametrize("field", ["report", "platform_manifest", "package_counts"])
def test_a_cited_size_over_what_a_build_can_send_is_refused_before_any_download(
    scanned: ScannedBuild, field: str
) -> None:
    scanned.grype[field]["size_bytes"] = 8 * 1024 * 1024
    scanned.refused(ExitCode.INTEGRITY_FAILED, "size larger than a build can send")
    assert scanned.asked_for == []


def test_cited_files_too_large_together_are_refused_before_any_download(scanned: ScannedBuild) -> None:
    for scan in scanned.scans:
        scan["report"]["size_bytes"] = 6 * 1024 * 1024 + 1
    scanned.refused(ExitCode.INTEGRITY_FAILED, "together larger than a build can send")
    assert scanned.asked_for == []


def test_a_report_cited_as_another_type_is_refused_before_any_download(scanned: ScannedBuild) -> None:
    scanned.trivy["report"]["media_type"] = "text/plain"
    scanned.refused(ExitCode.INTEGRITY_FAILED, "with the file type text/plain")
    assert scanned.asked_for == []


def test_a_file_cited_twice_with_another_size_is_refused_before_any_download(scanned: ScannedBuild) -> None:
    scanned.trivy["platform_manifest"]["size_bytes"] += 1
    scanned.refused(ExitCode.INTEGRITY_FAILED, "twice, with different types or sizes")
    assert scanned.asked_for == []


def test_an_intact_file_of_another_kind_stops_the_stage_with_9(scanned: ScannedBuild) -> None:
    """The bytes are the cited ones, but the build cites the package counts as the report."""
    scanned.trivy["report"] = scanned.grype["package_counts"]
    scanned.refused(ExitCode.INTEGRITY_FAILED, "the accepted build cites")


def test_a_report_of_the_other_scanner_stops_the_stage_with_9(scanned: ScannedBuild) -> None:
    scanned.trivy["report"] = scanned.grype["report"]
    scanned.refused(ExitCode.INTEGRITY_FAILED, "trivy scan of platform image", "That report is from another scanner.")


@pytest.mark.parametrize(("field", "value"), [("built", "2026-11-24T06:22:21Z"), ("schema_version", "v6.0.0")])
def test_a_grype_report_of_another_database_stops_the_stage_with_9(
    scanned: ScannedBuild, field: str, value: str
) -> None:
    scanned.grype["databases"][0][field] = value
    scanned.refused(
        ExitCode.INTEGRITY_FAILED, "made with a different vulnerability database from the one the build names", "grype"
    )


def test_a_file_the_deployments_redaction_policy_would_change_is_refused_with_5() -> None:
    """The record must keep an exact copy, so the CLI refuses the file rather than hide a value in it."""
    build, held = accepted_build_of(SAMPLE)
    policy = policy_from_config(RedactionConfig(additional_paths=["operating_system.name"], exempt_paths=[]))
    with pytest.raises(InvalidInputError, match="Change the project's redaction policy") as refused:
        read_cited_scans(AcceptedBuild.model_validate(build), held, policy)
    message = refused.value.message
    assert "The redaction policy would hide a value in the scanner report sha256:" in message
    # Both digests are in the message, and the way out still fits under the length a message is cut at.
    assert message.count("sha256:") == 2 and len(message) <= 500
    assert message.endswith(
        "Change the project's redaction policy so that it does not hide the value. If the value is "
        "a secret, remove it from the image instead."
    )


def test_the_command_exits_5_when_the_projects_redaction_policy_would_change_a_file(scanned: ScannedBuild) -> None:
    deployment = scanned.deployment
    config = deployment.project / ".iltero" / "config.yml"
    text = config.read_text(encoding="utf-8")
    changed = re.sub(r"additional_paths: *\[\]", "additional_paths: [operating_system.name]", text)
    assert changed != text
    config.write_text(changed, encoding="utf-8")
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.test"]
    subprocess.run(["git", *identity, "commit", "-qam", "redact"], cwd=deployment.project, check=True)
    deployment.commit = head_of(deployment.project)
    scanned.refused(ExitCode.INVALID_INPUT, "would hide a value in the scanner report", scanned.platform)


def test_a_cited_file_the_stage_was_not_given_is_refused() -> None:
    build, _ = accepted_build_of(SAMPLE)
    with pytest.raises(IntegrityError, match="but this stage did not receive it"):
        read_cited_scans(AcceptedBuild.model_validate(build), {}, BUILT_IN_REDACTION_POLICY)
