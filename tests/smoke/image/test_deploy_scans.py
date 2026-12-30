"""The checks of a deployment decided on the scans of its accepted build, with the real evaluator."""

from __future__ import annotations

import json
from typing import Any

import pytest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.image.vulnerability_exceptions import ExceptedFindingsFailure
from iltero_schemas.vectors import kept_files_of

from iltero.assurance.evaluation.opa_binary import resolve_opa
from iltero.assurance.image.deploy.run import common
from iltero.core.exit_codes import ExitCode
from tests.smoke.conftest import OVERRIDE, requires_opa
from tests.unit.cloud.conftest import served_exceptions_for
from tests.unit.commands.image.conftest import deployment as deployment  # the fixture
from tests.unit.commands.image.test_image_deploy_tracked import (
    ACCEPTED_BUILD,
    ALL_STAGES,
    DEPLOY_DESCRIPTOR,
    Deployment,
    deployment_terms,
)
from tests.unit.commands.image.test_image_deploy_tracked_scans import LONG_AFTER, ScannedBuild, problems_of

pytestmark = requires_opa

# Grype found one vulnerability of high severity in this sample's image: CVE-2026-100290.
SAMPLE = "tracked_run_deploy_accepted_by_its_digest_with_an_excepted_finding"
CHECK = "ILT.IMAGE.CHANGE.VULNERABILITIES.NO_CRITICAL_OR_HIGH_AT_DEPLOY"


@pytest.fixture
def scanned(deployment: Deployment) -> ScannedBuild:
    if OVERRIDE:  # the root fixtures clear it; the command reads it as a setting
        deployment.monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    deployment.monkeypatch.setattr(common, "resolve_opa", resolve_opa)
    return ScannedBuild(deployment, SAMPLE)


def _status(scanned: ScannedBuild) -> str:
    kept = scanned.deployment.tmp_path / "out" / "units" / "root" / "pre_deploy" / "events.json"
    (event,) = [each for each in json.loads(kept.read_bytes())["events"] if each["assertion"]["id"] == CHECK]
    status: str = event["evaluation"]["status"]
    return status


def _exception() -> dict[str, Any]:
    """The sample's exception for the finding, by its CVE id, about builds of the accepted build's repository."""
    kept = kept_files_of(f"image/{SAMPLE}")["units/root/pre_deploy/served-exceptions.json"]
    exception: dict[str, Any] = json.loads(kept)["spec"]["exceptions"][0]
    (assertion,) = [each for each in DEPLOY_DESCRIPTOR.assertions if each.id == CHECK]
    exception["scope"]["assertion"] = {"id": assertion.id, "version": assertion.version, "digest": assertion.digest}
    exception["scope"]["images"] = {"kind": "builds", "source_repository": ACCEPTED_BUILD["repository"]}
    return exception


def _excepted(scanned: ScannedBuild) -> None:
    """The server serves the exception for the finding."""
    deployment = scanned.deployment
    terms = deployment_terms(deployment.commit, ALL_STAGES) | {"stage": "pre_deploy"}
    deployment.token_changes = {"served_exceptions": served_exceptions_for(terms, _exception())}


def _covered(scanned: ScannedBuild) -> list[str]:
    """The ids of the findings the record says an exception covers."""
    used = scanned.deployment.record().stages[Stage.PRE_DEPLOY].served_exceptions
    assert used is not None
    return [
        each.finding.vulnerability_id
        for failure in used.excepted_failures
        if isinstance(failure, ExceptedFindingsFailure)
        for each in failure.excepted_findings
    ]


def test_a_high_finding_of_the_accepted_builds_scans_fails_the_deployment(scanned: ScannedBuild) -> None:
    # Other checks of the stage are undecided here, and the code for that outranks the one for a failure.
    code, output = scanned.pre_deploy()
    assert (code, _status(scanned)) == (ExitCode.INDETERMINATE, "fail"), output
    assert _covered(scanned) == [] and problems_of(scanned) == ()


def test_an_exception_for_the_cve_id_covers_the_finding(scanned: ScannedBuild) -> None:
    _excepted(scanned)
    scanned.pre_deploy()
    assert _status(scanned) == "fail"
    assert _covered(scanned) == ["CVE-2026-100290"] and problems_of(scanned) == ()


def test_no_exception_covers_a_finding_of_a_database_that_is_too_old(scanned: ScannedBuild) -> None:
    _excepted(scanned)
    scanned.deployment.reply_changes["issued_at"] = LONG_AFTER
    code, output = scanned.pre_deploy()
    assert (code, _status(scanned)) == (ExitCode.INDETERMINATE, "fail"), output
    assert _covered(scanned) == [] and problems_of(scanned) == ()


def test_a_check_is_undecided_while_the_environment_requires_a_scanner_the_build_did_not_run(
    scanned: ScannedBuild,
) -> None:
    """The build's one scan is Trivy's, which found nothing, and the environment requires Grype too."""
    scanned.scans.remove(scanned.grype)
    scanned.settings["scanner_requirements"] = [{"any_of": ["grype"]}, {"any_of": ["trivy"]}]
    scanned.pre_deploy()
    assert _status(scanned) == "unknown" and problems_of(scanned) == ()
