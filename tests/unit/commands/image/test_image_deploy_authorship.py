"""The pre-deploy stage in a run the server opened: whether an approver is an author of the change."""

from __future__ import annotations

from typing import Any

from iltero.core.exit_codes import ExitCode
from tests.unit.cloud.conftest import RUN_ID, served_approval
from tests.unit.commands.image.test_image_deploy_tracked import Deployment


def _refused(deployment: Deployment, approval: dict[str, Any]) -> str:
    """Serve ``approval``, and return the stage's output once it stops with exit 4 and writes no record."""
    deployment.reply_changes = {"approvals": [approval]}
    code, output = deployment.pre_deploy()
    assert code == ExitCode.EVALUATOR_ERROR, output
    assert not (deployment.tmp_path / "out" / "units" / "root" / "car.json").exists()
    return " ".join(output.split())


def test_an_approval_by_an_author_stops_the_stage_with_4_when_the_run_s_settings_do_not_count_one(
    deployment: Deployment,
) -> None:
    approval = served_approval(
        {"kind": "run", "id": RUN_ID}, authorship="author_permitted_by_policy", policy_version="7"
    )
    assert "do not count an approval by an author" in _refused(deployment, approval)


def test_an_approval_that_says_its_approver_is_not_an_author_beside_an_unknown_commit_review_stops_the_stage_with_4(
    deployment: Deployment,
) -> None:
    approval = served_approval({"kind": "run", "id": RUN_ID}, authorship="not_an_author")
    assert "so the server did not read every author" in _refused(deployment, approval)
