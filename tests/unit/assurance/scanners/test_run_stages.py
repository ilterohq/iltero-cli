"""The registry of the stages where the CLI runs pinned scanners itself."""

from __future__ import annotations

import pytest
from iltero_schemas.change_types import ACTIVITIES, EXTERNAL_IMAGE_SCAN, IAC_CHANGE, IMAGE_BUILD
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.change_type import IMAGE_RELEASE_TYPE

from iltero.assurance.scanners import install_plan, run_stages
from iltero.assurance.scanners.pinned import PINNED_SCANNERS
from iltero.assurance.scanners.run_stages import (
    PINNED_SCANNER_STAGES,
    install_command_for,
    runs_pinned_scanners,
)
from iltero.core.exceptions import UsageError


@pytest.mark.parametrize("name", sorted(PINNED_SCANNER_STAGES))
def test_every_entry_names_a_real_activity_and_stage_and_pinned_scanners(name: str) -> None:
    assert name in ACTIVITIES
    activity = ACTIVITIES[name]
    assert PINNED_SCANNER_STAGES[name] <= set(activity.stages)
    assert activity.scanner_tools & PINNED_SCANNERS.keys() == activity.scanner_tools


def test_an_iac_plan_and_an_image_build_are_the_only_stages_that_run_pinned_scanners() -> None:
    assert {name: set(stages) for name, stages in PINNED_SCANNER_STAGES.items()} == {
        IAC_CHANGE.name: {"plan"},
        IMAGE_BUILD.name: {"plan"},
    }
    assert install_plan.scanners_at(IMAGE_RELEASE_TYPE, Stage.PLAN) == ("grype", "trivy")
    assert install_plan.scanners_to_install(IAC_CHANGE, IAC_CHANGE.stages[0]) == ("checkov", "trivy")
    assert not any(runs_pinned_scanners(IAC_CHANGE, stage) for stage in IAC_CHANGE.stages[1:])
    assert install_plan.scanners_to_install(IAC_CHANGE, IAC_CHANGE.stages[1]) == ()


def test_a_stage_two_activities_share_installs_the_scanners_of_both(monkeypatch: pytest.MonkeyPatch) -> None:
    """A later entry for an activity at the plan stage of the same change type adds its scanners."""
    patched = {
        **PINNED_SCANNER_STAGES,
        EXTERNAL_IMAGE_SCAN.name: frozenset({Stage.PLAN}),
        IMAGE_BUILD.name: frozenset(),
    }
    monkeypatch.setattr(run_stages, "PINNED_SCANNER_STAGES", patched)
    assert install_plan.scanners_at(IMAGE_RELEASE_TYPE, Stage.PLAN) == ("grype", "trivy")


def test_a_stage_no_activity_of_the_change_type_has_is_a_usage_error() -> None:
    with pytest.raises(UsageError, match="A change of type image has no runtime stage"):
        install_plan.scanners_at(IMAGE_RELEASE_TYPE, Stage.RUNTIME)


def test_the_hint_for_a_scanner_only_the_iac_plan_runs_names_the_full_command() -> None:
    assert install_command_for("checkov") == "iltero scanners install --change-type iac --stage plan"


def test_the_hint_for_a_scanner_of_two_change_types_leaves_the_change_type_to_choose() -> None:
    assert install_command_for("trivy") == "iltero scanners install --change-type <iac|image> --stage plan"


def test_the_hint_for_an_image_scanner_names_the_image_plan() -> None:
    assert install_command_for("grype") == "iltero scanners install --change-type image --stage plan"


def test_the_hint_for_a_scanner_no_stage_runs_leaves_the_options_as_placeholders() -> None:
    assert install_command_for("prowler") == "iltero scanners install --change-type <iac|image> --stage <stage>"
