"""The drift check of an untagged AWS resource, on real readings taken after a real apply.

Terraform's AWS provider lists a new resource without tags as updated, although nobody changed it. The record names
such a resource apart from the resources that drifted.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.size_limits import MAX_RESOURCES
from iltero_schemas.models.iac.drift_check import MAX_MINIMUM_INTERVAL_SECONDS, DriftCheck, DriftedResource

from iltero import cli
from iltero.assurance.car.report.model import Paragraph, Table
from iltero.assurance.car.report.text import MAX_CHANGES
from iltero.assurance.iac.car.drift import UNSEEN, drift_line
from iltero.assurance.iac.car.report import IacReport, drift_blocks
from iltero.assurance.iac.run import plan_stage, post_deploy_stage, post_verify_stage
from iltero.core.console import sanitize_console_text
from iltero.core.exit_codes import ExitCode
from tests.conftest import TERRAFORM_FIXTURES, git_project

READINGS = TERRAFORM_FIXTURES / "refresh-tags"
_ADDRESS = "aws_iam_policy.p"
# The fixture apply ran from 19:56:18 to 19:56:24.70 (UTC). The last reading is dated 19:59:38.
_BEFORE_THE_APPLY = "2026-12-28T19:56:17.000Z"
_AFTER_THE_APPLY = "2026-12-28T19:56:24.700Z"
_AFTER_THE_READINGS = "2026-12-28T20:05:00.000Z"
UNTAGGED = ("untagged.refresh-1.json", "untagged.refresh-2.json")
TAGGED = ("tagged-by-hand.refresh-1.json", "tagged-by-hand.refresh-2.json")
ReadBack = Callable[[Path, Path], CAR]


@pytest.fixture
def read_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> ReadBack:
    """Record the fixture apply, then the post-verify stage for two readings. Return the record."""
    monkeypatch.chdir(git_project(tmp_path / "project", "ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED"))
    for module, moment in (
        (plan_stage, _BEFORE_THE_APPLY),
        (post_deploy_stage, _AFTER_THE_APPLY),
        (post_verify_stage, _AFTER_THE_READINGS),
    ):
        monkeypatch.setattr(module, "resolve_opa", lambda override: None)
        monkeypatch.setattr(module, "now_rfc3339_milliseconds", lambda moment=moment: moment)

    def check(*argv: str) -> None:
        start = ["iltero", "--scratch-dir", str(tmp_path / "state"), "iac", "check", "--out", str(tmp_path / "out")]
        monkeypatch.setattr(sys, "argv", [*start, "--stage", *argv])
        code = cli._run()
        captured = capsys.readouterr()
        assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP), captured.out + captured.err

    def run(first: Path, second: Path) -> CAR:
        plan = ("--plan", str(READINGS / "plan.json"))
        check("plan", *plan)
        applied = ("--apply-log", str(READINGS / "apply.ndjson"), "--state", str(READINGS / "state.json"))
        check("post_deploy", *plan, *applied)
        check("post_verify", "--refresh-plan", str(first), "--refresh-plan", str(second))
        return CAR.model_validate_json((tmp_path / "out" / "units" / "root" / "car.json").read_bytes())

    return run


def _later(tmp_path: Path, name: str) -> Path:
    """The reading ``name``, dated after every fixture reading."""
    document = json.loads((READINGS / name).read_bytes())
    document["timestamp"] = "2026-12-28T20:01:00Z"
    path = tmp_path / f"later-{name}"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _no_drift(tmp_path: Path, name: str, *, timestamp: str) -> Path:
    """The reading ``name`` with nothing listed as different."""
    document = json.loads((READINGS / name).read_bytes())
    document.update(resource_drift=[], timestamp=timestamp)
    path = tmp_path / f"quiet-{name}"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _drift_check(car: CAR) -> DriftCheck:
    check = car.change.drift_check
    assert isinstance(check, DriftCheck)
    return check


def _listed(check: DriftCheck) -> tuple[list[str], list[str], list[str]]:
    """The addresses that drifted, that differed in the first reading only, and that differ only by empty tags."""
    return (
        [each.address for each in check.differences],
        [each.address for each in check.first_reading_only_differences],
        check.empty_tags_only_differences,
    )


def test_an_untagged_resource_nobody_changed_has_not_drifted_and_is_listed_apart(read_back: ReadBack) -> None:
    car = read_back(*(READINGS / name for name in UNTAGGED))
    check = _drift_check(car)
    assert _listed(check) == ([], [], [_ADDRESS])
    assert check.differences_count == 0
    line = drift_line(car)
    assert (
        "The latest found none changed or deleted of the 1 resource the deployment left. For 1 resource, the last "
        in line
    )
    assert "difference was only empty tags, which is not counted. " in line and "no difference" not in line


def test_a_tag_added_outside_terraform_has_drifted(read_back: ReadBack) -> None:
    car = read_back(*(READINGS / name for name in TAGGED))
    assert _listed(_drift_check(car)) == ([_ADDRESS], [], [])
    assert "The latest found 1 changed or deleted of the 1 resource" in drift_line(car)
    assert "empty tags" not in drift_line(car)


def test_a_change_the_latest_reading_finds_is_listed_as_drift_only(read_back: ReadBack) -> None:
    check = _drift_check(read_back(READINGS / UNTAGGED[0], READINGS / TAGGED[1]))
    assert _listed(check) == ([_ADDRESS], [], [])


def test_a_change_gone_by_the_latest_reading_is_in_both_other_lists(read_back: ReadBack, tmp_path: Path) -> None:
    car = read_back(READINGS / TAGGED[0], _later(tmp_path, UNTAGGED[1]))
    assert _listed(_drift_check(car)) == ([], [_ADDRESS], [_ADDRESS])
    line = drift_line(car)
    assert "none changed or deleted of the 1 resource the deployment left. The first reading alone found 1 " in line
    assert "changed or deleted. For 1 resource, the last difference was only empty tags, which is not counted. " in line


def test_a_resource_deleted_after_a_reading_with_empty_tags_is_listed_as_deleted_only(
    read_back: ReadBack, tmp_path: Path
) -> None:
    document = json.loads((READINGS / TAGGED[1]).read_bytes())
    document["resource_drift"][0]["change"].update(actions=["delete"], after=None)
    document["prior_state"].pop("values")
    gone = tmp_path / "gone.json"
    gone.write_text(json.dumps(document), encoding="utf-8")
    check = _drift_check(read_back(READINGS / UNTAGGED[0], gone))
    assert _listed(check) == ([_ADDRESS], [], []) and check.differences[0].difference == "deleted"


def test_empty_tags_only_the_first_reading_shows_are_listed(read_back: ReadBack, tmp_path: Path) -> None:
    quiet = _no_drift(tmp_path, UNTAGGED[1], timestamp="2026-12-28T19:57:48Z")
    assert _listed(_drift_check(read_back(READINGS / UNTAGGED[0], quiet))) == ([], [], [_ADDRESS])


def test_the_change_report_lists_every_resource_that_differed_and_how(read_back: ReadBack, tmp_path: Path) -> None:
    car = read_back(READINGS / TAGGED[0], _later(tmp_path, UNTAGGED[1]))
    blocks = IacReport().deployment_blocks(car)
    said = " ".join(block.text for block in blocks if isinstance(block, Paragraph))
    assert "the latest reading found no resource changed or deleted among the 1 resource they read" in said
    assert "The first reading alone found 1 changed and 0 deleted. The record does not say why." in said
    assert "the pipeline says the last difference found was only that tags that were not set read as empty" in said
    assert f"{UNSEEN}." in said
    tables = {block.header: block.rows for block in blocks if isinstance(block, Table)}
    del tables[("Address", "Action", "Outcome")]
    assert tables == {
        ("Drift check: changed in the first reading only",): ((_ADDRESS,),),
        ("Drift check: differed only by empty tags",): ((_ADDRESS,),),
    }


def test_the_change_report_counts_the_resources_it_does_not_list(read_back: ReadBack) -> None:
    car = read_back(*(READINGS / name for name in UNTAGGED))
    many = [f"aws_iam_policy.p{number:03}" for number in range(MAX_CHANGES + 1)]
    check = _drift_check(car).model_copy(update={"empty_tags_only_differences": many})
    change = car.change.model_copy(update={"drift_check": check})
    blocks = drift_blocks(car.model_copy(update={"change": change}))
    (table,) = [block for block in blocks if isinstance(block, Table)]
    assert len(table.rows) == MAX_CHANGES
    assert blocks[-1] == Paragraph("1 more resource is in the record.")


@pytest.mark.parametrize("drifted", [0, MAX_RESOURCES])
def test_record_verify_prints_the_longest_drift_line_whole(read_back: ReadBack, drifted: int) -> None:
    car = read_back(*(READINGS / name for name in UNTAGGED))
    gone = DriftedResource.model_construct(address="a", difference="deleted")
    longest = _drift_check(car).model_copy(
        update={
            "first_reading_at": "2026-12-28T19:56:34.123456789Z",
            "second_reading_at": "2026-12-29T19:57:48.123456789Z",
            "minimum_interval_seconds": MAX_MINIMUM_INTERVAL_SECONDS,
            "resources_read": MAX_RESOURCES,
            "differences": [gone] * drifted,
            "differences_count": drifted,
            "first_reading_only_differences": [gone] * MAX_RESOURCES,
            "empty_tags_only_differences": ["a"] * MAX_RESOURCES,
        }
    )
    line = drift_line(car.model_copy(update={"change": car.change.model_copy(update={"drift_check": longest})}))
    assert sanitize_console_text(line) == line and line.endswith(f"{UNSEEN}.")
