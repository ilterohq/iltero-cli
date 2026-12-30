"""Which rules a stage will evaluate, when a run is given both kinds."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from iltero_schemas.assertions import (
    APPLIED_PLAN_MATCHES,
    APPLIED_PLAN_MATCHES_ID,
    BUILT_FROM_RUN_COMMIT_ID,
)
from iltero_schemas.change_types import IAC_CHANGE, IAC_RUNTIME_CHECK, IMAGE_BUILD, IMAGE_DEPLOY
from iltero_schemas.change_types.common.activity import Activity
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.assertion_id import ASSERTION_ID_MAX_LENGTH, ILTERO_ID_PREFIX
from iltero_schemas.models.common.excluded_from_stage import ExcludedFromStage
from iltero_schemas.models.common.fields import OUTSIDE_THE_ACTIVITY

from iltero.assurance.evaluation.custom_policy import MANIFEST_FILE
from iltero.assurance.run.rules import _name_left_out, load_rules
from iltero.core.exceptions import InvalidInputError, UsageError
from tests.conftest import FIXTURES, STARTER_FILES, own, own_copy, shipped_file
from tests.unit.assurance.evaluation.test_custom_policy import _reads

ACME = FIXTURES / "rego" / "acme"
SHIPPED_ENCRYPTED = "ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED"
ENCRYPTED = own(SHIPPED_ENCRYPTED)
POLICY_ID = "ACME.IAC.RESOURCE.AWS.S3.BUCKET_NAMED_FOR_ITS_TEAM"
# A shipped assertion about an image build; the contract package names no constant for it.
AT_LEAST_ONE_RAN_ID = "ILT.IMAGE.ARTIFACT.TESTS.AT_LEAST_ONE_RAN"


@pytest.fixture
def rules_dir(tmp_path: Path) -> Path:
    directory = tmp_path / "assertions"
    directory.mkdir()
    (directory / f"{ENCRYPTED}.yaml").write_bytes(own_copy(SHIPPED_ENCRYPTED))
    return directory


def _claiming(tmp_path: Path, assertion_id: str) -> Path:
    """A policy source that claims ``assertion_id``, built from the real one."""
    directory = tmp_path / "claiming"
    directory.mkdir()
    manifest = (ACME / MANIFEST_FILE).read_text(encoding="utf-8").replace(POLICY_ID, assertion_id)
    (directory / MANIFEST_FILE).write_text(manifest, encoding="utf-8")
    policy = (ACME / "bucket_naming.rego").read_text(encoding="utf-8").replace(POLICY_ID, assertion_id)
    (directory / "bucket_naming.rego").write_text(policy, encoding="utf-8")
    return directory


def test_both_kinds_of_rule_end_up_in_one_set(rules_dir: Path) -> None:
    compiled = load_rules([rules_dir], [ACME], activity=IAC_CHANGE, stage=Stage.PLAN, read=_reads).compiled
    assert sorted(rule.id for rule in compiled.assertions) == [ENCRYPTED, POLICY_ID]
    sources = {rule.id: rule.assertion_source for rule in compiled.assertions}
    assert sources == {POLICY_ID: "custom_rego", ENCRYPTED: "local"}


def test_a_run_may_be_given_no_policy_at_all(rules_dir: Path) -> None:
    compiled = load_rules([rules_dir], [], activity=IAC_CHANGE, stage=Stage.PLAN, read=_reads).compiled
    assert [rule.id for rule in compiled.assertions] == [ENCRYPTED]


def test_a_rule_written_twice_is_a_usage_error(rules_dir: Path, tmp_path: Path) -> None:
    """A record says one thing per check; two rules for one id is two answers with nothing to choose between."""
    with pytest.raises(UsageError, match=f"An assertion and a hand-written policy both use {ENCRYPTED}"):
        load_rules([rules_dir], [_claiming(tmp_path, ENCRYPTED)], activity=IAC_CHANGE, stage=Stage.PLAN, read=_reads)


def test_two_policy_sources_claiming_one_assertion_is_a_usage_error(rules_dir: Path, tmp_path: Path) -> None:
    other = _claiming(tmp_path, POLICY_ID)
    with pytest.raises(UsageError, match="More than one hand-written policy decides "):
        load_rules([rules_dir], [ACME, other], activity=IAC_CHANGE, stage=Stage.PLAN, read=_reads)


def test_only_the_rules_of_this_stage_are_gathered(rules_dir: Path) -> None:
    """A policy for another stage is read and set aside, not an error. The stage's built-in checks are always there."""
    compiled = load_rules([rules_dir], [ACME], activity=IAC_CHANGE, stage=Stage.PRE_DEPLOY, read=_reads).compiled
    assert {rule.id for rule in compiled.assertions} == IAC_CHANGE.always_evaluated[Stage.PRE_DEPLOY]


def test_the_same_source_named_twice_is_one_source(rules_dir: Path) -> None:
    """Naming a directory twice is not two sources claiming the same assertion."""
    compiled = load_rules([rules_dir], [ACME, ACME], activity=IAC_CHANGE, stage=Stage.PLAN, read=_reads).compiled
    assert sorted(rule.id for rule in compiled.assertions) == [ENCRYPTED, POLICY_ID]


def test_asking_for_policy_without_an_evaluator_is_a_usage_error(rules_dir: Path) -> None:
    """Reading a policy is the evaluator's answer; a build without one says so rather than skipping the rule."""
    with pytest.raises(UsageError, match="requires the policy evaluator to read hand-written policy"):
        load_rules([rules_dir], [ACME], activity=IAC_CHANGE, stage=Stage.PLAN, read=None)


def test_a_run_without_policy_needs_no_evaluator_to_gather_its_rules(rules_dir: Path) -> None:
    assert [
        rule.id
        for rule in load_rules([rules_dir], [], activity=IAC_CHANGE, stage=Stage.PLAN, read=None).compiled.assertions
    ] == [ENCRYPTED]


def _project(tmp_path: Path, binding: bytes | None) -> Path:
    """A project's assertion directory: one plan-stage assertion, and a copy of the binding check when given."""
    directory = tmp_path / "assertions"
    directory.mkdir()
    (directory / f"{own('ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC')}.yaml").write_bytes(
        own_copy("ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC")
    )
    if binding is not None:
        (directory / f"{APPLIED_PLAN_MATCHES_ID}.yaml").write_bytes(binding)
    return directory


def test_the_binding_check_is_added_to_a_project_without_it(tmp_path: Path) -> None:
    compiled = load_rules(
        [_project(tmp_path, None)], [], activity=IAC_CHANGE, stage=Stage.POST_DEPLOY, read=None
    ).compiled
    (built_in,) = compiled.assertions
    assert built_in.id == APPLIED_PLAN_MATCHES_ID
    # Recorded under where it lives in the contract package, never under this machine's install path.
    assert built_in.as_dict()["source_file"] == f"iltero_schemas/assertions/{APPLIED_PLAN_MATCHES_ID}.yaml"


def test_an_unchanged_copy_of_the_binding_check_is_the_check_itself(tmp_path: Path) -> None:
    project = _project(tmp_path, APPLIED_PLAN_MATCHES.read_bytes())
    compiled = load_rules([project], [], activity=IAC_CHANGE, stage=Stage.POST_DEPLOY, read=None).compiled
    assert [assertion.id for assertion in compiled.assertions] == [APPLIED_PLAN_MATCHES_ID]


@pytest.mark.parametrize("stage", [Stage.POST_DEPLOY, Stage.PLAN], ids=["post-deploy", "plan"])
def test_a_changed_copy_of_the_binding_check_is_refused_at_every_stage(tmp_path: Path, stage: Stage) -> None:
    changed = APPLIED_PLAN_MATCHES.read_bytes().replace(b"title:", b"title: Changed -", 1)
    project = _project(tmp_path, changed)
    with pytest.raises(InvalidInputError, match="is built in and cannot be changed"):
        load_rules([project], [], activity=IAC_CHANGE, stage=stage, read=None)


def test_a_project_rule_may_not_use_the_shipped_prefix(tmp_path: Path) -> None:
    """``ILT.`` names the assertions Iltero ships; a project's own copy under that id is refused before evaluation."""
    directory = tmp_path / "assertions"
    directory.mkdir()
    (directory / "copy.yaml").write_bytes((shipped_file(f"{SHIPPED_ENCRYPTED}.yaml")).read_bytes())
    with pytest.raises(InvalidInputError, match="Only the assertions that Iltero ships may use it"):
        load_rules([directory], [], activity=IAC_CHANGE, stage=Stage.PLAN, read=None)


def test_a_shipped_starter_read_where_it_is_shipped_keeps_its_id() -> None:
    shipped = shipped_file(f"{SHIPPED_ENCRYPTED}.yaml")
    compiled = load_rules([shipped], [], activity=IAC_CHANGE, stage=Stage.PLAN, read=None).compiled
    assert [rule.id for rule in compiled.assertions] == [SHIPPED_ENCRYPTED]


def test_hand_written_policy_may_not_use_the_shipped_prefix(tmp_path: Path) -> None:
    claiming = _claiming(tmp_path, "ILT.IAC.RESOURCE.AWS.S3.BUCKET_NAMED_FOR_ITS_TEAM")
    # The message names the file by its path, with the user's name in a home folder masked, so only its end is matched.
    refusal = f"{re.escape(MANIFEST_FILE)}: .*: a project's own id has a namespace of its own, not ILT"
    with pytest.raises(InvalidInputError, match=refusal) as caught:
        load_rules([], [claiming], activity=IAC_CHANGE, stage=Stage.PLAN, read=_reads)
    assert "assertions.include_starter_assertions" not in caught.value.message


def test_a_shipped_starter_and_a_project_copy_of_it_are_two_rules(rules_dir: Path) -> None:
    """The copy has the project's own id, so it is the project's rule, not a second answer for the shipped one."""
    shipped = shipped_file(f"{SHIPPED_ENCRYPTED}.yaml")
    compiled = load_rules([rules_dir, shipped], [], activity=IAC_CHANGE, stage=Stage.PLAN, read=None).compiled
    assert sorted(rule.id for rule in compiled.assertions) == [ENCRYPTED, SHIPPED_ENCRYPTED]


def test_an_iac_change_leaves_out_the_assertions_about_another_change_type() -> None:
    """The shipped image assertions are evaluated by image builds, never by an IaC change."""
    rules = load_rules(STARTER_FILES, [], activity=IAC_CHANGE, stage=Stage.PLAN, read=None)
    ids = [assertion.id for assertion in rules.compiled.assertions]
    assert ids and not [assertion_id for assertion_id in ids if assertion_id.startswith("ILT.IMAGE.")]


def test_an_image_build_evaluates_the_check_of_its_commit_at_its_plan_stage() -> None:
    compiled = load_rules([], [], activity=IMAGE_BUILD, stage=Stage.PLAN, read=None).compiled
    assert [assertion.id for assertion in compiled.assertions] == [BUILT_FROM_RUN_COMMIT_ID]


# A hand-written policy about a built artifact in any change, which only an image build has an input for.
ARTIFACT_POLICY_ID = "ACME.COMMON.ARTIFACT.CHECKS.BUCKET_NAMED_FOR_ITS_TEAM"


def _artifact_policy(tmp_path: Path) -> Path:
    """The real policy source, retargeted at a built artifact under an id that says so."""
    directory = tmp_path / "artifact-policy"
    directory.mkdir()
    manifest = (ACME / MANIFEST_FILE).read_text(encoding="utf-8").replace(POLICY_ID, ARTIFACT_POLICY_ID)
    start, end = manifest.index("      target:\n"), manifest.index("      file:")
    artifact = "      target:\n        kind: artifact\n"
    (directory / MANIFEST_FILE).write_text(manifest[:start] + artifact + manifest[end:])
    policy = (ACME / "bucket_naming.rego").read_text(encoding="utf-8").replace(POLICY_ID, ARTIFACT_POLICY_ID)
    (directory / "bucket_naming.rego").write_text(policy, encoding="utf-8")
    return directory


def test_a_policy_with_no_input_in_this_activity_is_left_out_and_named(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    policy = _artifact_policy(tmp_path)
    left_out = load_rules([], [policy], activity=IAC_CHANGE, stage=Stage.PLAN, read=_reads)
    assert left_out.compiled.assertions == () and Stage.PLAN not in left_out.stages_with_rules
    assert ARTIFACT_POLICY_ID in capsys.readouterr().err
    kept = load_rules([], [policy], activity=IMAGE_BUILD, stage=Stage.PLAN, read=_reads)
    assert ARTIFACT_POLICY_ID in [rule.id for rule in kept.compiled.assertions]


def test_an_assertion_about_any_change_with_no_input_in_this_activity_is_left_out_and_named(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """An assertion about any change may target a built artifact; an IaC change has no input for it."""
    directory = tmp_path / "assertions"
    directory.mkdir()
    common_id = "ACME.COMMON.ARTIFACT.CHECKS.TESTS_RAN"
    text = (
        own_copy(AT_LEAST_ONE_RAN_ID)
        .replace(b"change_type: image_release", b"change_type: null")
        .replace(own(AT_LEAST_ONE_RAN_ID).encode(), common_id.encode())
    )
    (directory / f"{common_id}.yaml").write_bytes(text)
    rules = load_rules([directory], [], activity=IAC_CHANGE, stage=Stage.PLAN, read=None)
    assert rules.compiled.assertions == ()
    assert common_id in capsys.readouterr().err


# A hand-written policy about the change of an IaC run. An image deployment also checks a change at pre-deploy.
CHANGE_POLICY_ID = "ACME.IAC.CHANGE.SOURCE.BUCKET_NAMED_FOR_ITS_TEAM"


def _change_policy(tmp_path: Path) -> Path:
    """The real policy source, moved to the pre-deploy stage and retargeted at the change, under an IaC id."""
    directory = tmp_path / "change-policy"
    directory.mkdir()
    manifest = (ACME / MANIFEST_FILE).read_text(encoding="utf-8").replace(POLICY_ID, CHANGE_POLICY_ID)
    start, end = manifest.index("      stage: plan\n"), manifest.index("      file:")
    change = "      stage: pre_deploy\n      target:\n        kind: change\n"
    (directory / MANIFEST_FILE).write_text(manifest[:start] + change + manifest[end:])
    policy = (ACME / "bucket_naming.rego").read_text(encoding="utf-8").replace(POLICY_ID, CHANGE_POLICY_ID)
    (directory / "bucket_naming.rego").write_text(policy, encoding="utf-8")
    return directory


def test_the_stages_with_project_rules_count_hand_written_policies_and_not_the_shipped_assertions(
    tmp_path: Path,
) -> None:
    shipped = load_rules(STARTER_FILES, [], activity=IAC_CHANGE, stage=Stage.PLAN, read=None)
    assert Stage.PRE_DEPLOY in shipped.stages_with_rules
    assert shipped.stages_with_project_rules == frozenset()
    written = load_rules([], [_change_policy(tmp_path)], activity=IAC_CHANGE, stage=Stage.PLAN, read=_reads)
    assert Stage.PRE_DEPLOY in written.stages_with_project_rules


def test_a_policy_about_another_change_type_is_left_out_without_a_word(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A policy names its change type in its id, so an image deployment does not run a policy about an IaC change."""
    policy = _change_policy(tmp_path)
    left_out = load_rules([], [policy], activity=IMAGE_DEPLOY, stage=Stage.PRE_DEPLOY, read=_reads)
    assert CHANGE_POLICY_ID not in [rule.id for rule in left_out.compiled.assertions]
    assert CHANGE_POLICY_ID not in capsys.readouterr().err
    kept = load_rules([], [policy], activity=IAC_CHANGE, stage=Stage.PRE_DEPLOY, read=_reads)
    assert CHANGE_POLICY_ID in [rule.id for rule in kept.compiled.assertions]


def test_an_iac_run_that_loads_an_image_starter_lists_it_as_left_out_and_evaluates_nothing_of_it(
    rules_dir: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (rules_dir / "tests_ran.yaml").write_bytes(own_copy(AT_LEAST_ONE_RAN_ID))
    compiled = load_rules([rules_dir], [], activity=IAC_CHANGE, stage=Stage.PLAN, read=_reads).compiled
    assert [(each.id, each.reason) for each in compiled.excluded_assertions] == [
        (own(AT_LEAST_ONE_RAN_ID), "outside_the_activity")
    ]
    assert [rule.id for rule in compiled.assertions] == [ENCRYPTED]
    assert own(AT_LEAST_ONE_RAN_ID) in capsys.readouterr().err


@pytest.mark.parametrize("activity", [IAC_CHANGE, IMAGE_BUILD])
def test_shipped_assertions_left_out_are_counted_and_the_projects_own_are_named(
    tmp_path: Path, activity: Activity, capsys: pytest.CaptureFixture[str]
) -> None:
    copied = AT_LEAST_ONE_RAN_ID if activity is IAC_CHANGE else SHIPPED_ENCRYPTED
    project_file = tmp_path / "own.yaml"
    project_file.write_bytes(own_copy(copied))
    compiled = load_rules([project_file, *STARTER_FILES], [], activity=activity, stage=Stage.PLAN, read=_reads).compiled
    listed = [each.id for each in compiled.excluded_assertions]
    shipped = [assertion_id for assertion_id in listed if assertion_id.startswith(ILTERO_ID_PREFIX)]
    notes = " ".join(capsys.readouterr().err.split())
    assert [assertion_id for assertion_id in listed if assertion_id not in shipped] == [own(copied)]
    assert (
        f"This run does not evaluate {len(shipped)} assertions that Iltero ships. "
        "Each one is about another kind of change, or requires an input that this run does not have."
    ) in notes
    assert ILTERO_ID_PREFIX not in notes
    assert f"This run does not evaluate {own(copied)}. The run has no input" in notes


def test_a_long_list_of_left_out_assertions_is_shortened_so_the_note_still_gives_the_reason(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    images = [path.stem for path in STARTER_FILES if path.stem.startswith("ILT.IMAGE.")]
    built_in = {BUILT_FROM_RUN_COMMIT_ID, "ILT.IMAGE.DEPLOYMENT.DRIFT.RUNNING_IMAGE_MATCHES"}
    for assertion_id in sorted(set(images) - built_in):
        (tmp_path / f"{own(assertion_id)}.yaml").write_bytes(own_copy(assertion_id))
    compiled = load_rules([tmp_path], [], activity=IAC_CHANGE, stage=Stage.PLAN, read=_reads).compiled
    listed = [each.id for each in compiled.excluded_assertions]
    notes = " ".join(capsys.readouterr().err.split())
    assert len(listed) > 4
    assert f"does not evaluate {', '.join(listed[:4])} and {len(listed) - 4} more. The run has no" in notes
    assert notes.endswith("or they are about another kind of change.")


def test_the_named_part_of_the_note_fits_the_console_with_the_longest_ids(
    capsys: pytest.CaptureFixture[str],
) -> None:
    longest = ExcludedFromStage(
        id="ACME.IMAGE.CHANGE.SOURCE.".ljust(ASSERTION_ID_MAX_LENGTH, "A"),
        version="1.0.0",
        digest=f"sha256:{'0' * 64}",
        reason=OUTSIDE_THE_ACTIVITY,
    )
    excluded = [longest.model_copy(update={"id": f"{longest.id[:-2]}{number}"}) for number in range(10, 60)]
    _name_left_out(IAC_RUNTIME_CHECK, excluded, [], [])
    notes = " ".join(capsys.readouterr().err.split())
    assert "and 46 more. The run has no input" in notes and notes.endswith("about another kind of change.")


def test_a_run_that_leaves_out_only_shipped_assertions_prints_only_their_number(
    capsys: pytest.CaptureFixture[str],
) -> None:
    shipped = shipped_file(f"{AT_LEAST_ONE_RAN_ID}.yaml")
    load_rules([shipped], [], activity=IMAGE_DEPLOY, stage=Stage.PRE_DEPLOY, read=_reads)
    notes = " ".join(capsys.readouterr().err.split())
    assert "This run does not evaluate 1 assertion that Iltero ships." in notes
    assert notes.count("does not evaluate") == 1


def test_an_assertion_the_activity_evaluates_at_another_stage_is_not_listed_as_left_out(rules_dir: Path) -> None:
    approval = "ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED"
    (rules_dir / "approval.yaml").write_bytes(own_copy(approval))
    at_plan = load_rules([rules_dir], [], activity=IAC_CHANGE, stage=Stage.PLAN, read=_reads).compiled
    at_pre_deploy = load_rules([rules_dir], [], activity=IAC_CHANGE, stage=Stage.PRE_DEPLOY, read=_reads).compiled
    assert own(approval) not in {rule.id for rule in at_plan.assertions} and at_plan.excluded_assertions == ()
    assert own(approval) in {rule.id for rule in at_pre_deploy.assertions}
    assert at_pre_deploy.excluded_assertions == ()
