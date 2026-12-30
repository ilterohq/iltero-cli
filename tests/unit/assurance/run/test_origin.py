"""Who opened a run: the terms a run the server opened is held to, and what a local run keeps doing."""

from __future__ import annotations

import base64
import dataclasses
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from iltero_schemas.assertions import APPLIED_PLAN_MATCHES_ID
from iltero_schemas.change_types import IAC_CHANGE
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.bundle import BundleDescriptor
from iltero_schemas.models.common.context_parts import CommitRef, Named, Source

from iltero.assurance.bundle.build import ServedBundleIdentity
from iltero.assurance.run.enforcement import ADVISORY, ENFORCING, waived_code
from iltero.assurance.run.origin import (
    RuleOptions,
    RulePaths,
    RunTerms,
    ServedRules,
    ServedRun,
    local_origin,
)
from iltero.assurance.run.served_environment import ServedEnvironment
from iltero.config.load import load
from iltero.core.exceptions import IntegrityError, SourceNotIdentifiedError, UsageError
from iltero.core.exit_codes import ExitCode
from tests.conftest import PROJECT_CONFIG
from tests.plan_digests import served_digests
from tests.unit.cloud.conftest import RUN_ID
from tests.unit.cloud.signing import ALL_SOURCES, DESCRIPTOR, SIGNING_KEYS_FILE_DIGEST, SOURCES, signed

COMMIT = "c" * 40
EVERY_BUNDLED = signed(ALL_SOURCES)
NOT_PUBLIC = "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"
RUNTIME_ONLY = "ILT.IAC.RESOURCE.AWS.RDS.DEPLOYED_STORAGE_ENCRYPTED"


def _terms(*, production: bool = True, advisory: bool = False, enforced: tuple[str, ...] = ()) -> RunTerms:
    served = ServedRun(
        issued_id=RUN_ID,
        environment=ServedEnvironment("production", production, ()),
        advisory=advisory,
        commit=COMMIT,
        expected_stages=IAC_CHANGE.stages,
        server_time="2026-11-19T10:00:00.000Z",
        served_exceptions=None,
        scanner_requirements=(),
        checks_enforced_in_advisory_mode=enforced,
        vulnerability_database_age_limit_days=None,
        scanner_check_mapping=None,
        digests=served_digests(),
    )
    return RunTerms(served, advisory=False)


def _source(commit: str, repository: str | None) -> Source:
    """The code a check is about: ``commit`` of ``repository``, or of no named repository."""
    named = None if repository is None else Named(name=repository)
    return Source(vcs="git", commit=CommitRef(sha=commit), repository=named)


def _record(commit: str, environment: str = "production") -> Any:
    """Just enough of a record for ``check_prior``: its run, who opened it, its environment and its commit."""
    source = Source(vcs="git", commit=CommitRef(sha=commit))
    return SimpleNamespace(
        run=SimpleNamespace(id=RUN_ID, opened_by="server"),
        subject=SimpleNamespace(source=source, environment=environment),
    )


def _rules(served: BundleDescriptor = DESCRIPTOR, stage: Stage = Stage.PLAN, **changes: Any) -> ServedRules:
    rules = ServedRules(
        stage,
        ServedBundleIdentity(served.tarball_digest, served.content_digest, served.key_id, SIGNING_KEYS_FILE_DIGEST),
        base64.b64decode(served.tarball),
        tuple(served.assertions),
        # The bundle holds every shipped assertion, the ones about an image included, though the run owes fewer.
        tuple(EVERY_BUNDLED.assertions),
    )
    return dataclasses.replace(rules, **changes)


def test_a_local_run_keeps_its_own_rules_and_its_own_waiver() -> None:
    terms = local_origin(advisory=True).terms
    assert terms.opened_by == "local"
    assert terms.production is None
    assert terms.assertions_origin == "project_files"
    assert (terms.enforcement_mode(Stage.PLAN), terms.enforcement_mode(Stage.POST_DEPLOY)) == (ADVISORY, ENFORCING)


def test_a_server_run_says_the_server_opened_it_and_nothing_more() -> None:
    """The record names who opened the run and the run's id. The server's messages stay out of it."""
    terms = _terms()
    assert terms.opened_by == "server"
    assert terms.served is not None
    assert terms.run_identity("ignored") == {"id": terms.served.issued_id, "opened_by": "server"}
    assert terms.assertions_origin == "server_pinned"


@pytest.mark.parametrize("production", [True, False])
def test_a_server_run_is_production_when_its_policy_says_so(production: bool) -> None:
    assert _terms(production=production).production is production


def test_a_server_run_names_its_environment_and_a_local_run_names_none() -> None:
    served = _terms().served_environment
    assert served is not None and served.name == "production" and served.allowed_pipeline_definitions == ()
    assert RunTerms(None, False).served_environment is None


def test_a_later_stage_takes_a_record_of_the_commit_the_server_verified() -> None:
    _terms().check_prior(_record(COMMIT))


def test_a_later_stage_refuses_a_record_of_another_commit() -> None:
    with pytest.raises(IntegrityError, match="on another commit"):
        _terms().check_prior(_record("d" * 40))


def test_a_later_stage_of_a_server_run_refuses_a_record_of_a_run_this_cli_opened() -> None:
    record = _record(COMMIT)
    record.run.opened_by = "local"
    with pytest.raises(IntegrityError, match="belongs to a different run"):
        _terms().check_prior(record)


def test_a_later_stage_of_a_server_run_refuses_a_record_of_another_run() -> None:
    record = _record(COMMIT)
    record.run.id = "11111111-1111-4111-8111-aaaaaaaaaaaa"
    with pytest.raises(IntegrityError, match="belongs to a different run"):
        _terms().check_prior(record)


def test_a_run_of_this_cli_s_own_refuses_a_record_of_a_server_run() -> None:
    with pytest.raises(IntegrityError, match="belongs to a different run"):
        local_origin(advisory=False).terms.check_prior(_record(COMMIT))


def test_a_run_of_this_cli_s_own_does_not_compare_commits() -> None:
    record = SimpleNamespace(run=SimpleNamespace(id=RUN_ID, opened_by="local"), subject=None)
    local_origin(advisory=False).terms.check_prior(record)  # type: ignore[arg-type]


def test_the_run_settings_enforcement_mode_decides_the_waiver_at_the_plan_stage_only() -> None:
    terms = _terms(advisory=True)
    assert (terms.enforcement_mode(Stage.PLAN), terms.enforcement_mode(Stage.POST_DEPLOY)) == (ADVISORY, ENFORCING)


def test_a_run_the_server_opened_never_takes_advisory() -> None:
    with pytest.raises(ValueError, match="--advisory"):
        RunTerms(_terms().served, advisory=True)


def test_the_environment_is_the_pinned_one() -> None:
    terms = _terms()
    assert terms.served is not None
    with pytest.raises(UsageError, match="opened this run for"):
        terms.environment("staging", None, None)  # type: ignore[arg-type]
    assert terms.served.environment is not None
    assert terms.environment(None, None, None) == terms.served.environment.name  # type: ignore[arg-type]


def test_the_commit_is_the_verified_job_s() -> None:
    terms = _terms()
    with pytest.raises(SourceNotIdentifiedError, match="verified a job on"):
        terms.check_source(_source("d" * 40, "acme/infra"))


def test_a_run_the_server_opened_names_the_repository_its_code_comes_from() -> None:
    terms = _terms()
    assert terms.served is not None
    terms.check_source(_source(terms.served.commit, "acme/infra"))
    with pytest.raises(SourceNotIdentifiedError, match="names no repository for this job"):
        terms.check_source(_source(terms.served.commit, None))


def test_the_bundle_s_rules_compile_here_to_the_bundle_s_modules(tmp_path: Path) -> None:
    rules = _rules().rules(IAC_CHANGE, Stage.PLAN, None, None, tmp_path)  # type: ignore[arg-type]
    assert rules.compiled.assertions
    assert {rule.assertion_source for rule in rules.compiled.assertions} == {"server_bundle"}
    assert rules.stages_with_rules == frozenset({Stage.PLAN})


def test_a_stage_other_than_the_token_s_is_refused(tmp_path: Path) -> None:
    with pytest.raises(IntegrityError, match="token for the plan stage"):
        _rules().rules(IAC_CHANGE, Stage.POST_DEPLOY, None, None, tmp_path)  # type: ignore[arg-type]


def test_a_source_whose_digest_is_not_the_bundle_s_is_refused(tmp_path: Path) -> None:
    first = DESCRIPTOR.assertions[0]
    changed = (first.model_copy(update={"source_digest": "sha256:" + "0" * 64}), *DESCRIPTOR.assertions[1:])
    with pytest.raises(IntegrityError, match="digests"):
        _rules(assertions=changed).rules(IAC_CHANGE, Stage.PLAN, None, None, tmp_path)  # type: ignore[arg-type]


def test_a_post_deploy_needs_the_binding_check_in_the_run_settings(tmp_path: Path) -> None:
    without = signed([a.source for a in DESCRIPTOR.assertions if a.id != APPLIED_PLAN_MATCHES_ID])
    with pytest.raises(IntegrityError, match=APPLIED_PLAN_MATCHES_ID):
        _rules(without, Stage.POST_DEPLOY).rules(IAC_CHANGE, Stage.POST_DEPLOY, None, None, tmp_path)  # type: ignore[arg-type]


def test_the_served_bundle_must_have_the_pinned_digest(tmp_path: Path) -> None:
    rules = _rules(tarball=b"not the bundle")
    with pytest.raises(IntegrityError, match="digest"):
        rules.bundle(None, None, work_dir=tmp_path / "b", base=tmp_path)  # type: ignore[arg-type]


def test_a_tracked_run_ignores_the_project_s_starter_assertions(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    (root / ".iltero").mkdir(parents=True)
    linked = PROJECT_CONFIG.replace("  include_starter_assertions: false\n", "  include_starter_assertions: true\n")
    (root / ".iltero" / "config.yml").write_text(linked, encoding="utf-8")
    given = RuleOptions(assertions=[], custom_policies=[], config=load(root))
    assert given.config is not None and given.config.config.assertions.include_starter_assertions
    assert _rules().paths(given, required=True) == RulePaths([], [])


def test_run_settings_that_owe_an_assertion_of_another_change_type_are_refused(tmp_path: Path) -> None:
    """An IaC change evaluates no image assertion and no runtime one, so run settings that owe one are refused."""
    with pytest.raises(
        IntegrityError,
        match=rf"The run settings require {re.escape(RUNTIME_ONLY)}, ILT\.IMAGE\.[A-Z_.]+, "
        r"ILT\.IMAGE\.[A-Z_.]+ and \d+ more, "
        "which a run for an infrastructure change cannot evaluate",
    ):
        _rules(signed(ALL_SOURCES)).rules(IAC_CHANGE, Stage.PLAN, None, None, tmp_path)  # type: ignore[arg-type]


def test_run_settings_that_change_a_shipped_check_are_refused(tmp_path: Path) -> None:
    changed = [
        source.replace("title:", "title: Changed -", 1) if f"id: {APPLIED_PLAN_MATCHES_ID}" in source else source
        for source in SOURCES
    ]
    with pytest.raises(IntegrityError, match=f"change {APPLIED_PLAN_MATCHES_ID}, which is built in"):
        _rules(signed(changed), Stage.POST_DEPLOY).rules(IAC_CHANGE, Stage.POST_DEPLOY, None, None, tmp_path)  # type: ignore[arg-type]


SERVED_LIST = ("ILT.IAC.CHANGE.CUSTOM.A_CHECK_THE_SERVER_ADDED", *sorted(IAC_CHANGE.enforced_in_advisory_mode))


@pytest.mark.parametrize("stage", [Stage.PLAN, Stage.PRE_DEPLOY])
def test_a_run_the_server_opened_records_the_list_it_served_before_the_deployment(stage: Stage) -> None:
    terms = _terms(enforced=SERVED_LIST)
    assert terms.checks_enforced_in_advisory_mode(IAC_CHANGE, stage) == sorted(SERVED_LIST)


@pytest.mark.parametrize("stage", [Stage.POST_DEPLOY, Stage.POST_VERIFY])
def test_a_run_the_server_opened_records_no_list_after_the_deployment(stage: Stage) -> None:
    assert _terms(enforced=SERVED_LIST).checks_enforced_in_advisory_mode(IAC_CHANGE, stage) is None


def test_a_local_run_records_the_activitys_fixed_list() -> None:
    terms = RunTerms(None, advisory=False)
    assert terms.checks_enforced_in_advisory_mode(IAC_CHANGE, Stage.PLAN) == sorted(
        IAC_CHANGE.enforced_in_advisory_mode
    )


def test_advisory_mode_in_a_server_run_waives_by_the_served_list() -> None:
    served = "ILT.IAC.CHANGE.CUSTOM.A_CHECK_THE_SERVER_ADDED"
    enforced = _terms(enforced=SERVED_LIST).checks_enforced_in_advisory_mode(IAC_CHANGE, Stage.PLAN) or ()
    results = [(served, "fail")]
    assert waived_code(Stage.PLAN, ADVISORY, ExitCode.ASSERTION_FAILED, results, enforced) is ExitCode.ASSERTION_FAILED
    assert waived_code(Stage.PLAN, ADVISORY, ExitCode.ASSERTION_FAILED, results, ()) is ExitCode.OK


def _left_out(rules: ServedRules, stage: Stage, tmp_path: Path) -> list[str]:
    compiled = rules.rules(IAC_CHANGE, stage, None, None, tmp_path).compiled  # type: ignore[arg-type]
    return [each.id for each in compiled.excluded_assertions]


def test_a_bundled_assertion_of_another_activity_the_run_does_not_owe_is_listed_as_left_out(tmp_path: Path) -> None:
    owed = {each.id for each in DESCRIPTOR.assertions}
    other = sorted(each.id for each in EVERY_BUNDLED.assertions if each.id not in owed)
    # The bundle also holds the image assertions and the one assertion only a runtime check evaluates.
    assert RUNTIME_ONLY in other and all(each.startswith("ILT.IMAGE.") for each in other if each != RUNTIME_ONLY)
    assert _left_out(_rules(), Stage.PLAN, tmp_path) == other


def test_an_assertion_the_run_owes_is_never_listed_as_left_out(tmp_path: Path) -> None:
    owed = {each.id for each in DESCRIPTOR.assertions}
    assert not owed & set(_left_out(_rules(), Stage.PLAN, tmp_path))


def test_a_bundled_assertion_this_activity_can_evaluate_is_not_listed_when_it_is_not_owed(tmp_path: Path) -> None:
    fewer = tuple(each for each in DESCRIPTOR.assertions if each.id != NOT_PUBLIC)
    rules = _rules(assertions=fewer)
    assert NOT_PUBLIC in {each.id for each in rules.bundled}
    assert NOT_PUBLIC not in _left_out(rules, Stage.PLAN, tmp_path)


@pytest.mark.parametrize("stage", [Stage.PRE_DEPLOY, Stage.POST_DEPLOY])
def test_the_list_of_assertions_left_out_is_the_same_at_every_stage(stage: Stage, tmp_path: Path) -> None:
    assert _left_out(_rules(stage=stage), stage, tmp_path) == _left_out(_rules(), Stage.PLAN, tmp_path)
