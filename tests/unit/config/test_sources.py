"""Where a run's inputs come from: what was passed, then what the project says, then nothing."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from iltero.config import sources
from iltero.config.load import LoadedConfig
from iltero.config.sources import (
    assertion_paths,
    custom_policy_paths,
    iac_scanner_requirements_of,
    image_scanner_requirements_of,
    loaded_config,
    local_exceptions_path,
    project_file_declared_in,
    scanner_check_mapping_path,
    scanner_requirements_declared_in,
    starter_assertions,
    starter_files,
    values_known_after_deployment_of,
)
from iltero.core.exceptions import EvaluatorError, UsageError

CONFIG = """\
version: 1
iac_tool: terraform
assertions:
  paths: [./assertions]
  include_starter_assertions: false
  custom_policies: [./policy, ./more-policy]
  scanner_check_mapping: scanner-check-mapping.yaml
  iac_scanner_requirements: []
  image_scanner_requirements: []
  local_exceptions: null
  values_known_after_deployment: postpone
redaction:
  additional_paths: []
  exempt_paths: []
environments:
  production: {git_ref: {type: branch, name: main}}
stages: {out_of_scope: []}
"""
NO_EXTRAS = CONFIG.replace("  custom_policies: [./policy, ./more-policy]\n", "  custom_policies: []\n").replace(
    "  scanner_check_mapping: scanner-check-mapping.yaml\n", "  scanner_check_mapping: null\n"
)


@pytest.fixture(autouse=True)
def _profile(isolated_home: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("LOCALAPPDATA", str(isolated_home / "AppData" / "Local"))
    (isolated_home / "AppData" / "Local").mkdir(parents=True)
    return isolated_home


def _project(tmp_path: Path, text: str = CONFIG) -> Path:
    root = tmp_path / "repo"
    (root / ".iltero").mkdir(parents=True)
    (root / ".iltero" / "config.yml").write_text(text, encoding="utf-8")
    return root


def _config(tmp_path: Path, text: str = CONFIG) -> LoadedConfig:
    config = loaded_config(_project(tmp_path, text) / ".iltero" / "config.yml")
    assert config is not None
    return config


def test_the_project_is_found_from_the_current_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = _project(tmp_path)
    deep = root / "infra" / "net"
    deep.mkdir(parents=True)
    monkeypatch.chdir(deep)
    config = loaded_config(None)
    assert config is not None and config.root == root.resolve()


def test_outside_a_project_there_is_no_configuration(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    assert loaded_config(None) is None


def test_what_was_passed_wins_over_the_project(tmp_path: Path) -> None:
    config = _config(tmp_path)
    given = [tmp_path / "elsewhere"]
    assert assertion_paths(given, config, required=True) == given
    assert custom_policy_paths(given, config) == given
    assert scanner_check_mapping_path(tmp_path / "other.yaml", config) == tmp_path / "other.yaml"


def test_the_project_says_where_its_rules_are(tmp_path: Path) -> None:
    config = _config(tmp_path)
    root = config.root
    assert assertion_paths([], config, required=True) == [root / "assertions"]
    assert custom_policy_paths([], config) == [root / "policy", root / "more-policy"]
    assert scanner_check_mapping_path(None, config) == root / "scanner-check-mapping.yaml"


def test_a_project_need_name_no_policy_and_no_scanner_check_mapping(tmp_path: Path) -> None:
    config = _config(tmp_path, NO_EXTRAS)
    assert custom_policy_paths([], config) == []
    assert scanner_check_mapping_path(None, config) is None


def test_a_run_with_nothing_to_evaluate_is_a_usage_error(tmp_path: Path) -> None:
    """No assertions is a run that would record nothing; it says so rather than producing an empty record."""
    with pytest.raises(UsageError, match="no assertions"):
        assertion_paths([], None, required=True)


def test_without_a_project_there_is_no_policy_and_no_scanner_check_mapping() -> None:
    assert custom_policy_paths([], None) == []
    assert scanner_check_mapping_path(None, None) is None


def test_post_deploy_may_run_without_assertions_of_its_own() -> None:
    """At post-deploy the binding check is built in, so no assertions of the project's own is not an error."""
    assert assertion_paths([], None, required=False) == []


LINKED = NO_EXTRAS.replace("  paths: [./assertions]\n", "  paths: []\n") + (
    "platform:\n"
    "  api_url: https://api.iltero.com\n"
    "  organization_id: 0f6e4c3a-1b2c-4d5e-8f90-abcdef123456\n"
    "  stack_id: 0f6e4c3a-1b2c-4d5e-8f90-abcdef123457\n"
)


def test_a_linked_project_with_no_rules_of_its_own_has_nothing_for_a_local_run(tmp_path: Path) -> None:
    """A run that checks nothing must never pass, so a stage that needs rules refuses to start."""
    config = _config(tmp_path, LINKED)
    with pytest.raises(
        UsageError,
        match=(
            "names no assertions, because the server names this project's assertions. "
            ".*Set assertions.include_starter_assertions to true"
        ),
    ):
        assertion_paths([], config, required=True)


def test_a_linked_project_with_no_rules_of_its_own_still_takes_rules_passed_or_written_by_hand(
    tmp_path: Path,
) -> None:
    config = _config(tmp_path, LINKED)
    assert assertion_paths([tmp_path / "mine"], config, required=True) == [tmp_path / "mine"]
    assert assertion_paths([], config, required=False) == []
    with_policy = _config(
        tmp_path / "policy", LINKED.replace("  custom_policies: []\n", "  custom_policies: [./policy]\n")
    )
    assert assertion_paths([], with_policy, required=True) == []


def test_the_starter_assertions_come_after_the_project_s_own_paths(tmp_path: Path) -> None:
    config = _config(
        tmp_path, CONFIG.replace("  include_starter_assertions: false\n", "  include_starter_assertions: true\n")
    )
    assert assertion_paths([], config, required=True) == [config.root / "assertions", *starter_files([])]


def test_a_linked_project_with_the_starter_assertions_has_something_for_a_local_run(tmp_path: Path) -> None:
    config = _config(
        tmp_path, LINKED.replace("  include_starter_assertions: false\n", "  include_starter_assertions: true\n")
    )
    assert assertion_paths([], config, required=True) == starter_files([])


def test_the_starter_files_are_the_ones_the_installed_contract_ships() -> None:
    names = [path.name for path in starter_assertions()]
    assert "ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED.yaml" in names
    assert all(path.is_file() for path in starter_assertions())


def test_an_iltero_schemas_that_is_not_unpacked_on_disk_is_an_evaluator_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sources, "SHIPPED_DOCUMENTS", {"ILT.X": object()})
    with pytest.raises(EvaluatorError, match="not unpacked on disk"):
        starter_assertions()


def test_the_starter_checks_of_a_stage_the_project_leaves_out_are_dropped() -> None:
    every = {path.name for path in starter_files([])}
    kept = {path.name for path in starter_files(["pre_deploy"])}
    dropped = every - kept
    # The pre-deploy starters: the change approvals, the commit review, the pipeline definition of the job, and the
    # image deploy's checks of its accepted build or accepted external image, and of the build's vulnerability findings.
    assert dropped == {
        "ILT.COMMON.CHANGE.SOURCE.COMMITS_REVIEWED.yaml",
        "ILT.COMMON.CHANGE.SOURCE.ALLOWED_PIPELINE.yaml",
        "ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED.yaml",
        "ILT.COMMON.CHANGE.APPROVAL.BOT_COMMITS_REVIEWED.yaml",
        "ILT.IAC.CHANGE.TIMING.PLAN_AGE_WITHIN_LIMIT.yaml",
        "ILT.IAC.CHANGE.APPROVAL.APPROVED_AFTER_PLAN_CHECK.yaml",
        "ILT.IAC.CHANGE.CONTENT.PLAN_FILE_MATCHES.yaml",
        "ILT.IAC.CHANGE.CONTENT.RENDERED_PLAN_MATCHES.yaml",
        "ILT.IAC.CHANGE.CONTENT.CHECKED_PLAN_IS_RUN_PLAN.yaml",
        "ILT.IAC.CHANGE.CONTENT.REPLAN_MATCHES.yaml",
        "ILT.IAC.CHANGE.APPROVAL.ACCESS_CHANGE_APPROVED.yaml",
        "ILT.IMAGE.CHANGE.BUILD.BUILT_IN_A_TRACKED_RUN.yaml",
        "ILT.IMAGE.CHANGE.BUILD.EXTERNAL_IMAGE_ALLOWED.yaml",
        "ILT.IMAGE.CHANGE.VULNERABILITIES.NO_CRITICAL_OR_HIGH_AT_DEPLOY.yaml",
        "ILT.IMAGE.CHANGE.VULNERABILITIES.NO_FIXABLE_CRITICAL_OR_HIGH.yaml",
    }
    assert "ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED.yaml" in kept


def _shipped(folder: Path) -> dict[str, Path]:
    """The files under ``folder`` as the contract lists its shipped documents: by id, in file name order."""
    files = sorted((path for path in folder.rglob("*.yaml")), key=lambda path: path.name)
    return {path.name.removesuffix(".yaml"): path for path in files}


def test_a_starter_file_that_names_no_stage_is_an_evaluator_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "ILT.X.yaml").write_text("spec: {target: {kind: change}}\n", encoding="utf-8")
    monkeypatch.setattr(sources, "SHIPPED_DOCUMENTS", _shipped(tmp_path))
    with pytest.raises(EvaluatorError, match="names no stage"):
        starter_files([])


def test_the_starter_files_are_those_the_contract_lists_in_its_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "A.yaml").write_text("spec: {stage: plan}\n", encoding="utf-8")
    (tmp_path / "B.yaml").write_text("spec: {stage: pre_deploy}\n", encoding="utf-8")
    monkeypatch.setattr(sources, "SHIPPED_DOCUMENTS", _shipped(tmp_path))
    assert [p.name for p in starter_files([])] == ["A.yaml", "B.yaml"]
    assert [p.name for p in starter_files(["pre_deploy"])] == ["A.yaml"]


def test_a_starter_only_scanners_decide_is_kept_while_one_of_its_stages_is_in_scope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Such a starter names its stages under its evidence. It is dropped only when every one of them is left out."""
    (tmp_path / "SCANNED.yaml").write_text("spec: {evidence: {stages: [plan, runtime]}}\n", encoding="utf-8")
    monkeypatch.setattr(sources, "SHIPPED_DOCUMENTS", _shipped(tmp_path))
    assert [p.name for p in starter_files(["plan"])] == ["SCANNED.yaml"]
    assert starter_files(["plan", "runtime"]) == []


def test_a_starter_whose_evidence_names_no_stage_is_an_evaluator_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "SCANNED.yaml").write_text("spec: {evidence: {stages: []}}\n", encoding="utf-8")
    monkeypatch.setattr(sources, "SHIPPED_DOCUMENTS", _shipped(tmp_path))
    with pytest.raises(EvaluatorError, match="names no stage"):
        starter_files([])


REQUIRING = CONFIG.replace(
    "  iac_scanner_requirements: []\n", "  iac_scanner_requirements: [{any_of: [trivy, checkov]}]\n"
).replace("  local_exceptions: null\n", "  local_exceptions: exceptions.yaml\n")


def test_the_project_s_groups_are_required_as_they_are_written_sorted(tmp_path: Path) -> None:
    assert iac_scanner_requirements_of((), _config(tmp_path, REQUIRING)) == (frozenset({"checkov", "trivy"}),)


def test_a_scanner_passed_is_a_group_of_its_own(tmp_path: Path) -> None:
    assert iac_scanner_requirements_of(("trivy", "trivy"), None) == (frozenset({"trivy"}),)
    assert iac_scanner_requirements_of(("trivy", "checkov"), None) == (frozenset({"checkov"}), frozenset({"trivy"}))


def test_a_scanner_passed_that_a_project_group_names_is_added_as_a_group_of_its_own(tmp_path: Path) -> None:
    """One scanner may be in several groups, and each group is judged on its own."""
    assert iac_scanner_requirements_of(("trivy",), _config(tmp_path, REQUIRING)) == (
        frozenset({"checkov", "trivy"}),
        frozenset({"trivy"}),
    )


def test_a_scanner_passed_that_a_project_group_of_one_names_is_that_group_once(tmp_path: Path) -> None:
    config = _config(
        tmp_path,
        CONFIG.replace("  iac_scanner_requirements: []\n", "  iac_scanner_requirements: [{any_of: [trivy]}]\n"),
    )
    assert iac_scanner_requirements_of(("trivy",), config) == (frozenset({"trivy"}),)


def test_a_scanner_passed_that_no_project_group_names_is_added_beside_the_project_s_groups(tmp_path: Path) -> None:
    config = _config(
        tmp_path,
        CONFIG.replace("  iac_scanner_requirements: []\n", "  iac_scanner_requirements: [{any_of: [trivy]}]\n"),
    )
    assert iac_scanner_requirements_of(("checkov",), config) == (frozenset({"checkov"}), frozenset({"trivy"}))


def test_the_project_file_a_stage_read_is_named_by_its_path_and_the_digest_of_its_bytes(tmp_path: Path) -> None:
    config = _config(tmp_path)
    assert project_file_declared_in(config) == {"path": ".iltero/config.yml", "digest": config.digest}
    assert config.digest == "sha256:" + hashlib.sha256(config.path.read_bytes()).hexdigest()


def test_a_stage_that_read_no_project_file_names_none() -> None:
    assert project_file_declared_in(None) is None


def test_a_run_the_server_opened_names_no_project_file_for_its_scanner_requirements(tmp_path: Path) -> None:
    config = _config(tmp_path)
    assert scanner_requirements_declared_in(config, served=True) is None
    assert scanner_requirements_declared_in(config, served=False) == project_file_declared_in(config) is not None


def test_the_exceptions_file_passed_wins_and_the_project_s_is_read_from_its_root(tmp_path: Path) -> None:
    config = _config(tmp_path, REQUIRING)
    assert local_exceptions_path(tmp_path / "other.yaml", config) == tmp_path / "other.yaml"
    assert local_exceptions_path(None, config) == config.root / "exceptions.yaml"
    assert local_exceptions_path(None, _config(tmp_path / "plain")) is None


def test_without_a_project_a_value_known_after_the_deployment_postpones_its_check() -> None:
    assert values_known_after_deployment_of(None) == "postpone"


def test_a_project_may_block_on_a_value_known_after_the_deployment(tmp_path: Path) -> None:
    text = CONFIG.replace("values_known_after_deployment: postpone", "values_known_after_deployment: block")
    assert values_known_after_deployment_of(_config(tmp_path, text)) == "block"


def test_the_project_s_image_scanner_groups_are_read_sorted(tmp_path: Path) -> None:
    config = _config(
        tmp_path,
        CONFIG.replace(
            "  image_scanner_requirements: []\n", "  image_scanner_requirements: [{any_of: [trivy, grype]}]\n"
        ),
    )
    assert [group.any_of for group in image_scanner_requirements_of(config)] == [["grype", "trivy"]]
    assert image_scanner_requirements_of(None) == ()
