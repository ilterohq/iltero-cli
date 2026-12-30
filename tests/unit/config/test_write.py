"""``iltero init`` writes what it was given, and nothing else."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
import yaml

from iltero.config.load import CONFIG_DIR, CONFIG_FILE, load
from iltero.config.write import (
    CONFIG_MODE,
    EnvironmentRule,
    config_document,
    paired_rules,
    parse_git_ref,
    project_root,
    write_config,
)
from iltero.core.exceptions import UsageError
from iltero.core.exit_codes import ExitCode

MAIN = EnvironmentRule("production", "branch", "main")
# A project whose pipeline does not read the deployed resources back leaves that stage out.
STAGES = ["post_verify"]


def test_the_file_holds_the_values_that_were_passed_and_the_empty_shape_around_them() -> None:
    written = config_document("terraform", ["assertions"], False, (MAIN,), STAGES)
    assert written["assertions"] == {
        "paths": ["assertions"],
        "include_starter_assertions": False,
        "custom_policies": [],
        "scanner_check_mapping": None,
        "iac_scanner_requirements": [],
        "image_scanner_requirements": [],
        "local_exceptions": None,
        "values_known_after_deployment": "postpone",
    }
    assert written["redaction"] == {"additional_paths": [], "exempt_paths": []}
    assert written["environments"] == {"production": {"git_ref": {"type": "branch", "name": "main"}}}
    assert written["stages"] == {"out_of_scope": ["post_verify"]}


def test_init_writes_empty_image_scanner_requirements() -> None:
    written = config_document("terraform", ["assertions"], False, (MAIN,), STAGES)
    assert written["assertions"]["image_scanner_requirements"] == []
    assert written["assertions"]["iac_scanner_requirements"] == []


def test_no_server_link_is_written() -> None:
    """Linking a project to a server is a separate, deliberate act."""
    assert "platform" not in config_document("terraform", ["assertions"], False, (MAIN,), STAGES)


def test_a_configuration_this_writes_is_one_the_loader_reads(tmp_path: Path) -> None:
    write_config(
        tmp_path, "terraform", ["rules"], False, (MAIN, EnvironmentRule("preview", "pattern", "feature/.*")), STAGES
    )
    loaded = load(tmp_path)
    assert loaded.config.assertions.paths == ["rules"]
    assert sorted(loaded.config.environments) == ["preview", "production"]
    assert loaded.config.platform is None


def test_the_file_goes_where_the_loader_looks_for_it(tmp_path: Path) -> None:
    path = write_config(tmp_path, "terraform", ["rules"], False, (MAIN,), STAGES)
    assert path == tmp_path / CONFIG_DIR / CONFIG_FILE
    assert yaml.safe_load(path.read_text(encoding="utf-8"))["version"] == 1


def test_an_existing_configuration_is_never_overwritten(tmp_path: Path) -> None:
    write_config(tmp_path, "terraform", ["rules"], False, (MAIN,), STAGES)
    with pytest.raises(UsageError, match="already exists"):
        write_config(tmp_path, "terraform", ["other"], False, (MAIN,), STAGES)


@pytest.mark.parametrize(
    ("value", "expected"),
    [("branch:main", ("branch", "main")), ("tag:v1", ("tag", "v1")), ("pattern:feature/.*", ("pattern", "feature/.*"))],
)
def test_a_rule_says_what_selects_the_environment(value: str, expected: tuple[str, str]) -> None:
    assert parse_git_ref(value) == expected


@pytest.mark.parametrize("value", ["main", "branch:", ":main", "release:v1"])
def test_a_rule_this_cli_cannot_read_is_a_usage_error(value: str) -> None:
    with pytest.raises(UsageError, match="--git-ref"):
        parse_git_ref(value)


def test_the_pairs_are_matched_by_the_order_they_were_given() -> None:
    rules = paired_rules(["production", "preview"], ["branch:main", "pattern:feature/.*"])
    assert [rule.name for rule in rules] == ["production", "preview"]
    assert rules[1].ref_type == "pattern"


@pytest.mark.parametrize(
    ("names", "refs", "message"),
    [
        (["production"], [], "in pairs"),
        ([], ["branch:main"], "in pairs"),
        (["production", "production"], ["branch:main", "tag:v1"], "more than once"),
    ],
)
def test_a_pair_outside_the_rules_is_a_usage_error(names: list[str], refs: list[str], message: str) -> None:
    with pytest.raises(UsageError, match=message):
        paired_rules(names, refs)


@pytest.mark.parametrize(
    ("assertions", "rules", "message"),
    [
        ([], (MAIN,), "--assertions or --include-starter-assertions"),
        (["rules"], (), "--environment and --git-ref"),
    ],
)
def test_a_project_says_where_its_assertions_are_and_which_branch_is_which(
    assertions: list[str], rules: tuple[EnvironmentRule, ...], message: str
) -> None:
    with pytest.raises(UsageError, match=message):
        config_document("terraform", assertions, False, rules, STAGES)


@pytest.mark.parametrize(
    ("assertions", "rules", "message"),
    [
        (["../outside"], (MAIN,), "assertions.paths.0"),
        (["rules"], (EnvironmentRule("Bad Name", "branch", "main"),), "environments"),
        (["rules"], (EnvironmentRule("prod", "branch", "a:b"),), "git_ref"),
        (["rules"], (EnvironmentRule("prod", "pattern", "(?=x)"),), "git_ref"),
    ],
)
def test_a_value_the_loader_would_refuse_is_a_usage_error_naming_the_rule(
    tmp_path: Path, assertions: list[str], rules: tuple[EnvironmentRule, ...], message: str
) -> None:
    """A value that came from a flag is a usage error, and the message names the key, never the value."""
    with pytest.raises(UsageError, match=message) as info:
        write_config(tmp_path, "terraform", assertions, False, rules, STAGES)
    assert info.value.code is ExitCode.USAGE_ERROR
    assert "pydantic.dev" not in info.value.message
    assert not (tmp_path / ".iltero").exists()


@pytest.mark.skipif(sys.platform == "win32", reason="Windows does not use POSIX permission bits")
def test_the_file_is_an_ordinary_project_file(tmp_path: Path) -> None:
    """It is committed and read by whatever runs next, unlike the private state this CLI writes."""
    path = write_config(tmp_path, "terraform", ["rules"], False, (MAIN,), STAGES)
    assert path.stat().st_mode & 0o777 == CONFIG_MODE
    assert path.parent.stat().st_mode & 0o007


def test_the_refusal_to_overwrite_is_the_kernels(tmp_path: Path) -> None:
    """Nothing can appear between deciding the file is absent and writing it."""
    write_config(tmp_path, "terraform", ["rules"], False, (MAIN,), STAGES)
    before = (tmp_path / ".iltero" / "config.yml").read_bytes()
    with pytest.raises(UsageError, match="already exists"):
        write_config(tmp_path, "terraform", ["other"], False, (MAIN,), STAGES)
    assert (tmp_path / ".iltero" / "config.yml").read_bytes() == before


@pytest.mark.parametrize("value", ["~/somewhere", "./here"])
def test_the_root_is_the_path_the_shell_meant(tmp_path: Path, value: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))  # where Windows expands "~" from
    (tmp_path / "somewhere").mkdir()
    (tmp_path / "here").mkdir()
    assert project_root(Path(value)).is_dir()


def test_a_root_that_is_not_a_directory_is_a_usage_error(tmp_path: Path) -> None:
    with pytest.raises(UsageError, match="This is not a folder"):
        project_root(tmp_path / "nowhere")


def test_a_project_that_leaves_nothing_out_says_so_in_the_file(tmp_path: Path) -> None:
    written = config_document("terraform", ["assertions"], False, (MAIN,), [])
    assert written["stages"] == {"out_of_scope": []}


@pytest.mark.parametrize(
    ("left_out", "message"),
    [
        (["post_deploy"], "only post_verify can be left out by the project"),
        (["plan"], "only post_verify can be left out by the project"),
        (["pre_deploy"], "only post_verify can be left out by the project"),
        (["post_verify", "post_verify"], "name each stage once"),
    ],
    ids=["the deployment's own stage", "the plan stage", "the approval stage", "the same stage twice"],
)
def test_only_the_reading_after_the_deployment_can_be_left_out_once(
    tmp_path: Path, left_out: list[str], message: str
) -> None:
    with pytest.raises(UsageError, match=message):
        write_config(tmp_path, "terraform", ["rules"], False, (MAIN,), left_out)


def test_the_starter_assertions_alone_are_enough_and_are_written_as_asked() -> None:
    written = config_document("terraform", [], True, (MAIN,), [])
    assert written["assertions"] == {
        "paths": [],
        "include_starter_assertions": True,
        "custom_policies": [],
        "scanner_check_mapping": None,
        "iac_scanner_requirements": [],
        "image_scanner_requirements": [],
        "local_exceptions": None,
        "values_known_after_deployment": "postpone",
    }


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need a privilege on Windows")
def test_a_linked_settings_folder_is_refused_and_nothing_is_written_through_it(tmp_path: Path) -> None:
    project, elsewhere = tmp_path / "project", tmp_path / "elsewhere"
    project.mkdir()
    elsewhere.mkdir()
    (project / CONFIG_DIR).symlink_to(elsewhere)
    with pytest.raises(UsageError, match="is a link"):
        write_config(project, "terraform", ["assertions"], False, (MAIN,), STAGES)
    assert list(elsewhere.iterdir()) == []
