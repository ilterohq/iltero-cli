"""``.iltero/config.yml`` is strict: unknown keys, missing sections and bad values name their path."""

from __future__ import annotations

import time
from typing import Any

import pytest
from pydantic import ValidationError

from iltero.config.schema import ProjectConfig

GOOD: dict[str, Any] = {
    "version": 1,
    "iac_tool": "terraform",
    "assertions": {
        "paths": ["./assertions"],
        "include_starter_assertions": False,
        "custom_policies": [],
        "scanner_check_mapping": "scanner-check-mapping.yaml",
        "iac_scanner_requirements": [],
        "image_scanner_requirements": [],
        "local_exceptions": None,
        "values_known_after_deployment": "postpone",
    },
    "redaction": {"additional_paths": [], "exempt_paths": [{"path": "resource.tags", "reason": "public"}]},
    "environments": {"production": {"git_ref": {"type": "branch", "name": "main"}}},
    "stages": {"out_of_scope": []},
}


def _with(**changes: Any) -> dict[str, Any]:
    return {**GOOD, **changes}


def _without(key: str) -> dict[str, Any]:
    return {k: v for k, v in GOOD.items() if k != key}


def _envs(*rules: tuple[str, str, str]) -> dict[str, Any]:
    return {"environments": {name: {"git_ref": {"type": kind, "name": value}} for name, kind, value in rules}}


def _errors(data: dict[str, Any]) -> list[Any]:
    with pytest.raises(ValidationError) as info:
        ProjectConfig.model_validate(data)
    return list(info.value.errors())


def _locations(data: dict[str, Any]) -> set[str]:
    return {".".join(str(p) for p in e["loc"]) for e in _errors(data)}


def test_a_complete_file_validates() -> None:
    config = ProjectConfig.model_validate(GOOD)
    assert config.platform is None
    assert config.environments["production"].git_ref.name == "main"


PLATFORM = {
    "api_url": "https://api.iltero.com",
    "organization_id": "0F6E4C3A-1B2C-4D5E-8F90-ABCDEF123456",
    "stack_id": "0f6e4c3a-1b2c-4d5e-8f90-abcdef123457",
}
NO_ASSERTIONS = {
    "paths": [],
    "include_starter_assertions": False,
    "custom_policies": [],
    "scanner_check_mapping": None,
    "iac_scanner_requirements": [],
    "image_scanner_requirements": [],
    "local_exceptions": None,
    "values_known_after_deployment": "postpone",
}


def test_platform_section_is_optional_but_strict() -> None:
    config = ProjectConfig.model_validate(_with(platform=PLATFORM))
    assert config.platform is not None
    assert config.platform.organization_id == "0f6e4c3a-1b2c-4d5e-8f90-abcdef123456"


def test_a_project_linked_to_a_server_may_name_no_assertions() -> None:
    config = ProjectConfig.model_validate(_with(assertions=NO_ASSERTIONS, platform=PLATFORM))
    assert config.assertions.paths == []


def test_a_project_not_linked_to_a_server_must_name_assertions() -> None:
    messages = [e["msg"] for e in _errors(_with(assertions=NO_ASSERTIONS))]
    assert any(
        "assertions: name at least one path or set include_starter_assertions: true, unless the project is linked" in m
        for m in messages
    )


@pytest.mark.parametrize("section", ["version", "assertions", "redaction", "environments"])
def test_every_section_is_required(section: str) -> None:
    assert any(loc.startswith(section) for loc in _locations(_without(section)))


def test_the_old_cloud_section_is_refused() -> None:
    """The section is called ``platform``. A file that still says ``cloud`` is refused, not read as unlinked."""
    assert any(loc.startswith("cloud") for loc in _locations(_with(cloud=PLATFORM)))


@pytest.mark.parametrize(
    ("changes", "path"),
    [
        ({"version": 2}, "version"),
        ({"version": "1"}, "version"),
        ({"version": 1.0}, "version"),
        ({"unknown": 1}, "unknown"),
        ({"iac_tool": "pulumi"}, "iac_tool"),
        (
            {"assertions": {"paths": ["a"], "include_starter_assertions": False, "custom_policies": []}},
            "assertions.scanner_check_mapping",
        ),
        ({"redaction": {"additional_paths": []}}, "redaction.exempt_paths"),
        ({"redaction": {"additional_paths": [" "], "exempt_paths": []}}, "redaction.additional_paths.0"),
        ({"redaction": {"additional_paths": ["*"], "exempt_paths": []}}, "redaction.additional_paths.0"),
        ({"redaction": {"additional_paths": ["a..b"], "exempt_paths": []}}, "redaction.additional_paths.0"),
        (
            {"redaction": {"additional_paths": [], "exempt_paths": [{"path": "x", "reason": "a\nb"}]}},
            "redaction.exempt_paths.0",
        ),
        ({"redaction": {"additional_paths": [], "exempt_paths": [{"path": "x"}]}}, "redaction.exempt_paths.0.reason"),
        (
            {"redaction": {"additional_paths": [], "exempt_paths": [{"path": "x", "reason": "  "}]}},
            "redaction.exempt_paths.0",
        ),
        (_envs(("Prod", "branch", "main")), "environments.Prod"),
        (_envs(("prod", "release", "x")), "environments.prod.git_ref.type"),
        (_envs(("prod", "", "x")), "environments.prod.git_ref.type"),
        (_envs(("prod", "pattern", "rel/(")), "environments.prod.git_ref"),
        ({"environments": {"prod": {"git_ref": {"type": "branch", "name": 2024}}}}, "environments.prod.git_ref.name"),
        ({"environments": {"prod": {"git_ref": {"type": "branch"}}}}, "environments.prod.git_ref.name"),
        (_envs(("prod", "branch", "main\n::error::x")), "environments.prod.git_ref"),
        (_envs(("prod", "tag", "../x")), "environments.prod.git_ref"),
        (
            {"platform": {"api_url": "http://api.iltero.com", "organization_id": "x", "stack_id": "y"}},
            "platform.api_url",
        ),
        (
            {"platform": {"api_url": "https://u:p@api.iltero.com", "organization_id": "x", "stack_id": "y"}},
            "platform.api_url",
        ),
        ({"platform": {"api_url": "https://api.iltero.com", "organization_id": "no", "stack_id": "y"}}, "platform"),
        ({"platform": {"api_url": "https://api.iltero.com", "organization_id": "no", "extra": 1}}, "platform"),
        (
            {"platform": {"api_url": "https://api.iltero.com/?x=1", "organization_id": "x", "stack_id": "y"}},
            "platform.api",
        ),
    ],
)
def test_invalid_files_name_the_offending_path(changes: dict[str, Any], path: str) -> None:
    locations = _locations(_with(**changes))
    assert any(loc.startswith(path) for loc in locations), locations


@pytest.mark.parametrize(
    "value",
    [
        "/abs",
        "../up",
        "a/../b",
        "a\x00b",
        "a\x1bb",
        "C:/x",
        "C:x",
        "a\\b",
        "//srv/share",
        "\\\\srv\\share",
        "",
        "~/x",
        "dir/",
        ".",
        "nul",
        "a/con.yaml",
        "a/b:c",
        "a\u2215b",
        "a/...",
        "a/. .",
    ],
)
def test_paths_must_be_relative_and_portable(value: str) -> None:
    changes = {
        "assertions": {
            "paths": [value],
            "include_starter_assertions": False,
            "custom_policies": [],
            "scanner_check_mapping": None,
            "iac_scanner_requirements": [],
            "image_scanner_requirements": [],
            "local_exceptions": None,
            "values_known_after_deployment": "postpone",
        }
    }
    assert any(loc.startswith("assertions.paths.0") for loc in _locations(_with(**changes)))


class TestPatternRules:
    @pytest.mark.parametrize(
        "pattern",
        ["(?:a{65535}){65535}", "a{2,3}", "x{1}", r"(a|aa)*\1*", r"(?P<n>a)(?P=n)", "(?=a)a", "(?i)main", "(?R)"],
    )
    def test_costly_constructs_are_refused_before_compiling(self, pattern: str) -> None:
        started = time.monotonic()
        locations = _locations(_with(**_envs(("p", "pattern", pattern))))
        assert any(loc.startswith("environments.p.git_ref") for loc in locations)
        assert time.monotonic() - started < 1

    @pytest.mark.parametrize("pattern", ["release/.*", "(?:dev|feature/.+)", "v[0-9]+(?:\\.[0-9]+)*", "hotfix-?[a-z]*"])
    def test_the_small_dialect_is_accepted(self, pattern: str) -> None:
        config = ProjectConfig.model_validate(_with(**_envs(("p", "pattern", pattern))))
        assert config.environments["p"].git_ref.name == pattern

    def test_a_long_pattern_is_refused(self) -> None:
        locations = _locations(_with(**_envs(("p", "pattern", "a" * 257))))
        assert any(loc.startswith("environments.p.git_ref") for loc in locations)


class TestSeveralRules:
    def test_one_branch_may_map_to_several_environments(self) -> None:
        """A branch that promotes a change deploys to each of them; a run names the one it deploys to."""
        config = ProjectConfig.model_validate(_with(**_envs(("staging", "branch", "main"), ("prod", "branch", "main"))))
        assert list(config.environments) == ["staging", "prod"]

    def test_a_literal_and_a_pattern_that_also_matches_it_are_both_kept(self) -> None:
        config = ProjectConfig.model_validate(
            _with(**_envs(("rel", "pattern", "release/.*"), ("one", "branch", "release/1")))
        )
        assert list(config.environments) == ["rel", "one"]

    def test_branch_and_tag_with_the_same_name_are_distinct_rules(self) -> None:
        config = ProjectConfig.model_validate(_with(**_envs(("b", "branch", "v1"), ("t", "tag", "v1"))))
        assert len(config.environments) == 2


def test_the_redaction_path_grammar() -> None:
    changes = {"redaction": {"additional_paths": ["resource.tags[*].value", "a.b[0]"], "exempt_paths": []}}
    assert ProjectConfig.model_validate(_with(**changes)).redaction.additional_paths == [
        "resource.tags[*].value",
        "a.b[0]",
    ]


def test_too_many_environments_are_refused() -> None:
    rules = tuple((f"e{i}", "branch", f"b{i}") for i in range(65))
    assert any(loc.startswith("environments") for loc in _locations(_with(**_envs(*rules))))


def test_a_quoted_numeric_branch_name_is_a_name() -> None:
    config = ProjectConfig.model_validate(_with(**_envs(("y", "branch", "2024"))))
    assert config.environments["y"].git_ref.name == "2024"


def test_models_are_frozen() -> None:
    config = ProjectConfig.model_validate(GOOD)
    with pytest.raises(ValidationError):
        config.version = 3  # type: ignore[misc]


def test_every_configuration_says_which_stages_it_leaves_out() -> None:
    """The scope of a project's records is never a silent default: the key is required, even when empty."""
    without = {key: value for key, value in GOOD.items() if key != "stages"}
    with pytest.raises(ValidationError, match="stages"):
        ProjectConfig.model_validate(without)
    assert ProjectConfig.model_validate(_with(stages={"out_of_scope": ["post_verify"]})).stages.out_of_scope == [
        "post_verify"
    ]


def test_a_configuration_cannot_leave_out_the_approval_stage() -> None:
    """Only the environment's policy, which the server holds, can leave out the pre-deploy stage."""
    with pytest.raises(ValidationError, match="only post_verify can be left out by the project"):
        ProjectConfig.model_validate(_with(stages={"out_of_scope": ["pre_deploy"]}))


def test_the_starter_assertions_alone_are_enough_without_a_server() -> None:
    config = ProjectConfig.model_validate(_with(assertions={**NO_ASSERTIONS, "include_starter_assertions": True}))
    assert config.assertions.include_starter_assertions is True


def test_the_starter_key_is_required() -> None:
    assertions = {
        "paths": ["a"],
        "custom_policies": [],
        "scanner_check_mapping": None,
        "iac_scanner_requirements": [],
        "image_scanner_requirements": [],
        "local_exceptions": None,
        "values_known_after_deployment": "postpone",
    }
    assert "assertions.include_starter_assertions" in _locations(_with(assertions=assertions))


def test_a_project_that_checks_only_images_names_no_iac_tool() -> None:
    assert ProjectConfig.model_validate(_without("iac_tool")).iac_tool is None


def test_a_path_may_start_with_the_project_folder_itself() -> None:
    """A record names it without the "./" part, which every record accepts."""
    assert ProjectConfig.model_validate(GOOD).assertions.paths == ["./assertions"]


def test_a_scanner_requirement_group_names_one_scanner_or_more() -> None:
    config = ProjectConfig.model_validate(
        _with(assertions={**GOOD["assertions"], "iac_scanner_requirements": [{"any_of": ["trivy", "checkov"]}]})
    )
    assert [group.any_of for group in config.assertions.iac_scanner_requirements] == [["trivy", "checkov"]]
    with pytest.raises(ValidationError):
        ProjectConfig.model_validate(
            _with(assertions={**GOOD["assertions"], "iac_scanner_requirements": [{"any_of": []}]})
        )


def test_a_scanner_group_of_the_plan_stage_names_only_an_iac_scanner() -> None:
    """The project's scanner groups apply to every plan stage, so an image scanner is refused there."""
    image_scanner = [{"any_of": ["grype"]}]
    with pytest.raises(ValidationError, match="checkov"):
        ProjectConfig.model_validate(
            _with(assertions={**GOOD["assertions"], "iac_scanner_requirements": image_scanner})
        )


def test_a_scanner_may_be_in_several_groups() -> None:
    overlapping = [{"any_of": ["checkov"]}, {"any_of": ["checkov", "trivy"]}]
    config = ProjectConfig.model_validate(
        _with(assertions={**GOOD["assertions"], "iac_scanner_requirements": overlapping})
    )
    assert [group.any_of for group in config.assertions.iac_scanner_requirements] == [["checkov"], ["checkov", "trivy"]]


def test_a_group_of_scanners_named_twice_is_refused() -> None:
    twice = [{"any_of": ["checkov", "trivy"]}, {"any_of": ["trivy", "checkov"]}]
    with pytest.raises(ValidationError, match="iac_scanner_requirements names a group of scanners more than once"):
        ProjectConfig.model_validate(_with(assertions={**GOOD["assertions"], "iac_scanner_requirements": twice}))


def test_a_scanner_named_twice_in_one_iac_group_is_refused() -> None:
    twice = [{"any_of": ["checkov", "checkov"]}]
    with pytest.raises(ValidationError, match="iac_scanner_requirements names a scanner twice in one group"):
        ProjectConfig.model_validate(_with(assertions={**GOOD["assertions"], "iac_scanner_requirements": twice}))


def test_a_scanner_named_twice_in_one_image_group_is_refused() -> None:
    twice = [{"any_of": ["grype", "grype"]}]
    with pytest.raises(ValidationError, match="image_scanner_requirements names a scanner twice in one group"):
        ProjectConfig.model_validate(_with(assertions={**GOOD["assertions"], "image_scanner_requirements": twice}))


def test_image_scanner_requirements_take_only_image_scanners() -> None:
    config = ProjectConfig.model_validate(
        _with(assertions={**GOOD["assertions"], "image_scanner_requirements": [{"any_of": ["grype", "trivy"]}]})
    )
    assert [group.any_of for group in config.assertions.image_scanner_requirements] == [["grype", "trivy"]]
    with pytest.raises(ValidationError, match="grype"):
        ProjectConfig.model_validate(
            _with(assertions={**GOOD["assertions"], "image_scanner_requirements": [{"any_of": ["checkov"]}]})
        )
    with pytest.raises(ValidationError):
        ProjectConfig.model_validate(
            _with(assertions={**GOOD["assertions"], "image_scanner_requirements": [{"any_of": []}]})
        )


def test_image_scanner_requirements_name_each_group_once() -> None:
    twice = [{"any_of": ["grype", "trivy"]}, {"any_of": ["trivy", "grype"]}]
    with pytest.raises(ValidationError, match="image_scanner_requirements names a group of scanners more than once"):
        ProjectConfig.model_validate(_with(assertions={**GOOD["assertions"], "image_scanner_requirements": twice}))


def test_a_configuration_without_image_scanner_requirements_is_refused() -> None:
    without = {key: value for key, value in GOOD["assertions"].items() if key != "image_scanner_requirements"}
    with pytest.raises(ValidationError, match="image_scanner_requirements"):
        ProjectConfig.model_validate(_with(assertions=without))


def test_the_old_name_of_the_iac_scanner_groups_is_refused() -> None:
    old = {key: value for key, value in GOOD["assertions"].items() if key != "iac_scanner_requirements"}
    with pytest.raises(ValidationError, match="iac_scanner_requirements"):
        ProjectConfig.model_validate(_with(assertions={**old, "scanner_requirements": []}))


@pytest.mark.parametrize(
    ("redaction", "said"),
    [
        ({"additional_paths": ["a.b", "a.b"], "exempt_paths": []}, "additional_paths lists a path more than once"),
        (
            {"additional_paths": [], "exempt_paths": [{"path": "a", "reason": "x"}, {"path": "a", "reason": "y"}]},
            "exempt_paths lists a path more than once",
        ),
        ({"additional_paths": [f"p{index}" for index in range(65)], "exempt_paths": []}, "at most 64"),
        ({"additional_paths": ["a" * 257], "exempt_paths": []}, "at most 256"),
    ],
    ids=["a path added twice", "a path exempted twice", "too many paths", "a path too long"],
)
def test_redaction_paths_the_record_s_policy_could_not_name_are_refused(redaction: dict[str, Any], said: str) -> None:
    """The record writes the policy out, each path once and within its limits, so the configuration is held to that."""
    with pytest.raises(ValidationError, match=said):
        ProjectConfig.model_validate(_with(redaction=redaction))
