"""Filling a reviewed scanner run: its placeholders, its environment and what it refuses."""

from __future__ import annotations

import copy
import json
from importlib import resources
from typing import Any

import pytest
from iltero_schemas.scanners import IAC_SCANNER_RUNS, parse_scanner_run

from iltero.assurance.scanners.pinned.filling import fill_scanner_run

# A run of the shape every change type's runs share, with a file the CLI writes, a code placeholder and the effects
# every run declares.
RUN: dict[str, Any] = {
    "arguments": ["scan", "--config", "{config_file}", "-c", "load({packages_folder!r})", "{input_file}"],
    "environment": {"HOME": "{home_folder}"},
    "posix_environment": {"PATH": "/usr/bin:/bin"},
    "windows_environment": {"PATH": "{system_root_folder}\\System32", "USERPROFILE": "{home_folder}"},
    "files": {"config_file": ""},
    "working_folder": "{working_folder}",
    "working_folder_files": {},
    "output_files": [],
    "database_files": [],
    "standard_output": "json_report",
    "network": "not_blocked",
}
VALUES = {
    "config_file": "/w/own/config.yaml",
    "packages_folder": "C:\\w\\own\\packages",
    "input_file": "/w/input/plan.json",
    "home_folder": "/w/home",
    "working_folder": "/w/run",
}
WINDOWS_VALUES = {**VALUES, "system_root_folder": "C:\\Windows"}
DESCRIPTION = "the sample run"
# A run that keeps a file the CLI writes in the working folder at a fixed name, a second report the scanner writes
# there, and the network blocked.
WITH_OUTPUTS: dict[str, Any] = {
    **copy.deepcopy(RUN),
    "arguments": [*RUN["arguments"], "--ignorefile", "empty-ignore", "-o", "cyclonedx-json=packages.json"],
    "working_folder_files": {"empty-ignore": ""},
    "output_files": ["packages.json"],
    "database_files": [],
    "standard_output": "json_report",
    "network": "blocked",
}
# A run that passes on variables from the job, only when the job sets them.
WITH_OPTIONAL_ENVIRONMENT: dict[str, Any] = {
    **copy.deepcopy(RUN),
    "optional_environment": {"HTTPS_PROXY": "{https_proxy}", "NO_PROXY": "{no_proxy}"},
}


def _fill(values: dict[str, str], windows: bool) -> Any:
    return fill_scanner_run(parse_scanner_run(RUN, "sample"), values, windows, DESCRIPTION, {})


def test_a_run_is_filled_whole_with_its_files_and_the_environment_of_its_system() -> None:
    posix = _fill(VALUES, windows=False)
    assert posix.arguments[2] == "/w/own/config.yaml" and posix.arguments[-1] == "/w/input/plan.json"
    assert dict(posix.environment) == {"HOME": "/w/home", "PATH": "/usr/bin:/bin"}
    assert dict(posix.files) == {"/w/own/config.yaml": ""}
    assert posix.working_folder == "/w/run"
    windows = _fill(WINDOWS_VALUES, windows=True)
    assert dict(windows.environment) == {"HOME": "/w/home", "PATH": "C:\\Windows\\System32", "USERPROFILE": "/w/home"}


def test_a_code_placeholder_is_filled_with_the_values_python_repr() -> None:
    assert _fill(VALUES, windows=False).arguments[4] == f"load({VALUES['packages_folder']!r})"


def test_the_windows_only_placeholders_are_needed_only_on_windows() -> None:
    with pytest.raises(ValueError, match="needs a value for exactly"):
        _fill(WINDOWS_VALUES, windows=False)
    with pytest.raises(ValueError, match="needs a value for exactly"):
        _fill(VALUES, windows=True)


@pytest.mark.parametrize(
    "values",
    [{k: v for k, v in VALUES.items() if k != "input_file"}, {**VALUES, "cache_folder": "/w/own/cache"}],
    ids=["a value missing", "a value no placeholder names"],
)
def test_a_run_is_filled_with_a_value_for_exactly_its_placeholders(values: dict[str, str]) -> None:
    with pytest.raises(ValueError, match=f"{DESCRIPTION} needs a value for exactly"):
        _fill(values, windows=False)


@pytest.mark.parametrize("value", ["", "--config=/x", "/w/a\nb", "/w/a\rb", "/w/a\x00b"])
def test_a_value_that_could_change_an_argument_is_refused(value: str) -> None:
    with pytest.raises(ValueError, match="is empty, starts with a dash or holds a NUL or a line break"):
        _fill({**VALUES, "input_file": value}, windows=False)


def test_one_value_for_two_placeholders_is_refused() -> None:
    with pytest.raises(ValueError, match=f"{DESCRIPTION} is given one value for two placeholders"):
        _fill({**VALUES, "config_file": VALUES["input_file"]}, windows=False)


def test_a_value_holding_a_brace_is_filled_once_and_never_read_as_a_placeholder() -> None:
    value = "C:\\Temp\\{0A1B}\\{input_file}"
    assert _fill({**VALUES, "input_file": value}, windows=False).arguments[-1] == value


def test_one_name_may_differ_between_the_two_systems() -> None:
    run = parse_scanner_run(RUN, "sample")
    assert run.environment_on(windows=False)["PATH"] != run.environment_on(windows=True)["PATH"]


def test_a_run_may_keep_files_in_its_working_folder_and_name_a_second_output_by_a_fixed_name() -> None:
    run = parse_scanner_run(WITH_OUTPUTS, "sample")
    filled = fill_scanner_run(run, VALUES, False, DESCRIPTION, {})
    assert (dict(filled.working_folder_files), filled.output_files) == ({"empty-ignore": ""}, ("packages.json",))
    assert (filled.database_files, filled.network) == ((), "blocked")
    assert "empty-ignore" in filled.arguments


def test_a_run_passes_on_from_the_job_only_the_variables_the_job_sets() -> None:
    run = parse_scanner_run(WITH_OPTIONAL_ENVIRONMENT, "sample")
    filled = fill_scanner_run(run, VALUES, False, DESCRIPTION, {"https_proxy": "http://proxy.example:3128"})
    assert "proxy.example" not in repr(filled)
    assert filled.environment["HTTPS_PROXY"] == "http://proxy.example:3128"
    assert "NO_PROXY" not in filled.environment
    with pytest.raises(ValueError, match="the run passes on from the job only"):
        fill_scanner_run(run, VALUES, False, DESCRIPTION, {"proxy": "x"})
    with pytest.raises(ValueError, match="the environment variable NO_PROXY is empty, starts with a dash"):
        fill_scanner_run(run, VALUES, False, DESCRIPTION, {"no_proxy": ""})


_FILLS = json.loads(
    resources.files("iltero_schemas")
    .joinpath("vectors", "scanner_run_fills", "iac", "cases.json")
    .read_text(encoding="utf-8")
)["cases"]

assert _FILLS, "the contract holds no scanner run fill cases"


@pytest.mark.parametrize("case", _FILLS, ids=[case["name"] for case in _FILLS])
def test_the_filler_gives_what_the_contracts_fill_cases_name(case: dict[str, Any]) -> None:
    run = IAC_SCANNER_RUNS[case["tool"]][case["input_kind"]]
    filled = fill_scanner_run(run, case["values"], case["windows"], case["name"], {})
    assert list(filled.arguments) == case["arguments"]
    assert dict(filled.environment) == case["environment"]
    assert dict(filled.files) == case["files"]
    assert filled.working_folder == case["working_folder"]
