"""Filling a pinned run's roles, as every change type does it."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest
from iltero_schemas.scanners import parse_scanner_run

from iltero.assurance.scanners.pinned import InstalledScanner
from iltero.assurance.scanners.pinned.run_values import RUN_FILES_FOLDER, run_values
from iltero.core.exceptions import EvaluatorError


def _scanner(
    tmp_path: Path, values: Mapping[str, str] | None = None, file_name: str = "trivy.yaml"
) -> InstalledScanner:
    return InstalledScanner(
        tool="trivy",
        version="0.76.2",
        digest="b" * 64,
        platform="darwin-aarch64",
        python_version=None,
        program=tmp_path / "trivy",
        program_sha256="b" * 64,
        run_values=MappingProxyType(dict(values or {})),
        run_file_names=MappingProxyType({"config_file": file_name}),
        exit_codes_when_ran=frozenset({0}),
    )


def _run(arguments: list[str]) -> Any:
    raw = {
        "arguments": arguments,
        "environment": {"HOME": "{home_folder}"},
        "posix_environment": {},
        "windows_environment": {},
        "files": {"config_file": ""},
        "working_folder": "{working_folder}",
        "working_folder_files": {},
        "output_files": [],
        "database_files": [],
        "standard_output": "json_report",
        "network": "not_blocked",
    }
    return parse_scanner_run(raw, "trivy.test")


def _work(tmp_path: Path) -> Path:
    work = tmp_path / "work"
    work.mkdir(mode=0o700)
    return work


def test_each_folder_role_is_a_new_private_folder_and_each_file_role_sits_in_the_run_s_files_folder(
    tmp_path: Path,
) -> None:
    work = _work(tmp_path)
    values = run_values(_scanner(tmp_path), _run(["--config", "{config_file}"]), work, False, {})
    assert values["home_folder"] == str(work / "home_folder") and (work / "home_folder").is_dir()
    assert values["working_folder"] == str(work / "working_folder")
    assert values["config_file"] == str(work / RUN_FILES_FOLDER / "trivy.yaml")


def test_a_role_the_change_type_fills_is_asked_for_only_when_the_run_names_it(tmp_path: Path) -> None:
    asked: list[str] = []

    def layout() -> str:
        asked.append("layout")
        return "/the/layout"

    work = _work(tmp_path)
    named = run_values(
        _scanner(tmp_path), _run(["{config_file}", "{input_folder}"]), work, False, {"input_folder": layout}
    )
    assert named["input_folder"] == "/the/layout" and asked == ["layout"]
    run_values(_scanner(tmp_path), _run(["{config_file}"]), work, False, {"input_folder": layout})
    assert asked == ["layout"]


def test_the_installed_copy_may_not_fill_a_role_the_change_type_fills(tmp_path: Path) -> None:
    scanner = _scanner(tmp_path, {"input_folder": "/elsewhere"})
    with pytest.raises(EvaluatorError, match="must not take from it: input_folder"):
        run_values(scanner, _run(["{config_file}", "{input_folder}"]), _work(tmp_path), False, {"input_folder": str})


@pytest.mark.parametrize("role", ["home_folder", "config_file"], ids=["a folder role", "a file role"])
def test_a_role_the_change_type_and_the_run_would_both_fill_stops_the_stage_with_exit_4(
    tmp_path: Path, role: str
) -> None:
    with pytest.raises(EvaluatorError, match=f"would fill {role} twice"):
        run_values(_scanner(tmp_path), _run(["{config_file}"]), _work(tmp_path), False, {role: str})


def test_a_role_nobody_fills_stops_the_stage_with_exit_4(tmp_path: Path) -> None:
    with pytest.raises(EvaluatorError, match="no value for proxy_address"):
        run_values(_scanner(tmp_path), _run(["{config_file}", "{proxy_address}"]), _work(tmp_path), False, {})


@pytest.mark.parametrize("name", ["", ".", "..", "a/b", "a\\b"])
def test_a_run_file_name_that_is_not_one_plain_name_stops_the_stage_with_exit_4(tmp_path: Path, name: str) -> None:
    with pytest.raises(EvaluatorError, match="not a plain file name"):
        run_values(_scanner(tmp_path, file_name=name), _run(["{config_file}"]), _work(tmp_path), False, {})


def test_the_installed_copy_may_not_fill_a_role_the_run_does_not_name(tmp_path: Path) -> None:
    scanner = _scanner(tmp_path, {"packages_folder": "/elsewhere"})
    with pytest.raises(EvaluatorError, match="must not take from it: packages_folder"):
        run_values(scanner, _run(["{config_file}"]), _work(tmp_path), False, {})
