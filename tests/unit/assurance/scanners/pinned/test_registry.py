"""The registry of pinned scanners, and the machine they run on."""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import pytest
from iltero_schemas.models.common.scanners import SCANNER_TOOLS
from iltero_schemas.models.iac.scanner_tools import IAC_SCANNER_TOOLS
from iltero_schemas.scanners import SCANNER_PIN

from iltero.assurance.scanners.pinned import PINNED_SCANNERS, PinnedScanner, pinned_scanner, this_host
from iltero.assurance.scanners.pinned.checkov import locked_wheels
from iltero.assurance.scanners.pinned.registry import SIGNED_PROGRAM_SETTINGS, _signed_program, contract_lock_text
from iltero.core.exceptions import EvaluatorError
from iltero.core.subprocess import PINNED_PROGRAM_NAMES
from tests.unit.assurance.scanners.pinned.fakes import signed_program_archive, signed_program_release


def test_every_scanner_the_pin_holds_is_registered_once_under_its_own_name() -> None:
    assert sorted(PINNED_SCANNERS) == sorted(SCANNER_PIN.tools)
    # Prowler's report is supplied by the pipeline, so the CLI never runs it.
    assert set(IAC_SCANNER_TOOLS) - {"prowler"} <= set(PINNED_SCANNERS)
    for name, scanner in PINNED_SCANNERS.items():
        typed: PinnedScanner = scanner
        assert typed.tool == name


def test_every_signed_program_the_pin_holds_has_its_settings() -> None:
    """A signed program the pin gains is registered with no code change, so each one the contract names has settings."""
    assert set(SCANNER_PIN.programs) <= set(SIGNED_PROGRAM_SETTINGS)
    assert set(SIGNED_PROGRAM_SETTINGS) <= set(SCANNER_TOOLS)


def test_the_programs_the_cli_may_start_are_the_signed_scanners() -> None:
    """The list of programs is fixed in code, so a scanner registered alone never widens what the CLI may start."""
    assert PINNED_PROGRAM_NAMES == frozenset(SIGNED_PROGRAM_SETTINGS)


@pytest.mark.parametrize("tool", ["tfsec"], ids=["a scanner the contract does not name"])
def test_a_scanner_the_cli_does_not_run_stops_with_exit_4(tool: str) -> None:
    """A run whose settings require such a scanner stops before any stage runs it."""
    try:
        pinned_scanner(tool)
    except EvaluatorError as exc:
        assert f"does not run {tool} itself" in exc.message
    else:
        raise AssertionError("a scanner the CLI does not run was accepted")


def test_each_hash_lock_the_pin_names_has_the_pin_s_digest_and_names_one_wheel_per_line() -> None:
    for lock in SCANNER_PIN.python_packages["checkov"].locks:
        text = contract_lock_text(lock)
        assert hashlib.sha256(text).hexdigest() == lock.sha256
        assert len(locked_wheels(text)) == len(text.splitlines())


def test_this_host_names_this_python_as_a_hash_lock_does() -> None:
    host = this_host()
    tag = f"cp{sys.version_info.major}{sys.version_info.minor}"
    assert host.interpreter_tag in (tag, tag + "t")
    assert host.wheel_platforms


def test_a_signed_program_the_pin_holds_without_settings_stops_the_cli_with_exit_4(tmp_path: Path) -> None:
    archive = signed_program_archive(tmp_path / "tfsec.tar.gz", name="tfsec")
    with pytest.raises(EvaluatorError, match="holds tfsec, which this version of the CLI cannot run"):
        _signed_program("tfsec", signed_program_release(archive, name="tfsec"))
