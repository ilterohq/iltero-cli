from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from iltero_schemas.vectors import VECTORS

from iltero import cli
from tests.conftest import STARTER_FILES, shipped_file

# Every starter assertion the contract package ships.
STARTER_COUNT = len(STARTER_FILES)
INVALID = Path(str(VECTORS)) / "assertions_invalid"
Capture = pytest.CaptureFixture[str]
Runner = Callable[..., tuple[int, str, str]]


@pytest.fixture
def run(monkeypatch: pytest.MonkeyPatch, capsys: Capture) -> Runner:
    """Run the real entry point (errors become exit codes there); return (code, stdout + stderr, stdout)."""

    def _run(*argv: str) -> tuple[int, str, str]:
        monkeypatch.setattr(sys, "argv", ["iltero", *argv])
        code = cli._run()
        captured = capsys.readouterr()
        return code, captured.out + captured.err, captured.out

    return _run


def test_validate_reports_success_and_lists_assertions_as_json(run: Runner) -> None:
    code, output, _ = run("assertions", "validate", *map(str, STARTER_FILES))
    assert code == 0 and f"{STARTER_COUNT} assertions are valid" in output
    code, output, _ = run("assertions", "validate", *map(str, STARTER_FILES), "--format", "json")
    assert code == 0
    payload = json.loads(output)
    assert payload["valid"] is True and len(payload["assertions"]) == STARTER_COUNT
    assert set(payload["assertions"][0]) == {"id", "version", "file"}


def test_validate_names_every_problem_and_exits_five(run: Runner) -> None:
    code, output, _ = run("assertions", "validate", str(INVALID))
    assert code == 5
    for name in ("two_operators.yaml", "root_not_at_stage.yaml", "registry_supplied.yaml"):
        assert name in output
    assert "spec.assert: a predicate is 'path' and exactly one operator" in output
    assert "problem" in output


def test_validate_refuses_a_project_file_under_the_shipped_prefix(run: Runner, tmp_path: Path) -> None:
    (tmp_path / "copy.yaml").write_bytes((shipped_file("ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC.yaml")).read_bytes())
    code, output, _ = run("assertions", "validate", str(tmp_path))
    assert code == 5 and "Only the assertions that Iltero ships may use it" in output


def test_validate_with_nothing_to_load_exits_five(run: Runner, tmp_path: Path) -> None:
    code, output, _ = run("assertions", "validate", str(tmp_path))
    assert code == 5 and "no assertion files" in output


def test_validate_refuses_a_link_with_exit_five(run: Runner, tmp_path: Path) -> None:
    link = tmp_path / "a.yaml"
    try:
        link.symlink_to(shipped_file("ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC.yaml"))
    except OSError:
        pytest.skip("symlinks not available")
    code, output, _ = run("assertions", "validate", str(link))
    assert code == 5 and "is a link" in output


def test_digest_prints_both_digests(run: Runner) -> None:
    code, output, _ = run(
        "assertions", "digest", str(shipped_file("ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC.yaml")), "--format", "json"
    )
    assert code == 0
    row = json.loads(output)["assertions"][0]
    expected = (Path(str(VECTORS)) / "compiler" / "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC.digest").read_text().strip()
    assert row["source_digest"] == expected
    assert row["document_digest"].startswith("sha256:")
    code, output, _ = run("assertions", "digest", str(shipped_file("ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC.yaml")))
    assert code == 0 and "Source digest" in output


def test_compile_writes_modules_under_out(run: Runner, tmp_path: Path) -> None:
    out = tmp_path / "out"
    code, output, _ = run("assertions", "compile", *map(str, STARTER_FILES), "--out", str(out), "--format", "json")
    assert code == 0, output
    payload = json.loads(output)
    # Each assertion is written three ways — document, program, AST — plus the one index.
    assert len(payload["assertions"]) == STARTER_COUNT and len(payload["written"]) == 3 * STARTER_COUNT + 1
    module = out / "assertions" / "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC@1.0.0.rego"
    assert (
        module.read_bytes()
        == (Path(str(VECTORS)) / "compiler" / "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC.rego").read_bytes()
    )
    assert (out / "assertions" / "compiled.json").is_file()
    code, output, _ = run("assertions", "compile", *map(str, STARTER_FILES), "--out", str(out))
    assert code == 0 and f"Wrote {STARTER_COUNT} modules" in output


def test_compile_writes_nothing_when_a_file_is_invalid(run: Runner, tmp_path: Path) -> None:
    out = tmp_path / "out"
    code, output, _ = run(
        "assertions", "compile", *map(str, STARTER_FILES), str(INVALID / "two_operators.yaml"), "--out", str(out)
    )
    assert code == 5 and "Found 1 problem" in output
    assert not out.exists()


def test_compile_refuses_an_out_inside_the_scratch_dir(run: Runner, tmp_path: Path) -> None:
    state = tmp_path / "state"
    code, output, _ = run(
        "--scratch-dir", str(state), "assertions", "compile", *map(str, STARTER_FILES), "--out", str(state / "out")
    )
    assert code == 2 and "overlaps the scratch folder" in output


def test_compile_requires_out(run: Runner) -> None:
    code, _, _ = run("assertions", "compile", *map(str, STARTER_FILES))
    assert code == 2


def test_validate_lists_problems_as_json_and_exits_five(run: Runner) -> None:
    code, _, stdout = run("assertions", "validate", str(INVALID / "two_operators.yaml"), "--format", "json")
    assert code == 5
    payload = json.loads(stdout)
    assert payload["valid"] is False
    assert payload["problems"][0]["key"] == "spec.assert"
    assert payload["problems"][0]["file"].endswith("two_operators.yaml")


def test_compile_reports_a_bad_out_before_reading_files(run: Runner, tmp_path: Path) -> None:
    state = tmp_path / "state"
    code, output, _ = run(
        "--scratch-dir", str(state), "assertions", "compile", str(INVALID), "--out", str(state / "out")
    )
    assert code == 2 and "overlaps the scratch folder" in output


def test_compile_reports_an_unwritable_out_with_exit_seven(run: Runner, tmp_path: Path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    (out / "assertions").write_text("a file", encoding="utf-8")
    code, output, _ = run("assertions", "compile", *map(str, STARTER_FILES), "--out", str(out))
    assert code == 7 and "cannot create" in output


def test_an_unreadable_path_exits_five_not_two(run: Runner, tmp_path: Path) -> None:
    if os.name == "nt" or os.geteuid() == 0:
        pytest.skip("permission bits")
    locked = tmp_path / "locked"
    locked.mkdir()
    locked.chmod(0)
    try:
        code, output, _ = run("assertions", "validate", str(locked))
    finally:
        locked.chmod(0o700)
    assert code == 5 and "cannot list this folder" in output
