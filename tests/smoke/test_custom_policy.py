"""Hand-written policy end to end under the real evaluator.

The closing test of this step. A rule the assertion language cannot express
is written by hand, evaluated over the real plan by the pinned evaluator
alongside a compiled rule, and the record that comes out says which is
which — and says plainly that one of them is code nobody can derive again.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from iltero import cli
from iltero.assurance.car.record_package import CAR_FILE
from iltero.assurance.context.subjects import named_in
from iltero.assurance.evaluation.custom_policy import MANIFEST_FILE
from iltero.core.exit_codes import ExitCode
from tests.conftest import FIXTURES, git_project, own
from tests.smoke.conftest import OVERRIDE, requires_opa

pytestmark = requires_opa
Run = Callable[..., tuple[int, str]]
ACME = FIXTURES / "rego" / "acme"
PLAN = FIXTURES / "iac" / "terraform" / "plan-create.json"
STARTER = "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"
COMPILED = own(STARTER)
WRITTEN = "ACME.IAC.RESOURCE.AWS.S3.BUCKET_NAMED_FOR_ITS_TEAM"
BUCKET = "aws_s3_bucket.logs"


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Run:
    project = git_project(tmp_path / "project", STARTER)
    monkeypatch.chdir(project)
    if OVERRIDE:  # the root fixtures clear it; the command reads it as a setting
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)

    def _run(*argv: str) -> tuple[int, str]:
        monkeypatch.setattr(sys, "argv", ["iltero", "--scratch-dir", str(tmp_path / "state"), *argv])
        code = cli._run()
        captured = capsys.readouterr()
        return code, captured.out + captured.err

    return _run


def _assure(tmp_path: Path, *extra: str, out: str = "out") -> list[str]:
    project = tmp_path / "project"
    return [
        "iac", "check", "--stage", "plan", "--plan", str(PLAN), "--out", str(tmp_path / out),
        "--assertions", str(project / "assertions" / f"{COMPILED}.yaml"), *extra,
    ]  # fmt: skip


def _events(tmp_path: Path, out: str = "out") -> dict[str, dict]:
    record = json.loads((tmp_path / out / "units" / "root" / CAR_FILE).read_text(encoding="utf-8"))
    return {event["assertion"]["id"]: event for event in record["events"]}


def test_a_rule_the_language_cannot_express_is_evaluated_beside_one_it_can(run: Run, tmp_path: Path) -> None:
    code, output = run(*_assure(tmp_path, "--custom-policy", str(ACME)))
    assert code == ExitCode.ASSERTION_FAILED, output
    events = _events(tmp_path)
    written = events[WRITTEN]
    assert named_in(written["subject"]) == BUCKET
    assert written["evaluation"]["status"] == "fail"
    assert written["evaluation"]["policy_reason"] == "the name does not start with the owning team"
    assert events[COMPILED]["evaluation"]["status"] == "pass"


def test_a_policy_folder_given_by_a_relative_path_is_read(run: Run, tmp_path: Path) -> None:
    shutil.copytree(ACME, tmp_path / "project" / "policy" / "acme")
    code, output = run(*_assure(tmp_path, "--custom-policy", os.path.join(".", "policy", "acme")))
    assert code == ExitCode.ASSERTION_FAILED, output
    assert _events(tmp_path)[WRITTEN]["evaluation"]["status"] == "fail"


def test_a_refused_policy_given_by_a_relative_path_is_named_as_it_was_typed(run: Run, tmp_path: Path) -> None:
    source = tmp_path / "project" / "policy"
    source.mkdir()
    (source / MANIFEST_FILE).write_bytes((ACME / MANIFEST_FILE).read_bytes())
    (source / "bucket_naming.rego").write_text("this is not rego\n", encoding="utf-8")
    code, output = run(*_assure(tmp_path, "--custom-policy", "policy"))
    assert code == ExitCode.INVALID_INPUT, output
    typed = os.path.join("policy", "bucket_naming.rego")
    assert f" {typed}: The evaluator cannot read this policy: " in " ".join(output.split())
    assert "rego_parse_error" in output


def test_the_record_says_which_rules_nobody_compiled(run: Run, tmp_path: Path) -> None:
    """A compiled rule names the module and the compiler that produced it; hand-written code names neither."""
    run(*_assure(tmp_path, "--custom-policy", str(ACME)))
    events = _events(tmp_path)
    written, compiled = events[WRITTEN]["provenance"], events[COMPILED]["provenance"]
    assert written["assertion_source"] == "custom_rego"
    assert written["compiled_digest"] is None and written["compiler"] is None
    assert compiled["assertion_source"] == "local"
    assert compiled["compiled_digest"] is not None and compiled["compiler"] is not None
    assert written["bundle"] == compiled["bundle"]  # both ran out of the same bundle


def test_the_record_keeps_the_code_that_ran_and_what_it_claimed(run: Run, tmp_path: Path) -> None:
    run(*_assure(tmp_path, "--custom-policy", str(ACME)))
    kept = tmp_path / "out" / "units" / "root" / "plan" / "assertions"
    code = (kept / f"{WRITTEN}@1.0.0.rego").read_bytes()
    assert code == (ACME / "bucket_naming.rego").read_bytes()
    declared = json.loads((kept / f"{WRITTEN}@1.0.0.policy.json").read_text(encoding="utf-8"))
    assert declared["assertion"] == {"id": WRITTEN, "version": "1.0.0"}
    assert declared["stage"] == "plan"
    assert not (kept / f"{WRITTEN}@1.0.0.ast.json").exists()  # there is no reading of code to keep


def test_the_bundle_verifies_and_says_the_record_holds_written_policy(run: Run, tmp_path: Path) -> None:
    run(*_assure(tmp_path, "--custom-policy", str(ACME)))
    out = tmp_path / "out"
    code, output = run("record", "build", "--out", str(out), "--allow-missing-stages")
    assert code == ExitCode.OK, output
    (bundle,) = list((out / "units" / "root").glob("car-*"))
    code, output = run("record", "verify", str(bundle))
    assert code == ExitCode.OK, output
    unwrapped = " ".join(output.split())  # a narrow table folds the sentence
    assert "CUSTOM POLICY" in unwrapped and "Hand-written programs cannot be compiled again" in unwrapped


def test_hand_written_code_replays_as_the_code_the_record_kept(run: Run, tmp_path: Path) -> None:
    """A compiled rule is derived again; hand-written code cannot be, so what runs is what was retained."""
    run(*_assure(tmp_path, "--custom-policy", str(ACME)))
    code, output = run("record", "replay", str(tmp_path / "out" / "units" / "root"), "--format", "json")
    assert code == ExitCode.OK, output
    report = json.loads(output)
    assert report["outcome"] == "reproduced" and report["replayed"] == 2


def test_a_record_given_by_a_relative_path_replays_its_hand_written_code(run: Run, tmp_path: Path) -> None:
    run(*_assure(tmp_path, "--custom-policy", str(ACME)))
    code, output = run("record", "replay", os.path.join("..", "out", "units", "root"), "--format", "json")
    assert code == ExitCode.OK, output
    assert json.loads(output)["outcome"] == "reproduced"


def test_altering_the_retained_code_is_refused(run: Run, tmp_path: Path) -> None:
    run(*_assure(tmp_path, "--custom-policy", str(ACME)))
    unit = tmp_path / "out" / "units" / "root"
    kept = unit / "plan" / "assertions" / f"{WRITTEN}@1.0.0.rego"
    kept.write_bytes(kept.read_bytes().replace(b'"pass"', b'"fail"'))
    code, output = run("record", "verify", str(unit))
    assert code == ExitCode.INTEGRITY_FAILED, output


def test_a_rule_written_both_ways_is_refused(run: Run, tmp_path: Path) -> None:
    """One check, one answer: a policy may not claim an assertion the run was also given."""
    source = tmp_path / "clash"
    source.mkdir()
    manifest = (ACME / MANIFEST_FILE).read_text(encoding="utf-8").replace(WRITTEN, COMPILED)
    (source / MANIFEST_FILE).write_text(manifest, encoding="utf-8")
    policy = (ACME / "bucket_naming.rego").read_text(encoding="utf-8").replace(WRITTEN, COMPILED)
    (source / "bucket_naming.rego").write_text(policy, encoding="utf-8")
    code, output = run(*_assure(tmp_path, "--custom-policy", str(source), out="clash-out"))
    assert code == ExitCode.USAGE_ERROR, output
    assert "An assertion and a hand-written policy both use" in output


def _forged(tmp_path: Path, policy: str) -> list[str]:
    """A source whose manifest claims the bucket rule, with ``policy`` as its code."""
    source = tmp_path / "forged"
    source.mkdir()
    (source / MANIFEST_FILE).write_bytes((ACME / MANIFEST_FILE).read_bytes())
    (source / "bucket_naming.rego").write_text(policy, encoding="utf-8")
    return ["--custom-policy", str(source)]


def test_a_policy_claiming_another_assertions_package_is_refused(run: Run, tmp_path: Path) -> None:
    """A policy may only decide the assertion its manifest claims.

    What the file declares is the evaluator's answer, so a declaration written
    in a way a reader of lines might miss — a tab after the keyword — is read
    like any other.
    """
    forged = f'package\tiltero.assertions["{COMPILED}"]\n\nevaluate := []\n'
    code, output = run(*_assure(tmp_path, *_forged(tmp_path, forged), out="forged-out"))
    assert code == ExitCode.INVALID_INPUT, output
    assert "declares another package" in output


def test_a_file_the_evaluator_cannot_read_is_refused(run: Run, tmp_path: Path) -> None:
    code, output = run(*_assure(tmp_path, *_forged(tmp_path, "this is not rego\n"), out="unreadable-out"))
    assert code == ExitCode.INVALID_INPUT, output
    assert "cannot read this policy" in output
