"""``iltero identity extract``: a unit's identities from its state, written once, never the state itself."""

from __future__ import annotations

import json
import stat
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from iltero_schemas.models.iac.resource_identities import ResourceIdentities

from iltero import cli
from iltero.assurance.iac.adapters.terraform.state import load_state
from iltero.assurance.iac.state_digest import digested
from iltero.assurance.redaction.policy import policy_from_config
from iltero.assurance.run.digest_rule import TOOL_RUN_DIGESTS
from iltero.config.schema import RedactionConfig
from iltero.core.exit_codes import ExitCode
from iltero.version import __version__
from tests.conftest import TERRAFORM_FIXTURES, git_project
from tests.plan_digests import tool_run_state

APPLY = TERRAFORM_FIXTURES / "apply"
STATE = APPLY / "change.state.json"
Run = Callable[..., tuple[int, str]]


@pytest.fixture
def run(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path) -> Run:
    monkeypatch.setenv("ILTERO_SCRATCH_DIR", str(tmp_path / "state"))

    def _run(*argv: str) -> tuple[int, str]:
        monkeypatch.setattr(sys, "argv", ["iltero", *argv])
        code = cli._run()
        captured = capsys.readouterr()
        return code, captured.out + captured.err

    return _run


def _document(out: Path, unit: str = "root") -> ResourceIdentities:
    path = out / "units" / unit / "resource-identities.json"
    return ResourceIdentities.model_validate(json.loads(path.read_text(encoding="utf-8")))


def test_every_resource_of_the_state_is_listed_with_why_it_is_not_resolved(run: Run, tmp_path: Path) -> None:
    out = tmp_path / "out"
    code, output = run("identity", "extract", "--state", str(STATE), "--out", str(out))
    assert code == ExitCode.OK, output
    document = _document(out)
    assert document.unit == "root" and document.resolved == [] and len(document.unresolved) == 8
    assert [r.supported_resource_types for r in document.resolvers] == [
        ["iam_role", "kms_key", "rds_instance", "s3_bucket", "security_group"]
    ]
    assert document.sources.plan is None and document.removed is None
    assert (document.metadata.generator.name, document.metadata.generator.version) == ("iltero", __version__)
    assert "0 resolved, 8 unresolved" in output and "no_resolver: 8" in output
    assert "did not check which objects left the state" in output


def test_the_document_names_the_state_it_was_read_from(run: Run, tmp_path: Path) -> None:
    out = tmp_path / "out"
    code, output = run("identity", "extract", "--state", str(STATE), "--out", str(out))
    assert code == ExitCode.OK, output
    # The document is written beside a record. Like a local run, it names the state by the digest of the
    # state as the project's redaction policy leaves it, here the default policy, never by a digest of its bytes.
    named = _document(out).sources.state
    expected = tool_run_state(load_state(STATE)).digest
    assert (named.digest, named.digest_version) == (expected.value, expected.version)


def test_no_value_from_the_state_is_written(run: Run, tmp_path: Path) -> None:
    out = tmp_path / "out"
    code, output = run("identity", "extract", "--state", str(APPLY / "create.state.json"), "--out", str(out))
    assert code == ExitCode.OK, output
    written = (out / "units" / "root" / "resource-identities.json").read_text(encoding="utf-8")
    state = json.loads((APPLY / "create.state.json").read_text(encoding="utf-8"))
    password = next(
        r["values"]["result"]
        for r in state["values"]["root_module"]["resources"]
        if r["address"] == "random_password.db"
    )
    assert password not in written and "bcrypt_hash" not in written


def test_the_unit_names_where_it_is_written(run: Run, tmp_path: Path) -> None:
    out = tmp_path / "out"
    code, _ = run("identity", "extract", "--state", str(STATE), "--out", str(out), "--unit", "network")
    assert code == ExitCode.OK and _document(out, "network").unit == "network"


def test_an_existing_document_is_never_replaced(run: Run, tmp_path: Path) -> None:
    out = tmp_path / "out"
    run("identity", "extract", "--state", str(STATE), "--out", str(out))
    code, output = run("identity", "extract", "--state", str(STATE), "--out", str(out))
    assert code == ExitCode.RECORD_NOT_SAVED and "already exists" in output


@pytest.mark.parametrize(
    ("argv", "expected", "message"),
    [
        (["--state", str(APPLY / "change.plan.json")], ExitCode.INVALID_INPUT, "This file is a plan, not a state"),
        (["--state", str(APPLY / "missing.json")], ExitCode.INVALID_INPUT, "missing.json"),
        (["--state", str(STATE), "--unit", "../x"], ExitCode.USAGE_ERROR, "--unit"),
    ],
    ids=["a plan given as a state", "no such file", "a unit name that is a path"],
)
def test_what_cannot_be_read_or_used_is_refused(
    run: Run, tmp_path: Path, argv: list[str], expected: int, message: str
) -> None:
    code, output = run("identity", "extract", *argv, "--out", str(tmp_path / "out"))
    assert code == expected and message in output


def test_a_state_that_is_not_json_is_refused(run: Run, tmp_path: Path) -> None:
    broken = tmp_path / "state.json"
    broken.write_text("{not json", encoding="utf-8")
    code, output = run("identity", "extract", "--state", str(broken), "--out", str(tmp_path / "out"))
    assert code == ExitCode.INVALID_INPUT and "not valid JSON" in output


@pytest.mark.skipif(sys.platform == "win32", reason="links and modes are POSIX here")
class TestFilesystem:
    def test_the_document_is_private(self, run: Run, tmp_path: Path) -> None:
        out = tmp_path / "out"
        run("identity", "extract", "--state", str(STATE), "--out", str(out))
        assert stat.S_IMODE((out / "units" / "root" / "resource-identities.json").stat().st_mode) == 0o600

    def test_a_link_where_the_document_goes_is_refused_and_nothing_is_written_through_it(
        self, run: Run, tmp_path: Path
    ) -> None:
        out = tmp_path / "out"
        (out / "units" / "root").mkdir(parents=True)
        target = tmp_path / "elsewhere.json"
        (out / "units" / "root" / "resource-identities.json").symlink_to(target)
        code, _ = run("identity", "extract", "--state", str(STATE), "--out", str(out))
        assert code == ExitCode.RECORD_NOT_SAVED and not target.exists()

    def test_a_link_in_place_of_the_units_directory_is_refused(self, run: Run, tmp_path: Path) -> None:
        out = tmp_path / "out"
        (out / "units").mkdir(parents=True)
        (tmp_path / "elsewhere").mkdir()
        (out / "units" / "root").symlink_to(tmp_path / "elsewhere")
        code, _ = run("identity", "extract", "--state", str(STATE), "--out", str(out))
        assert code == ExitCode.RECORD_NOT_SAVED and not list((tmp_path / "elsewhere").iterdir())

    def test_a_state_given_as_a_link_is_refused(self, run: Run, tmp_path: Path) -> None:
        link = tmp_path / "state.json"
        link.symlink_to(STATE)
        code, _ = run("identity", "extract", "--state", str(link), "--out", str(tmp_path / "out"))
        assert code == ExitCode.INVALID_INPUT


def test_an_out_directory_inside_the_scratch_directory_is_refused(run: Run, tmp_path: Path) -> None:
    code, _ = run("identity", "extract", "--state", str(STATE), "--out", str(tmp_path / "state" / "out"))
    assert code == ExitCode.USAGE_ERROR


def _named_state(out: Path) -> tuple[str, str]:
    state = _document(out).sources.state
    return state.digest, state.digest_version


def test_outside_a_project_the_state_is_named_under_the_default_policy(
    run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (elsewhere := tmp_path / "elsewhere").mkdir()
    monkeypatch.chdir(elsewhere)
    code, output = run("identity", "extract", "--state", str(STATE), "--out", str(tmp_path / "out"))
    assert code == ExitCode.OK, output
    expected = digested(TOOL_RUN_DIGESTS, load_state(STATE), policy_from_config(None), named="state").digest
    assert _named_state(tmp_path / "out") == (expected.value, expected.version)


def test_in_a_project_the_state_is_named_under_the_project_s_redaction_policy(
    run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A project that hides more names the same state by another digest, the one its records name it by."""
    project = git_project(tmp_path / "project")
    config = project / ".iltero" / "config.yml"
    config.write_text(config.read_text().replace("additional_paths: []", "additional_paths: [input]"), encoding="utf-8")
    monkeypatch.chdir(project)
    code, output = run("identity", "extract", "--state", str(STATE), "--out", str(tmp_path / "out"))
    assert code == ExitCode.OK, output
    policy = policy_from_config(RedactionConfig(additional_paths=["input"], exempt_paths=[]))
    expected = digested(TOOL_RUN_DIGESTS, load_state(STATE), policy, named="state").digest
    default = digested(TOOL_RUN_DIGESTS, load_state(STATE), policy_from_config(None), named="state").digest
    assert _named_state(tmp_path / "out") == (expected.value, expected.version) and expected != default


def test_a_state_the_cli_cannot_redact_is_refused(run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (elsewhere := tmp_path / "elsewhere").mkdir()
    monkeypatch.chdir(elsewhere)
    document = json.loads(STATE.read_bytes())
    document["another_key"] = True
    odd = tmp_path / "odd.state.json"
    odd.write_text(json.dumps(document), encoding="utf-8")
    code, output = run("identity", "extract", "--state", str(odd), "--out", str(tmp_path / "out"))
    assert code == ExitCode.INVALID_INPUT and "odd.state.json" in output, output
