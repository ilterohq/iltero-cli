"""What ``iltero iac runtime check`` refuses before it asks the server for anything."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from iltero.assurance.iac.adapters.scanners import prowler
from iltero.core.exit_codes import ExitCode
from tests.unit.assurance.iac.runtime.check.conftest import as_the_tracked_samples  # noqa: F401 - a fixture
from tests.unit.commands.iac.runtime_job import RuntimeJob

pytestmark = pytest.mark.usefixtures("as_the_tracked_samples")

Prepare = Callable[[RuntimeJob, pytest.MonkeyPatch], list[str]]


@pytest.fixture
def job(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> RuntimeJob:
    return RuntimeJob(tmp_path, monkeypatch, capsys, units=True)


def _given(job: RuntimeJob) -> list[str]:
    return ["--scanner-report", str(job.report()), "--upload"]


def _without(argv: list[str], option: str) -> list[str]:
    at = argv.index(option)
    return argv[:at] + argv[at + 2 :]


def _neither_report(job: RuntimeJob, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    return job.arguments("--upload")


def _both_reports(job: RuntimeJob, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    return job.arguments(*_given(job), "--scanner-wrote-no-report")


def _no_upload(job: RuntimeJob, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    return job.arguments("--scanner-report", str(job.report()))


def _no_environment(job: RuntimeJob, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    return _without(job.arguments(*_given(job)), "--environment")


def _no_link(job: RuntimeJob, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    (job.project / ".iltero" / "config.yml").unlink()
    return job.arguments(*_given(job))


def _not_in_ci(job: RuntimeJob, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    for name in ("GITHUB_ACTIONS", "CI"):
        monkeypatch.delenv(name, raising=False)
    return job.arguments(*_given(job))


def _no_runtime_reader(job: RuntimeJob, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    argv = job.arguments("--scanner-wrote-no-report", "--upload")
    argv[argv.index("prowler")] = "checkov"
    return argv


def _store(job: RuntimeJob, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    return job.arguments(*_given(job), "--store")


def _exempt_paths(job: RuntimeJob, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    config = job.project / ".iltero" / "config.yml"
    config.write_text(
        config.read_text(encoding="utf-8") + "redaction:\n  exempt_paths: ['resources.name']\n", encoding="utf-8"
    )
    return job.arguments(*_given(job))


def _used_out_folder(job: RuntimeJob, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    job.out.mkdir()
    (job.out / "run.json").write_text("{}", encoding="utf-8")
    return job.arguments(*_given(job))


def _files_left_for_another_unit(job: RuntimeJob, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    left = job.out / "units" / "payments"
    left.mkdir(parents=True)
    (left / "car.json").write_text("{}", encoding="utf-8")
    return job.arguments(*_given(job))


def _keys_file_under_out(job: RuntimeJob, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    job.out.mkdir()
    monkeypatch.setenv("ILTERO_SIGNING_KEYS_FILE", str(job.out / "keys.json"))
    return job.arguments(*_given(job))


def _units_file_that_cannot_be_read(job: RuntimeJob, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    (job.project / ".iltero" / "units.json").write_text("{", encoding="utf-8")
    return job.arguments(*_given(job))


@pytest.mark.parametrize(
    "prepare",
    [
        _neither_report,
        _both_reports,
        _no_upload,
        _no_environment,
        _no_link,
        _not_in_ci,
        _no_runtime_reader,
        _store,
        _exempt_paths,
        _used_out_folder,
        _files_left_for_another_unit,
        _keys_file_under_out,
        _units_file_that_cannot_be_read,
    ],
)
def test_a_usage_problem_exits_2_and_sends_nothing(
    job: RuntimeJob, monkeypatch: pytest.MonkeyPatch, prepare: Prepare
) -> None:
    ran = job.run(prepare(job, monkeypatch))
    assert ran.code == ExitCode.USAGE_ERROR, ran.out + ran.err
    assert job.server.requests == []


def test_a_missing_upload_says_why_it_is_needed(job: RuntimeJob, monkeypatch: pytest.MonkeyPatch) -> None:
    ran = job.run(_no_upload(job, monkeypatch))
    assert "recorded only in a run on the server" in ran.err


@pytest.mark.parametrize(
    "content",
    [b"not json", b"{}", b'[{"a": 1, "a": 2}]', b"[{}]"],
    ids=["not JSON", "not a list", "a key twice", "not a Prowler finding"],
)
def test_a_bad_report_exits_5_and_sends_nothing(job: RuntimeJob, content: bytes) -> None:
    report = job.tmp_path / "report.ocsf.json"
    report.write_bytes(content)
    ran = job.run(job.arguments("--scanner-report", str(report), "--upload"))
    assert ran.code == ExitCode.INVALID_INPUT, ran.out + ran.err
    assert job.server.requests == []


def test_a_report_over_the_size_limit_exits_5_and_sends_nothing(
    job: RuntimeJob, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(prowler, "MAX_GIVEN_BYTES", 10)
    ran = job.check()
    assert ran.code == ExitCode.INVALID_INPUT, ran.out + ran.err
    assert job.server.requests == []


def test_a_report_file_name_a_record_cannot_hold_sends_nothing(job: RuntimeJob) -> None:
    report = job.report().rename(job.tmp_path / "report\u2215one.json")
    ran = job.run(job.arguments("--scanner-report", str(report), "--upload"))
    assert ran.code in (ExitCode.USAGE_ERROR, ExitCode.INVALID_INPUT), ran.out + ran.err
    assert job.server.requests == []
