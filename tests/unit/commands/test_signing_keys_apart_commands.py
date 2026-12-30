"""Every command that reads a file keeps a given signing keys file apart from it: exit 2 and "apart from records"."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from iltero import cli
from iltero.assurance.bundle.signing_keys import SIGNING_KEYS_FILE_SETTING, SigningKeysSource
from iltero.assurance.car.record_package import read_record, record_package_name, write_record_package
from iltero.core.exceptions import UsageError
from iltero.core.exit_codes import ExitCode
from tests.test_offline import ORGANIZATION
from tests.unit.assurance.car.conftest import sample_record_folder
from tests.unit.cloud.signing import signing_keys_bytes, write_signing_keys

SERVED = "iac/tracked_run_deployed.json"
LOCAL = "iac/local_run.json"
IMAGE = "sha256:" + "0" * 64


def _run(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, str]:
    monkeypatch.setattr("sys.argv", ["iltero", *args])
    code = cli._run()
    captured = capsys.readouterr()
    return code, " ".join((captured.out + captured.err).split())


def _refused(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], *args: str) -> None:
    code, said = _run(monkeypatch, capsys, *args)
    assert (code, "apart from records" in said) == (ExitCode.USAGE_ERROR, True), said


def _keys(folder: Path) -> str:
    folder.parent.mkdir(parents=True, exist_ok=True)
    return str(write_signing_keys(folder, signing_keys_bytes()))


def _file(path: Path) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{}")
    return str(path)


def _unit_record(tmp_path: Path) -> tuple[Path, Path]:
    """A unit folder of a run under ``--out``, whose files sit two folders up, and that ``--out`` folder."""
    record = sample_record_folder(LOCAL, tmp_path / "sample").parent
    out = tmp_path / "out"
    unit = out / "units" / "root"
    shutil.copytree(record, unit)
    (out / "run.json").write_text("{}")
    return unit, out


@pytest.mark.parametrize(
    "command",
    [["record", "verify"], ["record", "report"], ["record", "scope"], ["record", "replay"]],
    ids=["verify", "report", "scope", "replay"],
)
def test_a_record_command_keeps_the_file_apart_from_the_folder_of_the_record_s_files(
    command: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    unit, out = _unit_record(tmp_path)
    more = ["--stage", "plan"] if command[1] == "scope" else []
    _refused(monkeypatch, capsys, *command, str(unit), *more, "--signing-keys-file", _keys(out / "elsewhere"))


@pytest.mark.parametrize("command", ["verify", "report"])
def test_a_record_command_keeps_the_file_apart_from_the_statement_given(
    command: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    record = sample_record_folder(LOCAL, tmp_path / "sample").parent
    statement = _file(tmp_path / "statements" / "statement.json")
    keys = _keys(tmp_path / "statements")
    _refused(monkeypatch, capsys, "record", command, str(record), "--statement", statement, "--signing-keys-file", keys)


def test_record_verify_keeps_the_file_apart_from_the_statement_it_picks_up_beside_a_package(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = sample_record_folder(LOCAL, tmp_path / "sample")
    car, _ = read_record(path)
    package = tmp_path / "received" / record_package_name(car)
    write_record_package(car, source_root=path.parent, dest=package)
    _file(tmp_path / "received" / "run-statement.json")
    keys = _keys(tmp_path / "received")
    _refused(monkeypatch, capsys, "record", "verify", str(package), "--signing-keys-file", keys)


@pytest.mark.parametrize("read", ["package", "--run-list", "--cited-files", "--out"])
def test_audit_package_keeps_the_file_apart_from_what_it_reads_and_writes(
    read: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    keys = _keys(tmp_path / "shared")
    place = tmp_path / ("shared" if read == "package" else "packages")
    args = ["audit", "package", _file(place / "package.tar.gz")]
    if read == "--run-list":
        args += [read, _file(tmp_path / "shared" / "list.json")]
    elif read != "package":
        args += [read, str(tmp_path / "shared")]
    _refused(monkeypatch, capsys, *args, "--signing-keys-file", keys)


@pytest.mark.parametrize("read", ["list", "--run-statement", "--record", "record folder"])
def test_audit_runs_keeps_the_file_apart_from_what_it_reads(
    read: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    keys = _keys(tmp_path / "shared")
    args = ["audit", "runs", _file(tmp_path / ("shared" if read == "list" else "lists") / "list.json")]
    args += ["--organization", ORGANIZATION]
    if read == "--run-statement":
        args += [read, _file(tmp_path / "shared" / "statement.json")]
    elif read == "--record":
        args += [read, _file(tmp_path / "shared" / "car.json")]
    elif read == "record folder":
        # The file sits above the unit folder given, in the folder that holds the record's files.
        unit, out = _unit_record(tmp_path)
        args += ["--record", str(unit)]
        keys = _keys(out / "elsewhere")
    _refused(monkeypatch, capsys, *args, "--signing-keys-file", keys)


@pytest.mark.parametrize("option", ["--package", "--record"])
def test_storage_fetch_keeps_the_file_apart_from_what_it_reads(
    option: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    given = _file(tmp_path / "shared" / "given")
    args = ["storage", "fetch", "--from", "s3://bucket/kept/", "--out", str(tmp_path / "out"), option, given]
    keys = _keys(tmp_path / "shared")
    if option == "--record":
        # The option is refused with --record, so the file is given by the variable.
        monkeypatch.setenv(SIGNING_KEYS_FILE_SETTING, keys)
        _refused(monkeypatch, capsys, *args)
    else:
        _refused(monkeypatch, capsys, *args, "--signing-keys-file", keys)


def test_storage_fetch_keeps_the_file_apart_from_the_folder_of_a_record_s_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    unit, out = _unit_record(tmp_path)
    monkeypatch.setenv(SIGNING_KEYS_FILE_SETTING, _keys(out / "elsewhere"))
    args = ["storage", "fetch", "--from", "s3://bucket/kept/", "--out", str(tmp_path / "fetched")]
    _refused(monkeypatch, capsys, *args, "--record", str(unit / "car.json"))


def test_record_report_keeps_the_file_apart_from_where_it_writes_the_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    record = sample_record_folder(LOCAL, tmp_path / "sample").parent
    keys = _keys(tmp_path / "reports" / "keys")
    args = ["record", "report", str(record), "--out", str(tmp_path / "reports")]
    _refused(monkeypatch, capsys, *args, "--signing-keys-file", keys)


@pytest.mark.parametrize("read", ["--manifest", "--record", "--statement", "--expectations"])
def test_image_admission_check_keeps_the_file_apart_from_each_file(
    read: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    args = ["image", "admission", "check", "--image", IMAGE]
    for option in ("--manifest", "--record", "--statement", "--expectations"):
        folder = tmp_path / ("shared" if option == read else option.strip("-"))
        args += [option, _file(folder / "given.json")]
    _refused(monkeypatch, capsys, *args, "--signing-keys-file", _keys(tmp_path / "shared"))


def test_a_file_in_the_repository_of_the_configuration_is_refused_in_ci(tmp_path: Path) -> None:
    """``--config`` may name a project outside the current folder's repository."""
    project = tmp_path / "project"
    (project / ".iltero").mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(project)], check=True)  # noqa: S603, S607 - a local repository
    keys = write_signing_keys(project / "keys", signing_keys_bytes())
    source = SigningKeysSource(keys, option_offered=True, config_file=project / ".iltero" / "config.yml")
    with pytest.raises(UsageError, match="Keep the file outside the repository"):
        source.refuse_inside_the_repository()


def test_a_command_refuses_a_file_in_the_repository_of_the_configuration_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    project = tmp_path / "project"
    (project / ".iltero").mkdir(parents=True)
    subprocess.run(["git", "init", "-q", str(project)], check=True)  # noqa: S603, S607 - a local repository
    config = _file(project / ".iltero" / "config.yml")
    record = sample_record_folder(LOCAL, tmp_path / "sample").parent
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    args = ["record", "report", str(record), "--config", config, "--signing-keys-file", _keys(project / "keys")]
    code, said = _run(monkeypatch, capsys, *args)
    assert (code, "Keep the file outside the repository" in said) == (ExitCode.USAGE_ERROR, True), said
