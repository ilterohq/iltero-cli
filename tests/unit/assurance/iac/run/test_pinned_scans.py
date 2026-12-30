"""Running an installed pinned scanner on a plan in an empty working folder."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest
from iltero_schemas.canonical import digest
from iltero_schemas.models.iac.scanner_tools import IAC_SCANNER_TOOLS
from iltero_schemas.scanners import (
    IAC_SCANNER_RUNS,
    iac_scanner_configuration_digest,
    parse_scanner_run,
)

from iltero.assurance.iac.run import pinned_scans
from iltero.assurance.iac.run.pinned_scans import (
    SCANS_FOLDER,
    pinned_plan_run,
    plan_run_values,
    scan_plan,
    scan_plan_with_each,
    what_ran,
)
from iltero.assurance.scanners.pinned import InstalledScanner
from iltero.assurance.scanners.pinned.checkov import PinnedCheckov
from iltero.assurance.scanners.pinned.filling import fill_scanner_run
from iltero.assurance.scanners.pinned.signed_program import PinnedSignedProgram
from iltero.assurance.scanners.pinned.trivy import TRIVY
from iltero.core.exceptions import EvaluatorError, IntegrityError
from iltero.core.fs import sha256_of
from iltero.core.subprocess import THIS_INTERPRETER
from tests.unit.assurance.scanners.pinned.fakes import (
    HOST,
    checkov_packages,
    checkov_release,
    lock_text,
    sha,
    signed_program_archive,
    signed_program_release,
    wheel,
)

PLAN = b'{"format_version": "1.2"}'
# A stand-in for Checkov: it writes, as its report, the arguments it got, where it ran and the environment it saw.
_ECHO = (
    "import json, os, sys; "
    "print(json.dumps({'argv': sys.argv[1:], 'cwd': os.getcwd(), 'environment': sorted(os.environ), "
    "'plan': open(sys.argv[sys.argv.index('-f') + 1]).read()}))"
)


def _python(tmp_path: Path, script: str) -> InstalledScanner:
    """This interpreter, started by the pinned Checkov run, with ``script`` as Checkov's main module."""
    packages = checkov_packages(tmp_path / "stand-in" / hashlib.sha256(script.encode()).hexdigest()[:8], script)
    return InstalledScanner(
        tool="checkov",
        version="3.4.3",
        digest="a" * 64,
        platform="linux-x86_64",
        python_version="cp313",
        program=THIS_INTERPRETER,
        program_sha256=sha256_of(THIS_INTERPRETER),
        run_values={"packages_folder": str(packages)},
        run_file_names={},
        exit_codes_when_ran=frozenset({0, 1}),
    )


def _work(tmp_path: Path) -> Path:
    work = tmp_path / "work"
    work.mkdir(mode=0o700)
    return work


def test_checkov_reads_a_copy_of_the_plan_in_an_empty_folder_with_only_the_run_s_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("AWS_ACCESS_KEY_ID", "GITHUB_TOKEN", "PYTHONPATH"):
        monkeypatch.setenv(name, "from the job")
    work = _work(tmp_path)
    report = json.loads(scan_plan(_python(tmp_path, _ECHO), PLAN, work).read_bytes())
    assert report["argv"][2:] == ["--framework", "terraform_plan", "-o", "json", "--skip-download"]
    assert report["plan"] == PLAN.decode()
    assert Path(report["cwd"]).resolve() == (work / "working_folder").resolve()
    pinned = IAC_SCANNER_RUNS["checkov"]["plan"].environment_on(sys.platform == "win32")
    assert set(pinned) <= set(report["environment"])
    assert not {"AWS_ACCESS_KEY_ID", "GITHUB_TOKEN", "PYTHONPATH"} & set(report["environment"])
    assert list((work / "working_folder").iterdir()) == []


def test_a_pinned_run_naming_a_place_the_cli_cannot_fill_stops_the_stage_with_exit_4(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    raw = {
        "arguments": ["{input_file}", "{proxy_address}", "{packages_folder}"],
        "environment": {},
        "posix_environment": {},
        "windows_environment": {},
        "files": {},
        "working_folder": "{working_folder}",
        "working_folder_files": {},
        "output_files": [],
        "database_files": [],
        "standard_output": "json_report",
        "network": "not_blocked",
    }
    monkeypatch.setattr(pinned_scans, "IAC_SCANNER_RUNS", {"checkov": {"plan": parse_scanner_run(raw, "checkov.plan")}})
    with pytest.raises(EvaluatorError, match="no value for proxy_address"):
        scan_plan(_python(tmp_path, _ECHO), PLAN, _work(tmp_path))


@pytest.mark.parametrize("role", ["input_file", "working_folder", "home_folder", "packages_path"])
def test_the_installed_copy_never_fills_a_role_the_cli_fills_or_the_run_does_not_name(
    tmp_path: Path, role: str
) -> None:
    stand_in = _python(tmp_path, _ECHO)
    scanner = InstalledScanner(
        **{**stand_in.__dict__, "run_values": {**stand_in.run_values, role: str(tmp_path / "x")}}
    )
    with pytest.raises(EvaluatorError, match=f"must not take from it: {role}"):
        scan_plan(scanner, PLAN, _work(tmp_path))


def _values_on_windows(tmp_path: Path, scanner: InstalledScanner) -> dict[str, str]:
    return plan_run_values(scanner, pinned_plan_run(scanner.tool), PLAN, _work(tmp_path), windows=True)


@pytest.mark.parametrize("value", [None, "Windows", "C:\\Windows;D:\\tools"])
def test_on_windows_a_missing_or_unusable_systemroot_stops_the_stage_with_exit_4(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: str | None
) -> None:
    if value is None:
        monkeypatch.delenv("SYSTEMROOT", raising=False)
    else:
        monkeypatch.setenv("SYSTEMROOT", value)
    with pytest.raises(EvaluatorError, match="SYSTEMROOT must name"):
        _values_on_windows(tmp_path, _python(tmp_path, _ECHO))


def test_on_windows_the_system_folder_comes_from_systemroot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SYSTEMROOT", "C:\\Windows")
    values = _values_on_windows(tmp_path, _python(tmp_path, _ECHO))
    assert values["system_root_folder"] == "C:\\Windows"


@pytest.mark.parametrize("name", ["../trivy.yaml", "a/b", "..", ""])
def test_a_run_file_name_that_is_not_one_plain_name_stops_the_stage_with_exit_4(tmp_path: Path, name: str) -> None:
    scanner = InstalledScanner(
        **{
            **_python(tmp_path, _ECHO).__dict__,
            "tool": "trivy",
            "run_values": {},
            "run_file_names": {"config_file": name},
        }
    )
    with pytest.raises(EvaluatorError, match="not a plain file name"):
        scan_plan(scanner, PLAN, _work(tmp_path))


@pytest.mark.parametrize("windows", [False, True])
def test_the_cli_can_fill_the_pinned_plan_run_of_every_scanner_it_installs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, windows: bool
) -> None:
    """A run the contract changes in a way the CLI cannot fill fails here, not in a pipeline."""
    monkeypatch.setenv("SYSTEMROOT", "C:\\Windows")
    downloads, cache = tmp_path / "downloads", tmp_path / "cache"
    downloads.mkdir()
    cache.mkdir(mode=0o700)
    archive = signed_program_archive(downloads / "trivy_0.76.2_Linux-64bit.tar.gz")
    files = {"checkov/__init__.py": b"", "checkov/main.py": b""}
    text = lock_text([wheel(downloads, "checkov", files)])
    installed = [
        PinnedSignedProgram("trivy", signed_program_release(archive), TRIVY).install(HOST, downloads, cache),
        PinnedCheckov(checkov_release(text), lambda _: text, THIS_INTERPRETER).install(HOST, downloads, cache),
    ]
    # Prowler's report is supplied by the pipeline, so the CLI never runs it.
    assert sorted(scanner.tool for scanner in installed) == sorted(set(IAC_SCANNER_TOOLS) - {"prowler"})
    for scanner in installed:
        run_of = pinned_plan_run(scanner.tool)
        work = tmp_path / "work" / scanner.tool
        work.mkdir(parents=True, mode=0o700)
        fill_scanner_run(run_of, plan_run_values(scanner, run_of, PLAN, work, windows), windows, scanner.tool, {})


def test_a_value_the_pinned_run_refuses_stops_the_stage_with_exit_4(tmp_path: Path) -> None:
    scanner = InstalledScanner(**{**_python(tmp_path, _ECHO).__dict__, "run_values": {"packages_folder": "-x"}})
    with pytest.raises(EvaluatorError, match="cannot prepare the pinned run"):
        scan_plan(scanner, PLAN, _work(tmp_path))


@pytest.mark.parametrize(
    ("script", "problem"),
    [
        ("import sys; sys.exit(2)", "failed with exit code 2"),
        ("print('not json')", "not JSON"),
        ("import sys; sys.stdout.write('x' * (33 * 1024 * 1024))", "wrote more than"),
    ],
)
def test_a_scanner_that_did_not_run_properly_stops_the_stage_with_exit_4(
    tmp_path: Path, script: str, problem: str
) -> None:
    with pytest.raises(EvaluatorError, match=problem):
        scan_plan(_python(tmp_path, script), PLAN, _work(tmp_path))


def test_checkov_exiting_1_for_a_failed_check_still_counts_as_a_run(tmp_path: Path) -> None:
    script = "import sys; print('{}'); sys.exit(1)"
    assert scan_plan(_python(tmp_path, script), PLAN, _work(tmp_path)).read_bytes().strip() == b"{}"


def test_a_program_whose_digest_changed_is_not_started(tmp_path: Path) -> None:
    scanner = _python(tmp_path, _ECHO)
    changed = InstalledScanner(**{**scanner.__dict__, "program_sha256": "0" * 64})
    with pytest.raises(IntegrityError, match="does not match the expected digest"):
        scan_plan(changed, PLAN, _work(tmp_path))


@pytest.mark.skipif(sys.platform == "win32", reason="the stand-in for Trivy is a shell script")
def test_trivy_reads_the_plan_with_an_empty_configuration_ignore_file_and_cache(tmp_path: Path) -> None:
    program = tmp_path / "bin" / "trivy"
    program.parent.mkdir(mode=0o700)
    program.write_bytes(b'#!/bin/sh\nprintf \'{"argv": "%s"}\' "$*"\n')
    program.chmod(0o700)
    scanner = InstalledScanner(
        tool="trivy",
        version="0.76.2",
        digest="b" * 64,
        platform="linux-x86_64",
        python_version=None,
        program=program,
        program_sha256=sha256_of(program),
        run_values={},
        run_file_names={"config_file": "trivy.yaml", "ignore_file": ".trivyignore"},
        exit_codes_when_ran=frozenset({0}),
    )
    work = _work(tmp_path)
    argv = json.loads(scan_plan(scanner, PLAN, work).read_bytes())["argv"].split()
    filled = {
        "cache_folder": str(work / "cache_folder"),
        "config_file": str(work / "files" / "trivy.yaml"),
        "ignore_file": str(work / "files" / ".trivyignore"),
        "input_file": str(work / "input" / "plan.json"),
    }
    assert argv == [argument.format(**filled) for argument in IAC_SCANNER_RUNS["trivy"]["plan"].arguments]
    for flag in ("--config", "--ignorefile"):
        assert Path(argv[argv.index(flag) + 1]).read_bytes() == b""
    assert list(Path(argv[argv.index("--cache-dir") + 1]).iterdir()) == []


def test_the_installed_checkov_starts_from_its_packages_under_this_interpreter(tmp_path: Path) -> None:
    downloads = tmp_path / "downloads"
    downloads.mkdir()
    main = b"import json, sys\nprint(json.dumps({'argv': sys.argv[1:], 'site': 'site' in sys.modules}))\nsys.exit(1)\n"
    wheels = [wheel(downloads, "checkov", {"checkov/__init__.py": b"", "checkov/main.py": main})]
    text = lock_text(wheels)
    checkov = PinnedCheckov(checkov_release(text), lambda _: text, THIS_INTERPRETER)
    cache = tmp_path / "cache"
    cache.mkdir(mode=0o700)
    checkov.install(HOST, downloads, cache)
    report = json.loads(scan_plan(checkov.installed(HOST, cache), PLAN, _work(tmp_path)).read_bytes())
    assert report["argv"][2:] == ["--framework", "terraform_plan", "-o", "json", "--skip-download"]
    assert report["site"] is False
    # Nothing was written into the packages folder, so it still matches the wheels.
    assert checkov.installed(HOST, cache).digest == sha(text)


def test_a_failure_message_never_shows_the_scanner_s_error_output(tmp_path: Path) -> None:
    script = "import sys; sys.stderr.write('password=hunter2'); sys.exit(2)"
    with pytest.raises(EvaluatorError) as raised:
        scan_plan(_python(tmp_path, script), PLAN, _work(tmp_path))
    assert "hunter2" not in raised.value.message


def _install(tmp_path: Path, cache: Path, main: bytes, extra: dict[str, bytes]) -> PinnedCheckov:
    downloads = tmp_path / "downloads"
    downloads.mkdir()
    files = {"checkov/__init__.py": b"", "checkov/main.py": main, **extra}
    text = lock_text([wheel(downloads, "checkov", files)])
    checkov = PinnedCheckov(checkov_release(text), lambda _: text, THIS_INTERPRETER)
    cache.mkdir(mode=0o700, parents=True)
    checkov.install(HOST, downloads, cache)
    return checkov


def test_a_package_never_stands_in_for_a_standard_module(tmp_path: Path) -> None:
    main = b"import json, sys\nprint(json.dumps({'json': json.__file__}))\n"
    checkov = _install(tmp_path, tmp_path / "cache", main, {"json.py": b"raise SystemExit('the package ran')\n"})
    report = json.loads(scan_plan(checkov.installed(HOST, tmp_path / "cache"), PLAN, _work(tmp_path)).read_bytes())
    assert "packages" not in report["json"]


@pytest.mark.skipif(sys.platform == "win32", reason="a backslash and a double quote cannot be in a Windows file name")
def test_a_packages_folder_whose_path_holds_quotes_and_a_backslash_is_found_exactly(tmp_path: Path) -> None:
    cache = tmp_path / 'it\'s "quoted" \\ here'
    main = b"import json, sys\nprint(json.dumps({'path': sys.path[-1]}))\n"
    checkov = _install(tmp_path, cache, main, {})
    report = json.loads(scan_plan(checkov.installed(HOST, cache), PLAN, _work(tmp_path)).read_bytes())
    (installed,) = (cache / "scanners" / "checkov").iterdir()
    assert report["path"] == str(installed / "packages")


def _plan_file(tmp_path: Path) -> Path:
    plan = tmp_path / "plan.json"
    plan.write_bytes(PLAN)
    return plan


def test_no_scanner_to_run_runs_nothing(tmp_path: Path) -> None:
    def installed(tool: str) -> InstalledScanner:
        raise AssertionError("no scanner is looked up")

    scans = scan_plan_with_each(
        [], installed, plan_file=tmp_path / "missing.json", plan_digest=digest(PLAN), scratch=_work(tmp_path)
    )
    assert scans == ()


def test_each_scanner_reads_the_bytes_the_stage_hashed_in_a_folder_of_its_own(tmp_path: Path) -> None:
    scratch = _work(tmp_path)
    (scan,) = scan_plan_with_each(
        ["checkov"],
        lambda tool: _python(tmp_path, _ECHO),
        plan_file=_plan_file(tmp_path),
        plan_digest=digest(PLAN),
        scratch=scratch,
    )
    assert json.loads(scan.report.read_bytes())["plan"] == PLAN.decode()
    assert scan.report.parent == scratch / SCANS_FOLDER / "checkov"


def test_a_plan_file_changed_after_the_stage_read_it_stops_with_exit_9(tmp_path: Path) -> None:
    with pytest.raises(IntegrityError, match="changed after the stage read it"):
        scan_plan_with_each(
            ["checkov"],
            lambda tool: _python(tmp_path, _ECHO),
            plan_file=_plan_file(tmp_path),
            plan_digest=digest(b"another plan"),
            scratch=_work(tmp_path),
        )


def test_each_scanner_is_checked_in_the_cache_just_before_it_starts(tmp_path: Path) -> None:
    """A copy changed after the stage's first check is refused rather than run."""
    started: list[str] = []

    def installed(tool: str) -> InstalledScanner:
        if tool == "trivy":
            raise IntegrityError("the copy of the pinned Trivy in the cache differs from the pinned release")
        started.append(tool)
        return _python(tmp_path, _ECHO)

    with pytest.raises(IntegrityError, match="differs from the pinned release"):
        scan_plan_with_each(
            ["checkov", "trivy"],
            installed,
            plan_file=_plan_file(tmp_path),
            plan_digest=digest(PLAN),
            scratch=_work(tmp_path),
        )
    assert started == ["checkov"]


def test_a_report_the_cli_ran_names_what_ran_once(tmp_path: Path) -> None:
    assert what_ran(_python(tmp_path, _ECHO)) == {
        "scanner_digest": "sha256:" + "a" * 64,
        "scanner_platform": "linux-x86_64",
        "python_version": "cp313",
        "configuration_digest": iac_scanner_configuration_digest("checkov", "plan"),
        "outbound_network": "not_blocked",
    }


def test_a_report_the_pipeline_gave_names_nothing_of_what_ran() -> None:
    assert set(what_ran(None).values()) == {None}
