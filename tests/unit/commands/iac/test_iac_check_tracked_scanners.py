"""The plan stage of a run the server opened runs the pinned scanners its run settings require, and keeps their reports
as reports the CLI ran."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.scanners import SCANNER_PIN

from iltero.assurance.evaluation.opa_binary import host_platform
from iltero.assurance.iac.run import plan_inputs
from iltero.assurance.scanners.pinned import Host, InstalledScanner
from iltero.cloud.iac import session
from iltero.core.exceptions import EvaluatorError
from iltero.core.exit_codes import ExitCode
from iltero.core.fs import sha256_of
from iltero.core.subprocess import THIS_INTERPRETER
from tests.conftest import FIXTURES
from tests.unit.assurance.scanners.pinned.fakes import checkov_packages
from tests.unit.commands.iac.test_iac_check_tracked import PLAN, Tracked, _head, _terms

CHECKOV_ONLY = [{"any_of": ["checkov"]}]


def _report(tmp_path: Path) -> Path:
    """What the pinned Checkov would write for the plan: the captured report, naming the pinned release."""
    document = json.loads((FIXTURES / "iac" / "scanners" / "checkov-terraform-plan.json").read_bytes())
    document["summary"]["checkov_version"] = SCANNER_PIN.python_packages["checkov"].version
    report = tmp_path / "pinned-checkov-report.json"
    report.write_text(json.dumps(document), encoding="utf-8")
    return report


def _stand_in(tmp_path: Path) -> InstalledScanner:
    """This interpreter, started by the pinned Checkov run, writing the report, as the pinned Checkov for this
    machine's platform."""
    locks = [lock for lock in SCANNER_PIN.python_packages["checkov"].locks if lock.platform == host_platform()]
    if not locks:
        pytest.skip(f"the pin has no Checkov lock for {host_platform()}")
    lock = locks[0]
    main = f"import sys; sys.stdout.write(open({str(_report(tmp_path))!r}).read())"
    packages = checkov_packages(tmp_path / "stand-in-packages", main)
    return InstalledScanner(
        tool="checkov",
        version=SCANNER_PIN.python_packages["checkov"].version,
        digest=lock.sha256,
        platform=lock.platform,
        python_version=lock.python_version,
        program=THIS_INTERPRETER,
        program_sha256=sha256_of(THIS_INTERPRETER),
        run_values={"packages_folder": str(packages)},
        run_file_names={},
        exit_codes_when_ran=frozenset({0, 1}),
    )


class _Cache:
    """Stands in for the cache: hands out the stand-in scanner, or refuses as a missing one would."""

    def __init__(self, scanner: InstalledScanner | None) -> None:
        self.scanner = scanner
        self.asked: list[str] = []

    def installed(self, host: Host, cache_root: Path) -> InstalledScanner:
        self.asked.append(str(cache_root))
        if self.scanner is None:
            raise EvaluatorError("the pinned Checkov is not installed in the cache")
        return self.scanner


@pytest.fixture
def tracked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Tracked:
    monkeypatch.setenv("ILTERO_CACHE_DIR", str(tmp_path / "cache"))
    return Tracked(tmp_path, monkeypatch, capsys)


def _with_cache(tracked: Tracked, scanner: InstalledScanner | None) -> _Cache:
    cache = _Cache(scanner)
    tracked.monkeypatch.setattr(plan_inputs, "pinned_scanner", lambda tool: cache)
    return cache


@pytest.mark.xfail(
    strict=True,
    reason="the plan stage of a run the server opened sends the kept plan and reports with its record, which this CLI "
    "does not do yet, so its upload stops with exit 7",
)
def test_the_plan_stage_keeps_the_report_of_the_pinned_scanner_it_ran(tracked: Tracked) -> None:
    scanner = _stand_in(tracked.tmp_path)
    _with_cache(tracked, scanner)
    tracked.serve_terms(_terms(_head(tracked.project), scanner_requirements=CHECKOV_ONLY))
    code, output = tracked.tracked()
    assert code in (ExitCode.OK, ExitCode.ASSERTION_FAILED, ExitCode.COVERAGE_GAP), output
    scanners = tracked.record().stages[Stage.PLAN].scanners
    assert scanners is not None
    (report,) = scanners.reports
    assert (report.tool, report.ran_by, report.tool_version) == ("checkov", "iltero_cli", scanner.version)


def test_a_required_scanner_missing_from_the_cache_stops_the_stage_with_exit_4(tracked: Tracked) -> None:
    _with_cache(tracked, None)
    tracked.serve_terms(_terms(_head(tracked.project), scanner_requirements=CHECKOV_ONLY))
    code, output = tracked.tracked()
    assert code == ExitCode.EVALUATOR_ERROR and "not installed" in output, output
    assert not (tracked.tmp_path / "out" / "units" / "root" / "car.json").exists()


def test_a_run_that_requires_no_scanner_never_reads_the_cache(tracked: Tracked) -> None:
    cache = _with_cache(tracked, None)
    tracked.serve_terms(_terms(_head(tracked.project)))
    code, output = tracked.tracked()
    assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP), output
    assert cache.asked == []


def test_scanners_only_run_in_a_run_the_server_opened(tracked: Tracked) -> None:
    """A local run reads the reports the pipeline gives, and never the cache."""
    cache = _with_cache(tracked, None)
    tracked.unlink()
    code, output = tracked.run()
    assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP), output
    assert cache.asked == []


def test_a_pre_deploy_stage_runs_no_scanner_and_never_reads_the_cache(tracked: Tracked) -> None:
    """Only the plan stage runs the scanners. A later stage of the same run takes the requirements and runs nothing."""
    cache = _with_cache(tracked, None)
    code, output = tracked.tracked()
    assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP), output
    tracked.serve_terms(_terms(_head(tracked.project), stage="pre_deploy", scanner_requirements=CHECKOV_ONLY))
    code, output = tracked.tracked(stage=("--stage", "pre_deploy", "--plan", str(PLAN)))
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.INDETERMINATE), output
    assert cache.asked == []


def _letting_a_path_through(tracked: Tracked) -> None:
    config = tracked.project / ".iltero" / "config.yml"
    allowed = 'exempt_paths: [{path: "tags", reason: "public"}]'
    before = config.read_text(encoding="utf-8")
    assert "exempt_paths: []" in before
    config.write_text(before.replace("exempt_paths: []", allowed), encoding="utf-8")


def test_a_scanning_plan_stage_refuses_a_path_let_through_redaction_with_exit_2(tracked: Tracked) -> None:
    """A record of a run the server opened exempts no path from its redaction policy, and the scanners never start."""
    cache = _with_cache(tracked, _stand_in(tracked.tmp_path))
    _letting_a_path_through(tracked)
    tracked.serve_terms(_terms(_head(tracked.project), scanner_requirements=CHECKOV_ONLY))
    code, output = tracked.tracked()
    assert code == ExitCode.USAGE_ERROR and "redaction.exempt_paths" in output, output
    assert cache.asked == []


def test_a_plan_stage_that_reads_no_scanner_report_also_refuses_a_path_let_through_redaction(
    tracked: Tracked,
) -> None:
    """The rule holds in every stage of a run the server opened, whether or not it reads scanner reports."""
    _letting_a_path_through(tracked)
    tracked.serve_terms(_terms(_head(tracked.project)))
    code, output = tracked.tracked()
    assert code == ExitCode.USAGE_ERROR and "redaction.exempt_paths" in output, output


def test_a_scanning_stage_the_server_served_no_mapping_stops_with_exit_9(tracked: Tracked) -> None:
    """The stage never falls back to the mapping the CLI ships, whatever left the served one out."""
    _with_cache(tracked, _stand_in(tracked.tmp_path))
    tracked.serve_terms(_terms(_head(tracked.project), scanner_requirements=CHECKOV_ONLY))
    tracked.monkeypatch.setattr(session, "_runs_scanners", lambda stage, answer: False)
    code, output = tracked.tracked()
    assert code == ExitCode.INTEGRITY_FAILED and "sent it no scanner check mapping" in output, output


def test_a_scanning_stage_with_no_evaluator_stops_with_exit_4_before_it_keeps_a_file(tracked: Tracked) -> None:
    """Its record would have to name the served bundle, and a stage with no evaluator names none."""
    cache = _with_cache(tracked, _stand_in(tracked.tmp_path))
    tracked.serve_terms(_terms(_head(tracked.project), scanner_requirements=CHECKOV_ONLY))
    code, output = tracked.tracked()
    assert code == ExitCode.EVALUATOR_ERROR and "so it requires the pinned evaluator" in output, output
    assert not (tracked.tmp_path / "out" / "units" / "root" / "artifacts").exists()
    # The scanner was found once, when the stage was set up, and never started.
    assert len(cache.asked) == 1
