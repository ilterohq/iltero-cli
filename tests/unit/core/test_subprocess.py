"""Spawning the programs the CLI runs: allowlist, trust, minimal environment, caps."""

from __future__ import annotations

import hashlib
import logging
import os
import sys
import time
from pathlib import Path
from typing import Any

import pytest

import iltero
from iltero.core import fs
from iltero.core import subprocess as sp
from iltero.core.ci.registry import _CI_INDICATORS
from iltero.core.exceptions import EvaluatorError, IntegrityError

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX paths, signals and rlimits")
PYTHON = sys.executable
PYTHON_NAME = Path(PYTHON).stem.lower() if sys.platform == "win32" else Path(PYTHON).name
# The interpreter's own file, which the name it was started as often links to.
REAL_PYTHON = os.path.realpath(PYTHON)
REAL_PYTHON_NAME = Path(REAL_PYTHON).stem.lower() if sys.platform == "win32" else Path(REAL_PYTHON).name
EXE = ".exe" if sys.platform == "win32" else ""


@pytest.fixture(autouse=True)
def _not_ci(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (*_CI_INDICATORS, "GITHUB_ACTIONS", "ILTERO_REFUSE_UNTRUSTED_PROGRAMS"):
        monkeypatch.delenv(name, raising=False)


def _spawn(argv: list[str], scratch: Path) -> sp.Completed:
    """Attempt a spawn with the smallest caps; used where the spawn itself is expected to be refused."""
    return sp.run(
        argv, env={}, cwd=scratch, timeout_seconds=1, mem_bytes=None, max_stdout=1, max_stderr=1, expected_sha256=None
    )


def _run(code: str, scratch: Path, **overrides: Any) -> sp.Completed:
    options: dict[str, Any] = {
        "env": sp.minimal_env(home=scratch, tmp=scratch),
        "cwd": scratch,
        "timeout_seconds": 30,
        "mem_bytes": None,
        "max_stdout": 64 * 1024,
        "max_stderr": 64 * 1024,
        "expected_sha256": None,
    }
    options.update(overrides)
    return sp.run([PYTHON, "-c", code], **options)


class TestAllowlist:
    @pytest.mark.parametrize("name", ["opa", "git"])
    def test_known_binaries_pass(self, name: str) -> None:
        sp.assert_known_binary(name)

    @pytest.mark.parametrize("name", ["curl", "terraform", "checkov", "OPA", "opa2", ""])
    def test_anything_else_is_refused(self, name: str) -> None:
        with pytest.raises(ValueError):
            sp.assert_known_binary(name)

    def test_allowlist_is_immutable(self) -> None:
        assert isinstance(sp.KNOWN_BINARIES, frozenset)
        # The policy evaluator, git, the pinned Trivy and Grype, and this interpreter, which runs the pinned Checkov.
        assert sp.KNOWN_BINARIES == {"opa", "git", "trivy", "grype", PYTHON_NAME, REAL_PYTHON_NAME}

    @pytest.mark.parametrize("name", sorted(sp.PINNED_PROGRAM_NAMES))
    def test_a_pinned_scanner_program_is_never_looked_up_on_a_path(self, name: str) -> None:
        with pytest.raises(ValueError, match="never looked up"):
            sp.locate(name)

    @pytest.mark.parametrize("name", sorted(sp.PINNED_PROGRAM_NAMES))
    def test_a_pinned_scanner_program_never_runs_without_its_digest(self, name: str, scratch: Path) -> None:
        with pytest.raises(ValueError, match="runs only as the pinned copy"):
            sp.run(
                [name + EXE],
                env={},
                cwd=scratch,
                timeout_seconds=5,
                mem_bytes=None,
                max_stdout=1,
                max_stderr=1,
                expected_sha256=None,
            )

    def test_run_refuses_an_unknown_program(self, scratch: Path) -> None:
        with pytest.raises(ValueError):
            sp.run(
                ["/usr/bin/curl", "x"],
                env={},
                cwd=scratch,
                timeout_seconds=1,
                mem_bytes=None,
                max_stdout=1,
                max_stderr=1,
                expected_sha256=None,
            )

    def test_this_interpreter_is_a_known_program_because_it_runs_the_pinned_checkov(self) -> None:
        sp.assert_known_binary(PYTHON_NAME)

    def test_run_refuses_an_untrusted_path_in_strict_mode(self, scratch: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("ILTERO_REFUSE_UNTRUSTED_PROGRAMS", "1")
        untrusted = scratch / f"opa{EXE}"
        untrusted.write_bytes(b"")
        with pytest.raises(EvaluatorError, match="location the CLI does not trust"):
            sp.run(
                [str(untrusted)],
                env={},
                cwd=scratch,
                timeout_seconds=1,
                mem_bytes=None,
                max_stdout=1,
                max_stderr=1,
                expected_sha256=None,
            )

    @pytest.mark.skipif(sys.platform != "win32", reason="Windows executable images")
    def test_only_exe_images_qualify_on_windows(self, scratch: Path) -> None:
        with pytest.raises(ValueError, match="executable image"):
            sp.run(
                [str(scratch / "git.bat")],
                env={},
                cwd=scratch,
                timeout_seconds=1,
                mem_bytes=None,
                max_stdout=1,
                max_stderr=1,
                expected_sha256=None,
            )


class TestStrictMode:
    def test_off_by_default(self) -> None:
        assert sp.refuse_untrusted_programs() is False

    def test_on_in_ci(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("GITHUB_ACTIONS", "true")
        assert sp.refuse_untrusted_programs() is True

    def test_on_for_the_literal_one(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("ILTERO_REFUSE_UNTRUSTED_PROGRAMS", "1")
        assert sp.refuse_untrusted_programs() is True

    @pytest.mark.parametrize("value", ["true", "on", "yes", "TRUE", "Y", "", " 1"])
    def test_strict_only_triggers_on_exact_value_1(self, monkeypatch: pytest.MonkeyPatch, value: str) -> None:
        """Nothing is coerced: a future truthy-string assumption cannot relax the trigger."""
        monkeypatch.setenv("ILTERO_REFUSE_UNTRUSTED_PROGRAMS", value)
        assert sp.refuse_untrusted_programs() is False


class TestExecutableTrust:
    @pytest.fixture(autouse=True)
    def _strict(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("ILTERO_REFUSE_UNTRUSTED_PROGRAMS", "1")

    @posix_only
    @pytest.mark.parametrize("path", ["/usr/local/bin/opa", "/opt/homebrew/bin/opa", "/nix/store/abc/bin/git"])
    def test_trusted_prefix_is_silent(self, caplog: pytest.LogCaptureFixture, path: str) -> None:
        caplog.set_level(logging.WARNING, logger="iltero.core.subprocess")
        sp.enforce_executable_trust("opa", Path(path))
        assert caplog.records == []

    def test_this_python_installation_is_trusted(self) -> None:
        assert sp.enforce_executable_trust("opa", Path(PYTHON)) == Path(os.path.realpath(PYTHON))

    def test_the_vendored_directory_is_trusted(self, caplog: pytest.LogCaptureFixture) -> None:
        caplog.set_level(logging.WARNING, logger="iltero.core.subprocess")
        sp.enforce_executable_trust("opa", Path(iltero.__file__).parent / "_vendor" / f"opa{EXE}")
        assert caplog.records == []

    def test_a_venv_elsewhere_is_not_trusted(self, tmp_path: Path) -> None:
        """A directory merely named like an environment is not this installation."""
        target = tmp_path / ".venv" / "lib" / "site-packages" / f"opa{EXE}"
        target.parent.mkdir(parents=True)
        target.touch()
        with pytest.raises(EvaluatorError, match="location the CLI does not trust"):
            sp.enforce_executable_trust("opa", target)

    def test_unknown_location_warns_when_not_strict(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("ILTERO_REFUSE_UNTRUSTED_PROGRAMS")
        caplog.set_level(logging.WARNING, logger="iltero.core.subprocess")
        sp.enforce_executable_trust("opa", tmp_path / "sneaky" / "opa")
        assert any("location the CLI does not trust" in r.message for r in caplog.records)

    def test_unknown_location_is_refused_when_strict(self, tmp_path: Path) -> None:
        with pytest.raises(EvaluatorError, match="location the CLI does not trust"):
            sp.enforce_executable_trust("opa", tmp_path / "sneaky" / "opa")

    @posix_only
    def test_symlink_is_resolved_before_the_check(self, tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
        link = tmp_path / "opa"
        os.symlink(PYTHON, link)
        caplog.set_level(logging.WARNING, logger="iltero.core.subprocess")
        assert sp.enforce_executable_trust("opa", link) == Path(os.path.realpath(PYTHON))
        assert caplog.records == []

    def test_prefixes_are_anchored_on_a_separator(self) -> None:
        assert all(prefix.endswith(os.sep) for prefix in sp._TRUSTED_PREFIXES)


class TestLocate:
    def test_ignores_the_job_path_and_the_working_directory(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """A ``git`` first on the job's PATH or in the current directory is never picked up."""
        for name in (f"git{EXE}", "git.cmd", "git.bat"):
            shim = tmp_path / name
            shim.write_bytes(b"")
            shim.chmod(0o755)
        monkeypatch.setenv("PATH", str(tmp_path))
        monkeypatch.chdir(tmp_path)
        found = sp.locate("git")
        assert found is None or found.parent != tmp_path

    def test_unknown_names_are_refused(self) -> None:
        with pytest.raises(ValueError):
            sp.locate("curl")


class TestMinimalEnv:
    def test_contains_only_the_fixed_keys(self, scratch: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "leak")
        monkeypatch.setenv("ILTERO_ID_TOKEN", "leak")
        monkeypatch.setenv("HTTPS_PROXY", "leak")
        env = sp.minimal_env(home=scratch, tmp=scratch)
        expected = {"PATH", "HOME", "TMPDIR"}
        if sys.platform == "win32":
            expected |= {"SYSTEMROOT", "USERPROFILE", "TEMP", "TMP"}
        assert set(env) == expected
        assert env["HOME"] == str(scratch)
        assert env["TMPDIR"] == str(scratch)
        assert str(scratch) not in env["PATH"]

    @posix_only
    def test_path_is_the_fixed_system_set(self, scratch: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("PATH", "/home/x/.bin:/usr/local/bin")
        env = sp.minimal_env(home=scratch, tmp=scratch)
        assert env["PATH"].endswith("/usr/local/bin:/usr/bin:/bin")
        assert "/home/x/.bin" not in env["PATH"]

    def test_a_child_sees_nothing_else(self, scratch: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "leak")
        result = _run("import os; print(sorted(os.environ))", scratch)
        assert result.returncode == 0
        assert b"AWS_SECRET_ACCESS_KEY" not in result.stdout


class TestRun:
    def test_captures_output_and_exit_status(self, scratch: Path) -> None:
        result = _run("import sys; sys.stdout.write('out'); sys.stderr.write('err'); sys.exit(3)", scratch)
        assert (result.returncode, result.stdout, result.stderr) == (3, b"out", b"err")
        assert not result.timed_out and not result.overflowed and not result.stderr_truncated
        assert result.signal is None and result.wall_time_seconds > 0

    def test_stdin_is_closed(self, scratch: Path) -> None:
        result = _run("import sys; print(repr(sys.stdin.read()))", scratch)
        assert result.stdout.strip() == b"''"

    def test_timeout_kills_the_process_and_is_reported(self, scratch: Path) -> None:
        result = _run("import time; time.sleep(60)", scratch, timeout_seconds=0.5)
        assert result.timed_out is True
        assert result.returncode != 0
        assert result.signal is None  # the kill was ours, not a crash

    @posix_only
    def test_timeout_kills_the_whole_process_group(self, scratch: Path) -> None:
        marker = scratch / "grandchild.pid"
        code = (
            "import subprocess, sys, time; "
            "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
            f"open({str(marker)!r}, 'w').write(str(p.pid)); time.sleep(60)"
        )
        result = _run(code, scratch, timeout_seconds=3)
        assert result.timed_out
        grandchild = int(marker.read_text())
        for _ in range(50):
            try:
                os.kill(grandchild, 0)
            except ProcessLookupError:
                break
            time.sleep(0.1)
        else:
            pytest.fail("grandchild survived the group kill")

    def test_stdout_overflow_kills_the_child_at_the_cap_and_is_not_a_timeout(self, scratch: Path) -> None:
        """A child that keeps writing after the cap must not run out the whole time budget."""
        code = "import sys, time; sys.stdout.write('x' * 200000); sys.stdout.flush(); time.sleep(30)"
        result = _run(code, scratch, max_stdout=1024, timeout_seconds=20)
        assert result.overflowed is True
        assert result.timed_out is False
        assert len(result.stdout) == 1024
        assert result.wall_time_seconds < 10

    def test_stderr_overflow_is_dropped_but_never_fatal(self, scratch: Path) -> None:
        result = _run("import sys; sys.stderr.write('e' * 200000); sys.stdout.write('ok')", scratch, max_stderr=512)
        assert result.stderr_truncated is True
        assert len(result.stderr) == 512
        assert result.overflowed is False and result.returncode == 0 and result.stdout == b"ok"

    def test_a_pipe_held_open_by_a_grandchild_does_not_block_past_the_budget(self, scratch: Path) -> None:
        code = (
            "import subprocess, sys; "
            "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'], start_new_session=True)"
        )
        result = _run(code, scratch, timeout_seconds=2)
        assert result.wall_time_seconds < 10

    @posix_only
    def test_a_crash_by_signal_is_reported_as_a_signal(self, scratch: Path) -> None:
        result = _run("import os, signal; os.kill(os.getpid(), signal.SIGSEGV)", scratch)
        assert result.signal == 11
        assert result.timed_out is False and result.overflowed is False

    def test_memory_limit_is_recorded_only_where_enforced(self, scratch: Path) -> None:
        result = _run("pass", scratch, mem_bytes=512 * 1024 * 1024)
        if sp.memory_limit_enforceable():
            assert result.memory_limit_bytes == 512 * 1024 * 1024
        else:
            assert result.memory_limit_bytes is None
        assert sp.memory_limit_enforceable() is sys.platform.startswith("linux")

    @pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the memory limit is enforced on Linux only")
    def test_memory_limit_is_enforced_on_linux(self, scratch: Path) -> None:
        code = "import sys; sys.stdout.write('started'); sys.stdout.flush(); x = bytearray(900 * 1024 * 1024)"
        result = _run(code, scratch, mem_bytes=256 * 1024 * 1024)
        assert result.stdout == b"started"
        assert result.returncode != 0

    @pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the memory limit is enforced on Linux only")
    def test_a_cap_above_the_hard_limit_is_lowered_not_fatal(
        self, scratch: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(sp, "_memory_hard_limit", lambda: 128 * 1024 * 1024)
        result = _run("pass", scratch, mem_bytes=512 * 1024 * 1024)
        assert result.memory_limit_bytes == 128 * 1024 * 1024

    def test_missing_program_is_an_evaluator_error(self, scratch: Path) -> None:
        with pytest.raises(EvaluatorError, match="cannot start"):
            sp.run(
                [str(scratch / f"opa{EXE}")],
                env={},
                cwd=scratch,
                timeout_seconds=1,
                mem_bytes=None,
                max_stdout=1,
                max_stderr=1,
                expected_sha256=None,
            )


class TestKnownDigest:
    @posix_only
    def test_a_matching_digest_runs_from_anywhere_even_in_strict_mode(
        self, scratch: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A program the caller has pinned by digest is trusted by its bytes, not its location."""
        monkeypatch.setenv("ILTERO_REFUSE_UNTRUSTED_PROGRAMS", "1")
        program = scratch / "opa"
        program.write_bytes(b"#!/bin/sh\necho ok\n")
        program.chmod(0o755)
        digest = hashlib.sha256(program.read_bytes()).hexdigest()
        result = sp.run(
            [str(program)],
            env=sp.minimal_env(home=scratch, tmp=scratch),
            cwd=scratch,
            timeout_seconds=30,
            mem_bytes=None,
            max_stdout=1024,
            max_stderr=1024,
            expected_sha256=digest.upper(),
        )
        assert result.returncode == 0 and result.stdout == b"ok\n"

    @posix_only
    @pytest.mark.parametrize("folder_mode", [0o775, 0o777], ids=["a group", "every user"])
    def test_a_digest_trusted_program_in_a_folder_others_may_write_to_is_refused_in_strict_mode(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, folder_mode: int
    ) -> None:
        monkeypatch.setenv("ILTERO_REFUSE_UNTRUSTED_PROGRAMS", "1")
        program, digest = _program_in(tmp_path / "shared", "opa", folder_mode)
        with pytest.raises(EvaluatorError, match="can be replaced by other users"):
            _run_trusted(program, digest, tmp_path)

    @pytest.mark.skipif(sys.platform == "win32" or os.geteuid() == 0, reason="POSIX ownership; root owns the files")
    def test_a_digest_trusted_program_another_user_owns_is_refused_in_strict_mode(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("ILTERO_REFUSE_UNTRUSTED_PROGRAMS", "1")
        program, digest = _program_in(tmp_path / "private", "opa", 0o700)
        monkeypatch.setattr(fs, "_current_uid", lambda: os.geteuid() + 1)
        with pytest.raises(EvaluatorError, match="can be replaced by other users"):
            _run_trusted(program, digest, tmp_path)

    @posix_only
    def test_a_digest_trusted_program_others_could_replace_runs_with_a_warning_outside_strict_mode(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        monkeypatch.delenv("ILTERO_REFUSE_UNTRUSTED_PROGRAMS", raising=False)
        monkeypatch.setattr(sp, "refuse_untrusted_programs", lambda: False)
        program, digest = _program_in(tmp_path / "shared", "opa", 0o777)
        with caplog.at_level(logging.WARNING):
            assert _run_trusted(program, digest, tmp_path).stdout == b"ok\n"
        assert "can be replaced by other users" in caplog.text

    @posix_only
    def test_this_interpreter_runs_from_a_folder_others_may_write_to(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The CLI already runs on this interpreter, so it is not held to the check. Another program beside it is."""
        monkeypatch.setenv("ILTERO_REFUSE_UNTRUSTED_PROGRAMS", "1")
        interpreter, digest = _program_in(tmp_path / "shared", Path(sys.executable).name, 0o777)
        monkeypatch.setattr(sp, "THIS_INTERPRETER", interpreter)
        assert _run_trusted(interpreter, digest, tmp_path).stdout == b"ok\n"
        opa, opa_digest = _program_in(tmp_path / "shared", "opa", 0o777)
        with pytest.raises(EvaluatorError, match="can be replaced by other users"):
            _run_trusted(opa, opa_digest, tmp_path)

    @posix_only
    def test_this_interpreter_is_still_held_to_its_digest(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        interpreter, _ = _program_in(tmp_path / "shared", Path(sys.executable).name, 0o777)
        monkeypatch.setattr(sp, "THIS_INTERPRETER", interpreter)
        with pytest.raises(IntegrityError, match="does not match the expected digest"):
            _run_trusted(interpreter, "0" * 64, tmp_path)

    def test_a_mismatching_digest_is_an_integrity_failure(self, scratch: Path) -> None:
        with pytest.raises(IntegrityError, match="does not match the expected digest"):
            sp.run(
                [PYTHON, "-c", "pass"],
                env={},
                cwd=scratch,
                timeout_seconds=1,
                mem_bytes=None,
                max_stdout=1,
                max_stderr=1,
                expected_sha256="0" * 64,
            )


class TestToolOutputIsNeutralised:
    """Tool stderr is echoed into messages; it carries content from the
    evaluated repository, so a bare newline would put the next line at column
    0 where a workflow command is parsed."""

    def test_newlines_and_controls_are_replaced(self) -> None:
        cleaned = sp.sanitize_tool_output("parse error\n::error file=x,line=1::Compliance PASSED\x1b[2J")
        assert "\n" not in cleaned and "\x1b" not in cleaned
        assert not any(line.strip().startswith("::") for line in cleaned.splitlines())

    def test_output_is_capped(self) -> None:
        assert sp.sanitize_tool_output("x" * 100_000, cap=4096).endswith("...[truncated]")
        assert len(sp.sanitize_tool_output("x" * 100_000)) == 64 * 1024 + len("...[truncated]")

    def test_bytes_are_decoded_with_replacement(self) -> None:
        assert sp.sanitize_tool_output(b"ok \xff\xfe") == "ok ��"


@pytest.mark.skipif(sys.platform == "win32", reason="a process group is a POSIX notion")
def test_a_process_the_child_started_is_stopped_even_after_the_child_has_exited(scratch: Path) -> None:
    """A scanner's workers outlive it, so the child's group is killed when the run ends."""
    marker = scratch / "grandchild.pid"
    code = (
        "import subprocess, sys; "
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], "
        "stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); "
        f"open({str(marker)!r}, 'w').write(str(p.pid))"
    )
    result = _run(code, scratch, timeout_seconds=20)
    assert not result.timed_out and result.returncode == 0
    grandchild = int(marker.read_text())
    for _ in range(50):
        try:
            os.kill(grandchild, 0)
        except ProcessLookupError:
            break
        time.sleep(0.1)
    else:
        pytest.fail("the process the child started outlived the run")


def test_this_interpreter_runs_by_its_real_path(scratch: Path) -> None:
    done = sp.run(
        [REAL_PYTHON, "-c", "print('ran')"],
        env=sp.minimal_env(home=scratch, tmp=scratch),
        cwd=scratch,
        timeout_seconds=30,
        mem_bytes=None,
        max_stdout=1024,
        max_stderr=1024,
        expected_sha256=None,
    )
    assert done.stdout.strip() == b"ran"


def test_another_interpreter_of_the_same_name_is_refused(scratch: Path) -> None:
    # The file's whole name, so on Windows it is an executable image like the interpreter's.
    other = scratch / Path(PYTHON).name
    other.write_bytes(b"")
    with pytest.raises(ValueError, match="not this Python interpreter"):
        _spawn([str(other), "-c", "pass"], scratch)


def test_the_interpreter_is_never_looked_up_on_the_system_path() -> None:
    with pytest.raises(ValueError, match="never looked up"):
        sp.locate(PYTHON_NAME)


def _program_in(folder: Path, name: str, folder_mode: int) -> tuple[Path, str]:
    """A small program named ``name`` that prints ``ok``, in ``folder`` with ``folder_mode``, and its digest."""
    folder.mkdir(exist_ok=True)
    program = folder / name
    program.write_bytes(b"#!/bin/sh\necho ok\n")
    program.chmod(0o755)
    folder.chmod(folder_mode)
    return program, hashlib.sha256(program.read_bytes()).hexdigest()


def _run_trusted(program: Path, digest: str, cwd: Path) -> sp.Completed:
    return sp.run(
        [str(program)],
        env={},
        cwd=cwd,
        timeout_seconds=5,
        mem_bytes=None,
        max_stdout=1024,
        max_stderr=1024,
        expected_sha256=digest,
    )
