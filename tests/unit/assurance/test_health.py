"""``doctor`` reports observed facts and says whether an evaluation could run."""

from __future__ import annotations

from pathlib import Path

import pytest
from iltero_schemas.distribution import ContractIdentity
from iltero_schemas.opa import EVALUATOR_MEMORY_MIN_BYTES, OPA_RELEASE_PIN

from iltero.assurance import health as mod
from iltero.assurance.evaluation.opa_binary import OpaBinary
from iltero.core.exceptions import EvaluatorError, IntegrityError
from iltero.core.exit_codes import ExitCode

BINARY = OpaBinary(path=Path("/x/opa"), sha256="ab" * 32, version=OPA_RELEASE_PIN.version, source="vendored")


@pytest.fixture(autouse=True)
def _isolated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mod, "reported_version", lambda binary, scratch: OPA_RELEASE_PIN.version)
    monkeypatch.setattr(mod, "locate", lambda name: Path("/usr/bin/git"))
    monkeypatch.setattr(mod, "contract_identity", lambda: ContractIdentity("0.1.0", "wheel", "sha256:" + "cd" * 32))


def _collect(**overrides: object) -> mod.Health:
    options = {"scratch_dir": None, "opa_path": None}
    options.update(overrides)
    return mod.collect(**options)  # type: ignore[arg-type]


def test_ready_when_verified_running_and_git_present(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mod, "resolve_opa", lambda override: BINARY)
    health = _collect()
    evaluator = health.evaluator
    assert evaluator.verified and evaluator.version_matches and evaluator.reported_version == OPA_RELEASE_PIN.version
    assert evaluator.pinned_sha256 == OPA_RELEASE_PIN.binaries[evaluator.platform].sha256  # type: ignore[index]
    assert health.schemas.digest == "sha256:" + "cd" * 32 and health.schemas.problem is None
    assert mod.is_ready(health) and mod.exit_code(health) is ExitCode.OK
    assert health.as_dict()["evaluator"]["memory_limit"]["kind"] in ("rlimit_data", "none")


def test_not_ready_without_a_binary_names_the_problem_and_exits_four(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mod, "resolve_opa", lambda override: None)
    health = _collect()
    assert not health.evaluator.verified
    assert health.evaluator.problem and "ILTERO_OPA_PATH" in health.evaluator.problem
    assert mod.exit_code(health) is ExitCode.EVALUATOR_ERROR


def test_a_tampered_binary_is_reported_and_exits_nine(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(override: Path | None) -> OpaBinary | None:
        raise IntegrityError("the vendored opa binary does not match the pinned release")

    monkeypatch.setattr(mod, "resolve_opa", refuse)
    health = _collect()
    assert health.evaluator.problem_code == ExitCode.INTEGRITY_FAILED
    assert mod.exit_code(health) is ExitCode.INTEGRITY_FAILED


def test_a_binary_that_cannot_start_is_reported_not_raised(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mod, "resolve_opa", lambda override: BINARY)

    def cannot_start(binary: OpaBinary, *, scratch: Path) -> str:
        raise EvaluatorError("cannot start opa: Permission denied")

    monkeypatch.setattr(mod, "reported_version", cannot_start)
    health = _collect()
    assert health.evaluator.verified and not health.evaluator.version_matches
    assert health.evaluator.problem and "cannot start" in health.evaluator.problem
    assert not mod.is_ready(health)


def test_a_binary_reporting_another_version_is_not_ready(monkeypatch: pytest.MonkeyPatch) -> None:
    """The digest is the control; a version that disagrees means the pin data or the binary is wrong."""
    monkeypatch.setattr(mod, "resolve_opa", lambda override: BINARY)
    monkeypatch.setattr(mod, "reported_version", lambda binary, scratch: "1.0.0")
    health = _collect()
    assert health.evaluator.reported_version == "1.0.0" and not health.evaluator.version_matches
    assert health.evaluator.problem and OPA_RELEASE_PIN.version in health.evaluator.problem
    assert mod.exit_code(health) is ExitCode.EVALUATOR_ERROR


def test_the_override_path_reaches_the_resolver(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    seen: list[Path | None] = []

    def resolve(override: Path | None) -> OpaBinary | None:
        seen.append(override)
        return None

    monkeypatch.setattr(mod, "resolve_opa", resolve)
    _collect(opa_path=tmp_path / "opa")
    assert seen == [tmp_path / "opa"]


def test_unsupported_platform_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    def unsupported() -> str:
        raise EvaluatorError("no pinned opa release for this platform: Plan9 mips")

    monkeypatch.setattr(mod, "host_platform", unsupported)
    health = _collect()
    assert health.evaluator.platform is None and health.evaluator.problem and "Plan9" in health.evaluator.problem


def test_missing_git_is_a_warning_and_not_ready(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mod, "resolve_opa", lambda override: BINARY)
    monkeypatch.setattr(mod, "locate", lambda name: None)
    health = _collect()
    assert health.git is None and any("git" in w for w in health.warnings)
    assert not mod.is_ready(health)


def test_an_editable_contract_install_is_warned_about(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mod, "resolve_opa", lambda override: None)
    monkeypatch.setattr(mod, "contract_identity", lambda: ContractIdentity("0.1.0", "editable", None))
    health = _collect()
    assert health.schemas.digest is None and any("editable" in w for w in health.warnings)


def test_a_leftover_env_file_is_warned_about(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(mod, "resolve_opa", lambda override: None)
    legacy = mod.default_scratch_dir().parent  # ~/.iltero, or %LOCALAPPDATA%\iltero on Windows
    legacy.mkdir(parents=True)
    (legacy / ".env").write_text("ILTERO_TOKEN=old")
    health = _collect()
    assert any(".env" in w and "credential" in w for w in health.warnings)


def test_configured_directories_are_reported_without_being_created(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(mod, "resolve_opa", lambda override: None)
    health = _collect(scratch_dir=tmp_path / "s")
    assert health.scratch_dir == str(tmp_path / "s")
    assert not (tmp_path / "s").exists()


def test_a_host_memory_limit_below_the_least_the_evaluator_needs_is_not_ready_and_exits_four(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(mod, "resolve_opa", lambda override: BINARY)
    monkeypatch.setattr(mod, "effective_memory_limit", lambda requested: EVALUATOR_MEMORY_MIN_BYTES - 1)
    health = _collect()
    assert not mod.is_ready(health) and mod.exit_code(health) is ExitCode.EVALUATOR_ERROR
    assert health.evaluator.problem is not None and "ulimit -Hd" in health.evaluator.problem
    assert f"{EVALUATOR_MEMORY_MIN_BYTES // (1024 * 1024)} MiB" in health.evaluator.problem


def test_a_host_memory_limit_of_exactly_the_least_the_evaluator_needs_is_ready(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mod, "resolve_opa", lambda override: BINARY)
    monkeypatch.setattr(mod, "effective_memory_limit", lambda requested: EVALUATOR_MEMORY_MIN_BYTES)
    assert mod.is_ready(_collect())
