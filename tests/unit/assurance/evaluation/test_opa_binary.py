"""The opa binary is trusted by its digest against the pin, wherever it lives."""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import pytest
from iltero_schemas.opa import OPA_RELEASE_PIN
from iltero_schemas.opa import OpaBinary as PinnedBinary

from iltero.assurance.evaluation import opa_binary as mod
from iltero.core.exceptions import EvaluatorError, IntegrityError, InvalidInputError

EXE = ".exe" if sys.platform == "win32" else ""


@pytest.fixture
def fake_binary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A file standing in for the pinned binary, with the pin pointed at its digest."""
    binary = tmp_path / f"opa{EXE}"
    binary.write_bytes(b"#!/bin/sh\necho 'Version: 9.9.9'\n")
    binary.chmod(0o755)
    pinned = PinnedBinary(platform="test", asset="opa_test", sha256=hashlib.sha256(binary.read_bytes()).hexdigest())
    monkeypatch.setattr(mod, "pinned_binary", lambda: pinned)
    return binary


class TestResolve:
    def test_no_vendored_binary_means_unavailable(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(mod, "vendored_path", lambda: tmp_path / "missing" / f"opa{EXE}")
        assert mod.resolve_opa(None) is None

    def test_vendored_binary_with_the_pinned_digest_is_accepted(
        self, fake_binary: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(mod, "vendored_path", lambda: fake_binary)
        binary = mod.resolve_opa(None)
        assert binary is not None
        assert binary.source == "vendored" and binary.path == fake_binary and binary.version == OPA_RELEASE_PIN.version

    def test_override_with_the_pinned_digest_is_accepted(self, fake_binary: Path) -> None:
        binary = mod.resolve_opa(fake_binary)
        assert binary is not None and binary.source == "override"

    def test_tampered_binary_is_an_integrity_failure_not_a_fallback(
        self, fake_binary: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        with fake_binary.open("ab") as handle:
            handle.write(b"\n")
        with pytest.raises(IntegrityError, match="does not match the pinned release"):
            mod.resolve_opa(fake_binary)
        monkeypatch.setattr(mod, "vendored_path", lambda: fake_binary)
        with pytest.raises(IntegrityError):
            mod.resolve_opa(None)

    def test_missing_override_is_invalid_input(self, tmp_path: Path) -> None:
        with pytest.raises(InvalidInputError, match="does not exist"):
            mod.resolve_opa(tmp_path / f"opa{EXE}")

    def test_override_must_resolve_to_a_file_named_opa(self, tmp_path: Path) -> None:
        other = tmp_path / "opa_linux_amd64_static"
        other.write_bytes(b"")
        with pytest.raises(InvalidInputError, match="named opa"):
            mod.resolve_opa(other)

    def test_override_must_be_absolute(self) -> None:
        with pytest.raises(InvalidInputError, match="absolute"):
            mod.resolve_opa(Path(f"opa{EXE}"))

    @pytest.mark.skipif(sys.platform == "win32", reason="symlinks")
    def test_a_symlinked_override_is_resolved_then_digested(self, fake_binary: Path, tmp_path: Path) -> None:
        link = tmp_path / "bin" / "opa"
        link.parent.mkdir()
        link.symlink_to(fake_binary)
        binary = mod.resolve_opa(link)
        assert binary is not None and binary.path == fake_binary.resolve()


class TestPin:
    def test_this_host_is_pinned(self) -> None:
        assert mod.host_platform() in OPA_RELEASE_PIN.binaries
        assert mod.pinned_binary().platform == mod.host_platform()

    def test_an_unsupported_host_is_an_evaluator_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(mod.platform, "system", lambda: "Plan9")
        with pytest.raises(EvaluatorError, match="no pinned OPA release"):
            mod.host_platform()

    def test_vendored_path_is_inside_the_package(self) -> None:
        assert mod.vendored_path().parent.name == "_vendor"
        assert mod.vendored_path().name == f"opa{EXE}"


@pytest.mark.skipif(sys.platform == "win32", reason="shell script stand-in")
class TestReportedVersion:
    def test_parses_opa_version_output(self, fake_binary: Path, scratch: Path) -> None:
        binary = mod.resolve_opa(fake_binary)
        assert binary is not None
        assert mod.reported_version(binary, scratch=scratch) == "9.9.9"

    def test_a_failing_binary_is_an_evaluator_error(
        self, fake_binary: Path, scratch: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake_binary.write_bytes(b"#!/bin/sh\nexit 3\n")
        pinned = PinnedBinary(
            platform="test", asset="opa_test", sha256=hashlib.sha256(fake_binary.read_bytes()).hexdigest()
        )
        monkeypatch.setattr(mod, "pinned_binary", lambda: pinned)
        binary = mod.resolve_opa(fake_binary)
        assert binary is not None
        with pytest.raises(EvaluatorError, match="`opa version` failed"):
            mod.reported_version(binary, scratch=scratch)

    def test_a_binary_that_cannot_start_is_an_evaluator_error(
        self, fake_binary: Path, scratch: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake_binary.chmod(0o644)
        binary = mod.resolve_opa(fake_binary)
        assert binary is not None
        with pytest.raises(EvaluatorError, match="cannot start"):
            mod.reported_version(binary, scratch=scratch)
