"""The local bundle build with the evaluator process faked; the real build is a smoke test."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.models.common.bundle import MAX_BUNDLE_ASSERTIONS
from iltero_schemas.opa import CAPABILITIES, CAPABILITIES_DIGEST

from iltero.assurance.assertions.loader import load_assertions
from iltero.assurance.bundle import build as mod
from iltero.assurance.bundle.build import (
    BUNDLE_DIR,
    MANIFEST_FILE,
    TARBALL,
    EvaluatorBundle,
    build_bundle_of,
    build_local_bundle,
)
from iltero.assurance.bundle.manifest import synthesize
from iltero.assurance.evaluation.compile import CompiledSet, compile_all
from iltero.assurance.evaluation.opa_binary import OpaBinary
from iltero.core.exceptions import EvaluatorError, InvalidInputError, RecordNotSavedError
from iltero.core.subprocess import minimal_env
from tests.conftest import STARTER_FILES
from tests.unit.assurance.conftest import completed, fake_runner

BINARY = OpaBinary(path=Path("/opt/opa"), sha256="0" * 64, version="1.20.2", source="override")


@pytest.fixture(scope="module")
def compiled() -> CompiledSet:
    return compile_all(load_assertions(STARTER_FILES).assertions, (), ())


@pytest.fixture
def spawn(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    seen: dict[str, Any] = {"reply": completed(), "write_tarball": True}

    def pack(cwd: Path) -> None:
        if seen["write_tarball"]:
            (cwd / TARBALL).write_bytes(b"tar")

    monkeypatch.setattr(mod, "run", fake_runner(seen, pack))
    return seen


def test_build_writes_modules_manifest_and_capabilities_then_packs(
    compiled: CompiledSet, state: Path, spawn: dict[str, Any]
) -> None:
    bundle = build_local_bundle(compiled, BINARY, work_dir=state / "run", base=state)
    directory = state / "run" / BUNDLE_DIR
    assert sorted(p.name for p in directory.iterdir() if p.suffix == ".rego") == sorted(
        f"{c.id}.rego" for c in compiled.assertions
    )
    expected = synthesize([c.module.assertion_id for c in compiled.assertions])
    assert json.loads((directory / MANIFEST_FILE).read_text())["roots"] == list(expected.roots)
    assert (state / "run" / "capabilities.json").read_bytes() == CAPABILITIES
    assert bundle.capabilities_digest == CAPABILITIES_DIGEST and bundle.kind == "local_bundle"
    argv = spawn["argv"]
    assert argv[1:] == [
        "build",
        "--capabilities",
        str(state / "run" / "capabilities.json"),
        "-b",
        BUNDLE_DIR,
        "-o",
        TARBALL,
    ]
    assert spawn["cwd"] == state / "run" and spawn["expected_sha256"] == "0" * 64
    assert spawn["env"] == minimal_env(home=state / "run", tmp=state / "run")
    assert bundle.tarball == state / "run" / TARBALL and bundle.tarball_digest.startswith("sha256:")


def test_nothing_to_bundle_is_refused(compiled: CompiledSet, state: Path, spawn: dict[str, Any]) -> None:
    with pytest.raises(EvaluatorError, match="no compiled assertion to put in a bundle"):
        build_local_bundle(replace(compiled, assertions=()), BINARY, work_dir=state / "run", base=state)
    assert "argv" not in spawn


def test_an_existing_bundle_directory_is_refused(compiled: CompiledSet, state: Path, spawn: dict[str, Any]) -> None:
    (state / "run" / BUNDLE_DIR).mkdir(parents=True)
    with pytest.raises(RecordNotSavedError, match="already exists"):
        build_local_bundle(compiled, BINARY, work_dir=state / "run", base=state)
    assert "argv" not in spawn


def test_a_failed_pack_reports_the_evaluators_own_words_from_its_output(
    compiled: CompiledSet, state: Path, spawn: dict[str, Any]
) -> None:
    spawn["reply"] = completed(returncode=1, stdout=b"error: rego_type_error: undefined function http.send\x1b[0m\n")
    with pytest.raises(EvaluatorError, match="could not build the bundle: error: rego_type_error: undefined function"):
        build_local_bundle(compiled, BINARY, work_dir=state / "run", base=state)
    spawn["reply"] = completed(timed_out=True)
    with pytest.raises(EvaluatorError, match="could not build the bundle: no output"):
        build_local_bundle(compiled, BINARY, work_dir=state / "again", base=state)


def test_a_missing_tarball_after_success_is_a_persistence_error(
    compiled: CompiledSet, state: Path, spawn: dict[str, Any]
) -> None:
    spawn["write_tarball"] = False
    with pytest.raises(RecordNotSavedError, match="did not write"):
        build_local_bundle(compiled, BINARY, work_dir=state / "run", base=state)


def test_a_bundle_of_more_assertions_than_the_contract_allows_is_refused(
    compiled: CompiledSet, state: Path, spawn: dict[str, Any]
) -> None:
    modules = [compiled.assertions[0].module] * (MAX_BUNDLE_ASSERTIONS + 1)
    with pytest.raises(
        InvalidInputError,
        match=f"at most {MAX_BUNDLE_ASSERTIONS} assertions and hand-written policies, but this one has",
    ):
        build_bundle_of(modules, BINARY, work_dir=state / "run", base=state)
    assert "argv" not in spawn


def test_the_stage_block_names_the_bundle_its_allowed_functions_and_its_signing_keys_file(tmp_path: Path) -> None:
    bundle = EvaluatorBundle(
        tmp_path / "bundle.tar.gz", "sha256:a", "sha256:b", "server", "sha256:c", "key", "sha256:d"
    )
    assert bundle.stage_block() == {
        "kind": "server",
        "tarball_digest": "sha256:a",
        "content_digest": "sha256:c",
        "key_id": "key",
        "capabilities_digest": "sha256:b",
        "signing_keys_file_digest": "sha256:d",
    }
