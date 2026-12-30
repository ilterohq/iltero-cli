from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import get_args

import pytest
from iltero_schemas.assertions import APPLIED_PLAN_MATCHES, APPLIED_PLAN_MATCHES_ID
from iltero_schemas.compiler import COMPILER_VERSION
from iltero_schemas.models.common.event import Provenance
from iltero_schemas.vectors import VECTORS

from iltero.assurance.assertions.loader import load_assertions
from iltero.assurance.assertions.validate import check_set
from iltero.assurance.evaluation.compile import (
    INDEX_FILE,
    OUTPUT_SUBDIR,
    AssertionSource,
    CompiledSet,
    compile_all,
    write_compiled,
)
from iltero.assurance.evaluation.custom_policy import load_custom_policy
from iltero.core.exceptions import RecordNotSavedError
from tests.conftest import FIXTURES, STARTER_FILES, own, own_copy, shipped_file
from tests.unit.assurance.evaluation.test_custom_policy import _reads

# Every starter assertion the contract package ships.
STARTER_COUNT = len(STARTER_FILES)
COMPILER_VECTORS = Path(str(VECTORS)) / "compiler"
ACME = FIXTURES / "rego" / "acme"
ACME_POLICY = "ACME.IAC.RESOURCE.AWS.S3.BUCKET_NAMED_FOR_ITS_TEAM"
RDS_NOT_PUBLIC = "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"


@pytest.fixture(scope="module")
def compiled() -> CompiledSet:
    return compile_all(load_assertions(STARTER_FILES).assertions, (), ())


def test_every_starter_assertion_compiles_byte_identically_to_the_contract_vectors(compiled: CompiledSet) -> None:
    assert len(compiled.assertions) == STARTER_COUNT
    for item in compiled.assertions:
        assertion_id = item.id
        assert item.module.source == (COMPILER_VECTORS / f"{assertion_id}.rego").read_bytes()
        assert item.module.digest == (COMPILER_VECTORS / f"{assertion_id}.rego.digest").read_text().strip()
        assert item.source_digest == (COMPILER_VECTORS / f"{assertion_id}.digest").read_text().strip()


def test_the_set_records_what_compiled_it(compiled: CompiledSet) -> None:
    summary = compiled.as_dict()
    assert summary["compiler"]["version"] == COMPILER_VERSION
    assert set(summary["compiler"]) == {
        "version",
        "ast_version",
        "contract_version",
        "contract_digest",
        "install",
    }
    first = summary["assertions"][0]
    assert set(first) == {
        "id",
        "version",
        "title",
        "source_file",
        "document_file",
        "source_digest",
        "document_digest",
        "assertion_source",
        "compiled_digest",
        "module_file",
        "ast_file",
        "package",
        "entrypoint",
    }
    assert first["entrypoint"].startswith('data.iltero.assertions["')
    assert first["module_file"] == f"{first['id']}@{first['version']}.rego"
    assert first["document_file"] == f"{first['id']}@{first['version']}.yaml"
    assert "\\" not in first["source_file"]
    ids = [a["id"] for a in summary["assertions"]]
    assert ids == sorted(ids)


def test_source_file_is_relative_to_the_working_directory_when_under_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    inside = tmp_path / "rules" / "a.yaml"
    inside.parent.mkdir()
    inside.write_bytes((shipped_file("ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC.yaml")).read_bytes())
    summary = compile_all(load_assertions([Path("rules")]).assertions, (), ()).as_dict()
    assert summary["assertions"][0]["source_file"] == "rules/a.yaml"
    # A file from outside the working tree is named by its file name alone: a record carries no host path.
    outside = compile_all(
        load_assertions([shipped_file("ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC.yaml")]).assertions, (), ()
    ).as_dict()
    assert outside["assertions"][0]["source_file"] == "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC.yaml"


def test_write_compiled_writes_document_module_ast_and_index_privately(compiled: CompiledSet, tmp_path: Path) -> None:
    written = write_compiled(compiled, tmp_path)
    target = tmp_path / OUTPUT_SUBDIR
    assert written[-1] == target / INDEX_FILE and len(written) == 3 * len(compiled.assertions) + 1
    document = target / "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC@1.0.0.yaml"
    assert document.read_bytes() == (shipped_file("ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC.yaml")).read_bytes()
    module = target / "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC@1.0.0.rego"
    assert module.read_bytes() == (COMPILER_VECTORS / "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC.rego").read_bytes()
    ast = json.loads((target / "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC@1.0.0.ast.json").read_text(encoding="utf-8"))
    assert ast == json.loads(
        (COMPILER_VECTORS / "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC.ast.json").read_text(encoding="utf-8")
    )
    index = json.loads((target / INDEX_FILE).read_text(encoding="utf-8"))
    assert index == compiled.as_dict()
    if os.name != "nt":
        assert stat.S_IMODE(module.stat().st_mode) == 0o600


def test_write_compiled_replaces_its_own_files_and_leaves_others(compiled: CompiledSet, tmp_path: Path) -> None:
    target = tmp_path / OUTPUT_SUBDIR
    target.mkdir()
    keep = target / "notes.txt"
    keep.write_text("keep me", encoding="utf-8")
    stale = target / "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC@1.0.0.rego"
    stale.write_text("old", encoding="utf-8")
    write_compiled(compiled, tmp_path)
    assert keep.read_text(encoding="utf-8") == "keep me"
    assert stale.read_text(encoding="utf-8") != "old"


def test_an_unwritable_output_directory_is_a_persistence_error(compiled: CompiledSet, tmp_path: Path) -> None:
    blocker = tmp_path / OUTPUT_SUBDIR
    blocker.write_text("a file, not a directory", encoding="utf-8")
    with pytest.raises(RecordNotSavedError):
        write_compiled(compiled, tmp_path)


@pytest.mark.skipif(os.name == "nt", reason="symlinks need a privilege on Windows")
def test_a_linked_output_directory_is_refused(compiled: CompiledSet, tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    out = tmp_path / "out"
    out.mkdir()
    (out / OUTPUT_SUBDIR).symlink_to(elsewhere)
    with pytest.raises(RecordNotSavedError, match="is a link"):
        write_compiled(compiled, out)
    assert list(elsewhere.iterdir()) == []


@pytest.fixture(scope="module")
def with_policy() -> CompiledSet:
    """One compiled rule and one hand-written one, as a run that was given both would hold them."""
    loaded = [item for item in load_assertions(STARTER_FILES).assertions if item.assertion.id == RDS_NOT_PUBLIC]
    return compile_all(loaded, load_custom_policy(ACME, _reads).policies, ())


def test_a_hand_written_rule_names_no_module_and_no_reading(with_policy: CompiledSet) -> None:
    """Nobody compiled it, so there is no module to compare against and no reading of it to keep."""
    entry = next(item for item in with_policy.as_dict()["assertions"] if item["assertion_source"] == "custom_rego")
    assert entry["compiled_digest"] is None and entry["ast_file"] is None
    assert entry["document_file"] == f"{ACME_POLICY}@1.0.0.policy.json"
    assert entry["module_file"] == f"{ACME_POLICY}@1.0.0.rego"
    # The source is the manifest that declared the policy, as a record carries a path.
    assert entry["source_file"] == "tests/fixtures/rego/acme/manifest.yaml"


def test_what_the_index_names_is_what_is_written(with_policy: CompiledSet, tmp_path: Path) -> None:
    """Every file an entry names is on disk, and nothing else is kept for that rule."""
    write_compiled(with_policy, tmp_path)
    target = tmp_path / OUTPUT_SUBDIR
    kept = {path.name for path in target.iterdir()} - {INDEX_FILE}
    named = {
        name
        for item in with_policy.as_dict()["assertions"]
        for name in (item["document_file"], item["module_file"], item["ast_file"])
        if name is not None
    }
    assert kept == named
    code = target / f"{ACME_POLICY}@1.0.0.rego"
    assert code.read_bytes() == (ACME / "bucket_naming.rego").read_bytes()
    declaration = json.loads((target / f"{ACME_POLICY}@1.0.0.policy.json").read_text(encoding="utf-8"))
    assert declaration["assertion"] == {"id": ACME_POLICY, "version": "1.0.0"}


def test_the_index_uses_the_contracts_own_words_for_where_a_rule_came_from() -> None:
    """An index and an event say the same thing about a rule; the contract owns the words."""
    contract = set(get_args(Provenance.model_fields["assertion_source"].annotation))
    assert set(get_args(AssertionSource)) == contract


def _source_of(paths: list[Path]) -> dict[str, str]:
    return {
        rule.id: rule.assertion_source for rule in compile_all(load_assertions(paths).assertions, (), ()).assertions
    }


def test_a_starter_read_where_the_package_ships_it_is_recorded_as_shipped() -> None:
    assert _source_of([shipped_file(f"{RDS_NOT_PUBLIC}.yaml")]) == {RDS_NOT_PUBLIC: "contract_starter"}


def test_a_project_s_own_copy_of_a_starter_is_recorded_as_its_own(tmp_path: Path) -> None:
    (tmp_path / "copy.yaml").write_bytes(own_copy(RDS_NOT_PUBLIC))
    assert _source_of([tmp_path]) == {own(RDS_NOT_PUBLIC): "local"}


def test_an_unchanged_copy_of_the_binding_check_is_the_shipped_check(tmp_path: Path) -> None:
    """The binding check is known by its content, so a copy and the built-in carry the same label."""
    (tmp_path / "binding.yaml").write_bytes(APPLIED_PLAN_MATCHES.read_bytes())
    assert _source_of([tmp_path]) == {APPLIED_PLAN_MATCHES_ID: "contract_starter"}


def test_a_project_file_named_like_the_binding_check_is_not_shipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Where a file sits never makes it shipped: a project folder laid out like the package is still the project's."""
    folder = tmp_path / "iltero_schemas" / "assertions"
    folder.mkdir(parents=True)
    (folder / f"{APPLIED_PLAN_MATCHES_ID}.yaml").write_bytes((shipped_file(f"{RDS_NOT_PUBLIC}.yaml")).read_bytes())
    monkeypatch.chdir(tmp_path)
    result = check_set(load_assertions([Path("iltero_schemas") / "assertions"]))
    assert [p.key for p in result.problems] == ["metadata.id"]
