"""The scanner check mappings a plan stage applies. In a local run, the one Iltero ships always, and a
project's own beside it. In a run the server opened, only the one the server served."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import CANONICALIZATION, digest, digest_of
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.scanner_check_mappings.iac.shipped import SHIPPED_MAPPING, SHIPPED_MAPPING_DIGEST
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.assertions.loader import load_assertions
from iltero.assurance.evaluation.compile import SERVER_SOURCE, CompiledAssertion, compile_all
from iltero.assurance.iac.run.scanner_check_mappings import (
    assertion_mapping_of,
    keep_scanner_check_mappings,
    mapped_tools,
    project_scanner_check_mapping,
    unmatched_project_mappings,
)
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.origin import ServedScannerCheckMapping
from iltero.assurance.run.stage import StageFiles
from iltero.core.exceptions import IntegrityError, InvalidInputError
from tests.conftest import STARTER_FILES

PAYMENTS = Path(str(VECTORS / "scanner_check_mappings" / "iac")) / "payments.json"
ACME_ASSERTIONS = Path(str(VECTORS / "assertions"))
# The digest of the canonical copy of the project's mapping, as the contract's scanned record names it.
_SCANNED: dict[str, Any] = json.loads(
    (Path(str(VECTORS)) / "records" / "iac" / "local_run_scanned_project.json").read_text(encoding="utf-8")
)
(PAYMENTS_COPY_DIGEST,) = [
    ref["digest"] for ref in _SCANNED["evidence_refs"] if ref["path"].endswith("/project-scanner-check-mapping.json")
]


def _files(tmp_path: Path) -> StageFiles:
    return StageFiles(OutLayout(tmp_path, "root"), Stage.PLAN, "2026-09-23T10:00:00.000Z")


def _rules(*paths: Path) -> dict[str, CompiledAssertion]:
    return {rule.id: rule for rule in compile_all(load_assertions(list(paths)).assertions, (), ()).assertions}


def test_without_a_project_set_the_stage_applies_only_the_one_iltero_ships(tmp_path: Path) -> None:
    (shipped,) = keep_scanner_check_mappings(_files(tmp_path), None, None)
    assert shipped.origin == "shipped" and shipped.file_path is None
    assert (
        shipped.copy.path == "units/root/plan/scanner-check-mapping.json"
        and shipped.copy.digest == SHIPPED_MAPPING_DIGEST
    )
    assert shipped.copy.source is None and shipped.copy.canonicalization == CANONICALIZATION
    assert shipped.copy.digest == digest((tmp_path / shipped.copy.path).read_bytes())


def test_a_project_mapping_is_listed_first_and_its_copy_names_the_file_it_was_read_from(tmp_path: Path) -> None:
    own, shipped = keep_scanner_check_mappings(
        _files(tmp_path), project_scanner_check_mapping(PAYMENTS, PAYMENTS.parent), None
    )
    assert (own.origin, shipped.origin) == ("file", "shipped")
    assert own.file_path == "payments.json" and own.copy.path == "units/root/plan/project-scanner-check-mapping.json"
    assert own.copy.digest == PAYMENTS_COPY_DIGEST
    assert own.copy.source == {"name": "payments.json", "digest": digest(PAYMENTS.read_bytes())}
    listed = own.as_dict()
    assert (listed["id"], listed["origin"], listed["assertions_mapped"]) == ("ACME.SCANNER_CHECKS.PAYMENTS", "file", 3)
    # Only a mapping the server served and signed names its descriptor and key.
    assert (listed["descriptor_digest"], listed["key_id"]) == (None, None)


def test_a_project_set_that_binds_an_iltero_assertion_is_refused(tmp_path: Path) -> None:
    """A project's set decides only the project's own assertions, never one of Iltero's."""
    claims = tmp_path / "claims.json"
    claims.write_text(PAYMENTS.read_text(encoding="utf-8").replace('"id": "ACME.IAC.', '"id": "ILT.IAC.', 1))
    with pytest.raises(InvalidInputError, match="claims.json: This is not a scanner check mapping the CLI can apply"):
        project_scanner_check_mapping(claims, tmp_path)


def test_a_file_that_is_not_a_scanner_check_mapping_is_refused(tmp_path: Path) -> None:
    other = tmp_path / "other.json"
    other.write_text(json.dumps({"apiVersion": "iltero.com/v1", "kind": "TechnicalAssertion"}), encoding="utf-8")
    with pytest.raises(InvalidInputError, match="other.json: This is not a scanner check mapping the CLI can apply"):
        project_scanner_check_mapping(other, tmp_path)


def test_a_starter_takes_its_mapping_from_iltero_s_and_a_project_assertion_from_the_project_s(
    tmp_path: Path,
) -> None:
    applied = keep_scanner_check_mappings(
        _files(tmp_path), project_scanner_check_mapping(PAYMENTS, PAYMENTS.parent), None
    )
    starter = _rules(*STARTER_FILES)["ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"]
    project = _rules(ACME_ASSERTIONS)["ACME.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"]
    found_starter = assertion_mapping_of(applied, starter)
    found_project = assertion_mapping_of(applied, project)
    assert found_starter is not None and found_starter.assertion.id == starter.id
    assert found_project is not None and found_project.assertion.id == project.id
    # Without the project's set, nothing decides the project's assertion.
    assert assertion_mapping_of(applied[1:], project) is None


def test_an_assertion_a_server_served_is_decided_by_no_mapping_of_a_run_of_the_cli_s_own(tmp_path: Path) -> None:
    """Even with the project's own copy of it, a served assertion never takes a binding from the project's mapping or
    the shipped one. Only the mapping the server served decides it."""
    applied = keep_scanner_check_mappings(
        _files(tmp_path), project_scanner_check_mapping(PAYMENTS, PAYMENTS.parent), None
    )
    project = _rules(ACME_ASSERTIONS)["ACME.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"]
    served = dataclasses.replace(project, assertion_source=SERVER_SOURCE)
    assert assertion_mapping_of(applied, project) is not None
    assert assertion_mapping_of(applied, served) is None


def test_a_project_mapping_that_matches_no_assertion_of_the_run_is_named(tmp_path: Path) -> None:
    applied = keep_scanner_check_mappings(
        _files(tmp_path), project_scanner_check_mapping(PAYMENTS, PAYMENTS.parent), None
    )
    rules = _rules(ACME_ASSERTIONS)
    present = [rules["ACME.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"]]
    assert unmatched_project_mappings(applied, present, Stage.PLAN) == [
        "ACME.IAC.RESOURCE.AWS.RDS.DELETION_PROTECTED@1.0.0",
        "ACME.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED@1.0.0",
    ]
    assert unmatched_project_mappings(applied, rules.values(), Stage.PLAN) == []
    # A binding for another stage is not this stage's to apply, so it is never named here.
    assert unmatched_project_mappings(applied, present, Stage.POST_VERIFY) == []


def test_the_scanners_mapped_at_a_stage_are_the_ones_some_mapping_names_there(tmp_path: Path) -> None:
    """A required scanner outside this set leaves no gap when its report is missing, so the stage warns about it."""
    applied = keep_scanner_check_mappings(_files(tmp_path), None, None)
    assert mapped_tools(applied, Stage.PLAN) == frozenset({"checkov", "trivy"})
    assert mapped_tools(applied, Stage.POST_VERIFY) == frozenset()


def test_a_mapping_in_a_folder_of_the_project_is_named_by_its_path_there(tmp_path: Path) -> None:
    folder = tmp_path / "config"
    folder.mkdir()
    (folder / "payments.json").write_bytes(PAYMENTS.read_bytes())
    own, _shipped = keep_scanner_check_mappings(
        _files(tmp_path / "out"), project_scanner_check_mapping(folder / "payments.json", tmp_path), None
    )
    assert own.file_path == "config/payments.json" and own.as_dict()["file_path"] == "config/payments.json"


def test_a_mapping_outside_the_project_is_refused(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    with pytest.raises(InvalidInputError, match="scanner check mapping is outside the project folder"):
        project_scanner_check_mapping(PAYMENTS, project)


def _served(**changes: str) -> ServedScannerCheckMapping:
    """The shipped entries under the catalog's id, as the server would serve them, with ``changes`` applied."""
    mapping = SHIPPED_MAPPING.model_copy(
        update={"metadata": SHIPPED_MAPPING.metadata.model_copy(update={"id": "ILT.SCANNER_CHECKS.CATALOG"})}
    )
    values = {
        "digest": digest_of(mapping.model_dump(mode="json", by_alias=True)),
        "descriptor_digest": "sha256:" + "7" * 64,
        "key_id": "iltero-signing-test",
        "signature": "A" * 86,
    }
    return ServedScannerCheckMapping(mapping, **(values | changes))


def test_in_a_run_the_server_opened_the_stage_applies_only_the_served_mapping(tmp_path: Path) -> None:
    served = _served()
    (applied,) = keep_scanner_check_mappings(
        _files(tmp_path), project_scanner_check_mapping(PAYMENTS, PAYMENTS.parent), served
    )
    assert (applied.origin, applied.file_path) == ("served", None)
    assert applied.copy.digest == served.digest and applied.copy.source is None
    listed = applied.as_dict()
    assert (listed["id"], listed["origin"]) == ("ILT.SCANNER_CHECKS.CATALOG", "served")
    assert (listed["descriptor_digest"], listed["key_id"]) == (served.descriptor_digest, served.key_id)


def test_a_served_mapping_whose_copy_has_another_digest_is_refused(tmp_path: Path) -> None:
    with pytest.raises(IntegrityError, match="does not have the digest the server gave for it"):
        keep_scanner_check_mappings(_files(tmp_path), None, _served(digest="sha256:" + "0" * 64))


def test_an_assertion_of_the_run_s_bundle_is_decided_only_by_the_served_mapping(tmp_path: Path) -> None:
    starter = _rules(*STARTER_FILES)["ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"]
    bundled = dataclasses.replace(starter, assertion_source=SERVER_SOURCE)
    served = keep_scanner_check_mappings(_files(tmp_path / "served"), None, _served())
    local = keep_scanner_check_mappings(_files(tmp_path / "local"), None, None)
    found = assertion_mapping_of(served, bundled)
    assert found is not None and found.assertion.id == starter.id
    assert assertion_mapping_of(served, starter) is None
    assert assertion_mapping_of(local, bundled) is None
