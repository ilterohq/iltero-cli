from __future__ import annotations

import dataclasses
from pathlib import Path

from iltero_schemas.assertions import APPLIED_PLAN_MATCHES, APPLIED_PLAN_MATCHES_ID

from iltero.assurance.assertions.loader import LoadResult, Problem, load_assertions
from iltero.assurance.assertions.validate import check_set, is_shipped
from tests.conftest import STARTER_FILES, own_copy, shipped_file

# Every starter assertion the contract package ships.
STARTER_COUNT = len(STARTER_FILES)


def test_the_same_id_in_two_files_is_reported_on_the_second(tmp_path: Path) -> None:
    text = own_copy("ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC").decode("utf-8")
    (tmp_path / "a.yaml").write_text(text, encoding="utf-8")
    (tmp_path / "b.yaml").write_text(text.replace('version: "1.0.0"', 'version: "1.1.0"'), encoding="utf-8")
    result = check_set(load_assertions([tmp_path]))
    assert [(p.file.name, p.key) for p in result.problems] == [("b.yaml", "metadata.id")]
    assert "a.yaml" in result.problems[0].message


def test_distinct_ids_pass_and_earlier_problems_are_kept() -> None:
    result = check_set(load_assertions(STARTER_FILES))
    assert result.ok and len(result.assertions) == STARTER_COUNT
    earlier = Problem(Path("x.yaml"), "document", "not valid YAML")
    with_problem = check_set(LoadResult(result.assertions, (earlier,)))
    assert with_problem.problems == (earlier,)


def test_a_project_file_under_the_shipped_prefix_is_reported(tmp_path: Path) -> None:
    (tmp_path / "copy.yaml").write_bytes((shipped_file("ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC.yaml")).read_bytes())
    result = check_set(load_assertions([tmp_path]))
    assert [(p.file.name, p.key) for p in result.problems] == [("copy.yaml", "metadata.id")]
    assert "Only the assertions that Iltero ships may use it" in result.problems[0].message
    assert "include them in the project's configuration" in result.problems[0].message


def test_an_unchanged_copy_of_the_binding_check_keeps_its_shipped_id(tmp_path: Path) -> None:
    """The binding check has its own rule: a run accepts an unchanged copy and refuses a changed one."""
    (tmp_path / f"{APPLIED_PLAN_MATCHES_ID}.yaml").write_bytes(APPLIED_PLAN_MATCHES.read_bytes())
    assert check_set(load_assertions([tmp_path])).ok


def test_a_changed_copy_of_the_binding_check_is_reported(tmp_path: Path) -> None:
    changed = APPLIED_PLAN_MATCHES.read_bytes().replace(b"title:", b"title: Changed -", 1)
    (tmp_path / f"{APPLIED_PLAN_MATCHES_ID}.yaml").write_bytes(changed)
    result = check_set(load_assertions([tmp_path]))
    assert [(p.key, p.message) for p in result.problems] == [
        ("metadata.id", f"{APPLIED_PLAN_MATCHES_ID} is built in and cannot be changed.")
    ]


def test_a_project_file_under_a_namespace_that_starts_like_the_shipped_one_is_reported(tmp_path: Path) -> None:
    """``ILTX`` reads like Iltero's namespace, so a project may not use it either. The contract refuses it."""
    text = own_copy("ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC").replace(b"id: ACME.", b"id: ILTX.", 1)
    (tmp_path / "lookalike.yaml").write_bytes(text)
    result = check_set(load_assertions([tmp_path]))
    assert not result.assertions
    assert any("namespace must be ILT or one not starting ILT" in p.message for p in result.problems)


SCANNER_ONLY = "ILT.IAC.RESOURCE.AWS.IAM.NO_FULL_ADMIN_POLICY"


def test_an_assertion_only_scanners_decide_may_name_the_plan_stage(tmp_path: Path) -> None:
    (tmp_path / "admin.yaml").write_bytes(own_copy(SCANNER_ONLY))
    assert check_set(load_assertions([tmp_path])).ok


def test_an_assertion_only_scanners_decide_at_a_stage_with_no_scanner_results_is_reported(tmp_path: Path) -> None:
    """Scanner results are read only at the plan and runtime stages, so the contract refuses such an assertion at the
    post-deploy stage."""
    text = own_copy(SCANNER_ONLY).replace(b"stages: [plan]", b"stages: [plan, post_deploy]", 1)
    (tmp_path / "admin.yaml").write_bytes(text)
    result = check_set(load_assertions([tmp_path]))
    assert not result.assertions
    assert any("evidence.stages may name only plan" in p.message for p in result.problems)


def test_a_package_file_whose_id_is_not_its_own_name_is_not_shipped() -> None:
    """A file counts as shipped only when it is the file the contract lists for the id it holds."""
    (own,) = load_assertions([shipped_file("ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC.yaml")]).assertions
    (other,) = load_assertions([shipped_file("ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED.yaml")]).assertions
    assert is_shipped(own)
    assert not is_shipped(dataclasses.replace(other, file=own.file))
