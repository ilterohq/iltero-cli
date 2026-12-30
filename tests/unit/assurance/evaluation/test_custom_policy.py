"""Reading a directory of hand-written policy: what is accepted, and what is refused.

What package a file declares is the evaluator's answer, so these tests stand
a reader in for it. That the real evaluator answers the same way, and refuses
what it cannot read, is proved against the pinned binary in ``tests/smoke``.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from iltero_schemas.compiler import ENTRYPOINT_RULE, package_of
from iltero_schemas.models.common.assertion import Stage, TargetKind

from iltero.assurance.evaluation.compile import from_custom_policy
from iltero.assurance.evaluation.custom_policy import (
    CUSTOM_REGO,
    MANIFEST_FILE,
    MAX_FILE_BYTES,
    MAX_SOURCE_BYTES,
    PACKAGE_ROOT,
    load_custom_policy,
)
from iltero.core.exceptions import InvalidInputError
from tests.conftest import FIXTURES

ACME = FIXTURES / "rego" / "acme"
POLICY_ID = "ACME.IAC.RESOURCE.AWS.S3.BUCKET_NAMED_FOR_ITS_TEAM"
SECOND_ID = "ACME.IAC.RESOURCE.AWS.S3.BUCKET_HAS_A_COST_CENTRE"
DECLARATION = re.compile(r'^package\s+iltero\.assertions\["([^"]+)"\]', re.MULTILINE)
# The header of a policy source document, before its list of policies.
HEADER = "apiVersion: iltero.com/v1\nkind: PolicySource\nmetadata: {name: acme-policies}\nspec:\n  policies:\n"
MANIFEST = f"""\
{HEADER}\
    - title: A bucket's name carries the team that owns it
      assertion: {{id: {POLICY_ID}, version: "1.0.0"}}
      stage: plan
      target: {{kind: resource, resources: [{{tool: terraform, provider: aws, resource_types: [aws_s3_bucket]}}]}}
      file: policy.rego
"""
POLICY = f"package {package_of(POLICY_ID)}\n\nevaluate := []\n"


def _reads(path: Path) -> tuple[str, ...]:
    """Stand in for the evaluator: the package the file declares, or a refusal it cannot read."""
    found = DECLARATION.search(path.read_text(encoding="utf-8", errors="replace"))
    if found is None:
        raise InvalidInputError(f"{path}: the evaluator cannot read this policy")
    return (*PACKAGE_ROOT, found.group(1))


def _source(tmp_path: Path, manifest: str = MANIFEST, policy: str = POLICY, name: str = "policy.rego") -> Path:
    directory = tmp_path / "source"
    directory.mkdir(exist_ok=True)
    (directory / MANIFEST_FILE).write_text(manifest, encoding="utf-8")
    (directory / name).write_text(policy, encoding="utf-8")
    return directory


def test_the_real_source_reads_as_one_policy() -> None:
    source = load_custom_policy(ACME, _reads)
    (policy,) = source.policies
    assert policy.id == POLICY_ID and policy.version == "1.0.0"
    assert policy.stage is Stage.PLAN and policy.target.kind is TargetKind.RESOURCE
    (selector,) = policy.target.selectors
    assert (selector.tool, selector.provider, selector.resource_types) == ("terraform", "aws", ("aws_s3_bucket",))
    assert policy.title == "A bucket's name carries the team that owns it"


def test_the_module_is_the_one_the_assertions_id_gives_it() -> None:
    """The package and the entrypoint are the compiled ones, so nothing downstream needs to know the difference."""
    (policy,) = load_custom_policy(ACME, _reads).policies
    assert policy.module.package == package_of(POLICY_ID)
    assert policy.module.entrypoint == f"data.{package_of(POLICY_ID)}.{ENTRYPOINT_RULE}"
    assert policy.module.assertion_id == POLICY_ID


def test_the_code_is_what_the_record_cites_for_the_rule() -> None:
    (policy,) = load_custom_policy(ACME, _reads).policies
    assert policy.source_digest == policy.module.digest
    assert policy.source_digest.startswith("sha256:")
    assert policy.document_digest != policy.source_digest


def test_the_module_is_the_file_as_it_was_written(tmp_path: Path) -> None:
    """What runs is the author's file, byte for byte; nothing here rewrites their code."""
    directory = _source(tmp_path)
    (policy,) = load_custom_policy(directory, _reads).policies
    assert policy.source == (directory / "policy.rego").read_bytes()
    assert policy.module.source == policy.source
    assert policy.file == "policy.rego"


def test_a_source_may_hold_more_than_one_policy(tmp_path: Path) -> None:
    second = f"""\
    - title: A bucket carries a cost centre
      assertion: {{id: {SECOND_ID}, version: "1.0.0"}}
      stage: plan
      target: {{kind: resource, resources: [{{tool: terraform, provider: aws, resource_types: [aws_s3_bucket]}}]}}
      file: cost.rego
"""
    directory = _source(tmp_path, manifest=MANIFEST + second)
    (directory / "cost.rego").write_text(f"package {package_of(SECOND_ID)}\n\nevaluate := []\n", encoding="utf-8")
    policies = load_custom_policy(directory, _reads).policies
    assert [policy.id for policy in policies] == [POLICY_ID, SECOND_ID]
    assert policies[0].module.source != policies[1].module.source


def test_a_policy_about_the_change_itself_keeps_that_target(tmp_path: Path) -> None:
    """A policy need not be about a resource; a target of another kind reaches the run as it was written."""
    change_id = "ACME.IAC.CHANGE.REVIEW.CHANGE_IS_REVIEWED"
    manifest = MANIFEST.replace(POLICY_ID, change_id).replace(
        "stage: plan\n      target: {kind: resource, resources: [{tool: terraform, "
        "provider: aws, resource_types: [aws_s3_bucket]}]}",
        "stage: pre_deploy\n      target: {kind: change}",
    )
    policy_code = f"package {package_of(change_id)}\n\nevaluate := []\n"
    (policy,) = load_custom_policy(_source(tmp_path, manifest=manifest, policy=policy_code), _reads).policies
    assert policy.target.kind is TargetKind.CHANGE
    assert policy.target.selectors == ()


def test_a_policy_that_declares_another_package_is_refused(tmp_path: Path) -> None:
    """The bundle is scoped to the assertions it claims; a package outside that would escape it."""
    directory = _source(tmp_path, policy=f"package {package_of(SECOND_ID)}\n\nevaluate := []\n")
    with pytest.raises(InvalidInputError, match="declares another package"):
        load_custom_policy(directory, _reads)


def test_a_policy_the_evaluator_cannot_read_is_refused(tmp_path: Path) -> None:
    directory = _source(tmp_path, policy="evaluate := []\n")
    with pytest.raises(InvalidInputError, match="cannot read this policy"):
        load_custom_policy(directory, _reads)


def test_a_directory_with_no_manifest_is_refused(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(InvalidInputError):
        load_custom_policy(empty, _reads)


def test_a_directory_that_is_not_there_is_refused(tmp_path: Path) -> None:
    with pytest.raises(InvalidInputError):
        load_custom_policy(tmp_path / "nowhere", _reads)


def test_a_path_that_is_not_a_directory_is_refused(tmp_path: Path) -> None:
    file = tmp_path / "policy.rego"
    file.write_text(POLICY, encoding="utf-8")
    with pytest.raises(InvalidInputError, match="not a folder"):
        load_custom_policy(file, _reads)


def test_a_link_in_place_of_the_directory_is_refused(tmp_path: Path) -> None:
    directory = _source(tmp_path)
    link = tmp_path / "link"
    link.symlink_to(directory)
    with pytest.raises(InvalidInputError, match="not a folder, or it is a link"):
        load_custom_policy(link, _reads)


def test_a_link_in_place_of_a_policy_file_is_refused(tmp_path: Path) -> None:
    directory = _source(tmp_path)
    (directory / "policy.rego").unlink()
    (directory / "policy.rego").symlink_to(tmp_path / "elsewhere.rego")
    with pytest.raises(InvalidInputError, match="is a link"):
        load_custom_policy(directory, _reads)


def test_a_manifest_that_is_not_one_of_this_version_is_refused(tmp_path: Path) -> None:
    directory = _source(tmp_path, manifest="apiVersion: iltero.com/v1\nkind: TechnicalAssertion\n")
    with pytest.raises(InvalidInputError, match="not a policy source of this version"):
        load_custom_policy(directory, _reads)


def test_a_manifest_that_is_not_one_yaml_document_is_refused(tmp_path: Path) -> None:
    directory = _source(tmp_path, manifest=MANIFEST + "---\nkind: PolicySource\n")
    with pytest.raises(InvalidInputError):
        load_custom_policy(directory, _reads)


def test_a_manifest_that_is_not_utf_8_is_refused(tmp_path: Path) -> None:
    directory = _source(tmp_path)
    (directory / MANIFEST_FILE).write_bytes(MANIFEST.encode("utf-8") + b"\xff\xfe")
    with pytest.raises(InvalidInputError, match="not UTF-8 text"):
        load_custom_policy(directory, _reads)


def test_a_policy_file_the_manifest_names_and_the_directory_lacks_is_refused(tmp_path: Path) -> None:
    directory = _source(tmp_path)
    (directory / "policy.rego").unlink()
    with pytest.raises(InvalidInputError):
        load_custom_policy(directory, _reads)


def test_a_policy_file_past_the_cap_is_refused(tmp_path: Path) -> None:
    directory = _source(tmp_path, policy=f"package {package_of(POLICY_ID)}\n" + "# x\n" * MAX_FILE_BYTES)
    with pytest.raises(InvalidInputError, match=f"larger than {MAX_FILE_BYTES} bytes"):
        load_custom_policy(directory, _reads)


def test_a_source_past_the_cap_over_all_its_files_is_refused(tmp_path: Path) -> None:
    """One file may be within the cap and a source still be more policy than a run will read."""
    entries, directory = "", tmp_path / "source"
    directory.mkdir()
    filler = "# x" * (MAX_FILE_BYTES // 3 - 100)
    for index in range(MAX_SOURCE_BYTES // MAX_FILE_BYTES + 1):
        assertion_id = f"ACME.IAC.RESOURCE.AWS.S3.BULK_{index}"
        entries += (
            f"    - title: Policy {index}\n"
            f'      assertion: {{id: {assertion_id}, version: "1.0.0"}}\n'
            "      stage: plan\n"
            "      target: {kind: resource, resources: [{tool: terraform, "
            "provider: aws, resource_types: [aws_s3_bucket]}]}\n"
            f"      file: bulk_{index}.rego\n"
        )
        code = f"package {package_of(assertion_id)}\n\n{filler}\nevaluate := []\n"
        (directory / f"bulk_{index}.rego").write_text(code, encoding="utf-8")
    (directory / MANIFEST_FILE).write_text(HEADER + entries, encoding="utf-8")
    with pytest.raises(InvalidInputError, match=f"more than {MAX_SOURCE_BYTES} bytes in total"):
        load_custom_policy(directory, _reads)


def test_what_a_record_calls_a_rule_nobody_compiled() -> None:
    assert CUSTOM_REGO == "custom_rego"


def test_a_rule_written_by_hand_suggests_no_action() -> None:
    """Only an assertion's own document can say what to do when it fails; a hand-written rule has none."""
    (policy,) = load_custom_policy(ACME, _reads).policies
    assert from_custom_policy(policy).remediation is None
