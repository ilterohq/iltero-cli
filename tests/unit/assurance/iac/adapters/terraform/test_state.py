"""The state adapter: the three real states the apply fixtures left, and the identifiers it may take."""

from __future__ import annotations

import dataclasses
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from iltero.assurance.iac.adapters.terraform import state as terraform_state
from iltero.assurance.iac.adapters.terraform.name import TOOL_NAME
from iltero.assurance.iac.adapters.terraform.state import TerraformStateDetail, load_state
from iltero.assurance.iac.readings import StateReading
from iltero.core.exceptions import InvalidInputError
from tests.unit.assurance.iac.adapters.conftest import APPLY, state_reading

STATES = ("create", "change", "errored")
AWS = "registry.terraform.io/hashicorp/aws"
# Cloud identifiers are built from parts, so no tracked line holds one.
BUCKET_ARN = ":".join(("arn", "aws", "s3", "", "", "logs-bucket"))


def _detail(reading: StateReading) -> TerraformStateDetail:
    assert isinstance(reading.detail, TerraformStateDetail)
    return reading.detail


def _entry(address: str, resource_type: str, values: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {
        "address": address,
        "mode": "managed",
        "type": resource_type,
        "name": address.rsplit(".", 1)[-1],
        "provider_name": AWS,
        "values": values,
        "sensitive_values": {},
        **extra,
    }


def _document(*resources: dict[str, Any], **root: Any) -> dict[str, Any]:
    return {
        "format_version": "1.0",
        "terraform_version": "1.14.0",
        "values": {"root_module": {"resources": list(resources), **root}},
    }


def _load(tmp_path: Path, document: Any) -> StateReading:
    path = tmp_path / "state.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return load_state(path)


def _leaves(value: Any) -> list[str]:
    """Every string value in a JSON tree."""
    found: list[str] = []
    stack = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
        elif isinstance(node, str):
            found.append(node)
    return found


# --- the real states -----------------------------------------------------------------------------


def test_every_managed_resource_of_the_state_is_read_and_no_data_source() -> None:
    outcome = state_reading("create")
    addresses = [resource.address for resource in outcome.resources]
    assert len(addresses) == 11 and addresses == sorted(addresses)
    assert 'module.svc["worker"].terraform_data.instance[1]' in addresses
    assert not any(address.startswith("data.") for address in addresses)
    assert len(_detail(outcome).deposed_keys) == 0 and outcome.tool_version == "1.14.0"


def test_the_state_after_a_change_holds_what_the_change_left() -> None:
    addresses = {resource.address for resource in state_reading("change").resources}
    assert {"random_id.new_name", "random_id.imported"} <= addresses
    assert not {"random_id.old_name", "random_id.retired", "random_id.kept_outside"} & addresses


@pytest.mark.parametrize("name", STATES)
def test_the_reading_names_terraform_as_its_tool(name: str) -> None:
    assert state_reading(name).tool == TOOL_NAME


def test_a_tainted_object_is_named_and_an_untainted_one_is_not(tmp_path: Path) -> None:
    """``show -json`` writes ``tainted`` only when it is true; the real captures hold none."""
    document = _document(
        _entry("random_id.broken", "random_id", {"hex": "a"}, tainted=True),
        _entry("random_id.fine", "random_id", {"hex": "b"}),
    )
    assert _detail(_load(tmp_path, document)).tainted == frozenset({"random_id.broken"})
    assert all(not _detail(state_reading(name)).tainted for name in STATES)


def test_an_old_copy_set_aside_is_named_by_its_address(tmp_path: Path) -> None:
    """A create-before-destroy replacement keeps the old object, with a deposed key, until it is deleted."""
    document = _document(
        _entry("random_id.swapped", "random_id", {"hex": "new"}),
        _entry("random_id.swapped", "random_id", {"hex": "old"}, deposed_key="00000001"),
    )
    outcome = _load(tmp_path, document)
    assert len(_detail(outcome).deposed_keys) == 1
    assert _detail(outcome).deposed_keys == frozenset({("random_id.swapped", "00000001")})


def test_one_deposed_key_twice_at_one_address_is_refused(tmp_path: Path) -> None:
    old = _entry("random_id.swapped", "random_id", {"hex": "old"}, deposed_key="00000001")
    with pytest.raises(InvalidInputError, match="This is a second deposed object with one key"):
        _load(tmp_path, _document(old, old))


def test_one_deposed_key_at_two_addresses_is_two_objects(tmp_path: Path) -> None:
    document = _document(
        _entry("random_id.a", "random_id", {"hex": "old"}, name="a", deposed_key="00000001"),
        _entry("random_id.b", "random_id", {"hex": "old"}, name="b", deposed_key="00000001"),
    )
    assert len(_detail(_load(tmp_path, document)).deposed_keys) == 2


def test_a_tainted_mark_that_is_not_true_or_false_is_refused(tmp_path: Path) -> None:
    with pytest.raises(InvalidInputError, match="The tainted value is not true or false"):
        _load(tmp_path, _document(_entry("random_id.broken", "random_id", {"hex": "a"}, tainted="yes")))


def test_a_resource_whose_create_failed_is_not_in_the_state() -> None:
    addresses = {resource.address for resource in state_reading("errored").resources}
    assert "terraform_data.independent" in addresses and "local_file.unwritable" not in addresses


@pytest.mark.parametrize("name", STATES)
def test_no_value_from_the_state_reaches_the_outcome(name: str) -> None:
    """The resources' values — a generated password, its hashes, every id — never leave the state."""
    document = json.loads((APPLY / f"{name}.state.json").read_text(encoding="utf-8"))
    values: list[str] = []
    modules = [document["values"]["root_module"]]
    while modules:
        module = modules.pop()
        modules.extend(module.get("child_modules", []))
        values.extend(leaf for resource in module.get("resources", []) for leaf in _leaves(resource["values"]))
    kept = json.dumps([dataclasses.asdict(resource) for resource in state_reading(name).resources])
    assert values and not [value for value in values if len(value) >= 3 and f'"{value}"' in kept]


@pytest.mark.parametrize("name", STATES)
def test_a_type_no_resolver_knows_carries_no_identifier(name: str) -> None:
    candidates = [resource.candidates for resource in state_reading(name).resources]
    assert all(c.resource_type is None and c.identifier is None and c.withheld is None for c in candidates)


@pytest.mark.parametrize("name", STATES)
def test_the_source_digest_is_over_the_exact_bytes(name: str) -> None:
    path = APPLY / f"{name}.state.json"
    assert state_reading(name).source_digest == "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def test_the_outcome_prints_counts_not_addresses() -> None:
    assert "svc" not in repr(state_reading("create"))


# --- identifiers ---------------------------------------------------------------------------------


def test_a_known_type_from_the_aws_provider_carries_its_arn_in_the_resolvers_words(tmp_path: Path) -> None:
    outcome = _load(tmp_path, _document(_entry("aws_s3_bucket.logs", "aws_s3_bucket", {"arn": BUCKET_ARN})))
    candidates = outcome.resources[0].candidates
    assert (candidates.provider, candidates.resolver, candidates.resource_type, candidates.identifier) == (
        AWS,
        "aws",
        "s3_bucket",
        BUCKET_ARN,
    )
    assert candidates.withheld is None


@pytest.mark.parametrize(
    ("provider", "kind"),
    [
        ("registry.terraform.io/someone/aws", "s3_bucket"),
        # A source with no host or namespace names no provider the contract knows, so it has no kind either.
        ("aws", None),
    ],
    ids=["another publisher", "bare name"],
)
def test_a_lookalike_provider_is_claimed_by_no_resolver_and_carries_no_identifier(
    tmp_path: Path, provider: str, kind: str | None
) -> None:
    entry = _entry("aws_s3_bucket.logs", "aws_s3_bucket", {"arn": BUCKET_ARN}, provider_name=provider)
    candidates = _load(tmp_path, _document(entry)).resources[0].candidates
    assert (candidates.provider, candidates.resolver, candidates.resource_type, candidates.identifier) == (
        provider,
        None,
        kind,
        None,
    )


def test_the_opentofu_registrys_aws_provider_is_aws(tmp_path: Path) -> None:
    entry = _entry(
        "aws_s3_bucket.logs", "aws_s3_bucket", {"arn": BUCKET_ARN}, provider_name="registry.opentofu.org/hashicorp/aws"
    )
    assert _load(tmp_path, _document(entry)).resources[0].candidates.identifier == BUCKET_ARN


@pytest.mark.parametrize(
    ("values", "marking"),
    [
        ({"arn": BUCKET_ARN}, {"arn": True}),
        ({"arn": BUCKET_ARN, "bucket": "logs-bucket"}, {"bucket": True}),
        ({"arn": BUCKET_ARN, "tags": {"owner": "logs"}}, {"tags": {"owner": True}}),
        ({"arn": BUCKET_ARN, "names": ["x", "logs-bucket"]}, {"names": [False, True]}),
    ],
    ids=["the arn", "the name the arn embeds", "a nested value inside the arn", "a list item inside the arn"],
)
def test_an_arn_holding_a_value_terraform_marks_sensitive_is_withheld(
    tmp_path: Path, values: dict[str, Any], marking: dict[str, Any]
) -> None:
    entry = _entry("aws_s3_bucket.logs", "aws_s3_bucket", values, sensitive_values=marking)
    candidates = _load(tmp_path, _document(entry)).resources[0].candidates
    assert candidates.identifier is None and candidates.withheld == "sensitive"
    assert "logs-bucket" not in repr(candidates)


def test_an_arn_marked_not_sensitive_is_taken(tmp_path: Path) -> None:
    entry = _entry("aws_s3_bucket.logs", "aws_s3_bucket", {"arn": BUCKET_ARN}, sensitive_values={"arn": False})
    assert _load(tmp_path, _document(entry)).resources[0].candidates.identifier == BUCKET_ARN


@pytest.mark.parametrize("marking", [{"arn": "yes"}, {"arn": 0}, {"tags": 1}], ids=["text", "zero", "number"])
def test_a_sensitive_marking_of_a_shape_terraform_never_writes_is_refused(tmp_path: Path, marking: Any) -> None:
    entry = _entry("aws_s3_bucket.logs", "aws_s3_bucket", {"arn": BUCKET_ARN, "tags": {}}, sensitive_values=marking)
    with pytest.raises(InvalidInputError, match="Terraform does not write a sensitive marking with this structure"):
        _load(tmp_path, _document(entry))


@pytest.mark.parametrize("values", [{}, {"arn": None}], ids=["no arn", "null arn"])
def test_an_absent_arn_is_missing(tmp_path: Path, values: dict[str, Any]) -> None:
    candidates = _load(tmp_path, _document(_entry("aws_s3_bucket.logs", "aws_s3_bucket", values))).resources[0]
    assert candidates.candidates.identifier is None and candidates.candidates.withheld is None


def test_a_known_type_with_no_values_has_no_arn(tmp_path: Path) -> None:
    entry = _entry("aws_s3_bucket.logs", "aws_s3_bucket", {})
    del entry["values"]
    assert _load(tmp_path, _document(entry)).resources[0].candidates.identifier is None


@pytest.mark.parametrize(
    "arn",
    [
        7,
        "",
        "x" * 2049,
        BUCKET_ARN + "\x1b[31m",
        ["list"],
        "hunter2-secret",
        ":".join(("arn", "aws", "iam", "", "0" * 11 + "1", "role/admin")),
    ],
    ids=["number", "empty", "too long", "control character", "list", "not an arn", "another type's arn"],
)
def test_a_value_that_is_not_an_arn_of_the_type_is_invalid_and_not_kept(tmp_path: Path, arn: Any) -> None:
    candidates = _load(tmp_path, _document(_entry("aws_s3_bucket.logs", "aws_s3_bucket", {"arn": arn})))
    assert (
        candidates.resources[0].candidates.identifier is None
        and candidates.resources[0].candidates.withheld == "invalid"
    )
    assert "hunter2" not in repr(candidates.resources)


def test_an_aws_type_no_resolver_knows_carries_no_identifier(tmp_path: Path) -> None:
    entry = _entry("aws_lambda_function.f", "aws_lambda_function", {"arn": BUCKET_ARN})
    candidates = _load(tmp_path, _document(entry)).resources[0].candidates
    assert (candidates.provider, candidates.resolver, candidates.resource_type, candidates.identifier) == (
        AWS,
        "aws",
        None,
        None,
    )


def test_a_deposed_object_is_counted_and_is_not_the_resource(tmp_path: Path) -> None:
    current = _entry("aws_s3_bucket.logs", "aws_s3_bucket", {"arn": BUCKET_ARN})
    old = _entry("aws_s3_bucket.logs", "aws_s3_bucket", {"arn": "old"}, deposed_key="00000001")
    outcome = _load(tmp_path, _document(current, old))
    assert len(_detail(outcome).deposed_keys) == 1 and [r.candidates.identifier for r in outcome.resources] == [
        BUCKET_ARN
    ]


def test_resources_in_nested_modules_are_read(tmp_path: Path) -> None:
    inner = {
        "address": "module.a.module.b",
        "resources": [_entry("module.a.module.b.aws_s3_bucket.x", "aws_s3_bucket", {}, name="x")],
    }
    outer = {"address": "module.a", "resources": [], "child_modules": [inner]}
    outcome = _load(tmp_path, _document(child_modules=[outer]))
    assert [resource.address for resource in outcome.resources] == ["module.a.module.b.aws_s3_bucket.x"]


@pytest.mark.parametrize(
    "address",
    ["aws_s3_bucket.logs[0]", "aws_s3_bucket.logs[12]", 'aws_s3_bucket.logs["k"]', 'aws_s3_bucket.logs["a\\"b"]'],
    ids=["count", "count two digits", "for_each", "escaped quote"],
)
def test_an_instance_key_may_follow_the_type_and_name(tmp_path: Path, address: str) -> None:
    entry = _entry(address, "aws_s3_bucket", {}, name="logs")
    assert _load(tmp_path, _document(entry)).resources[0].address == address


def test_a_tag_named_like_a_redaction_marker_does_not_block_the_state(tmp_path: Path) -> None:
    entry = _entry("aws_s3_bucket.logs", "aws_s3_bucket", {"arn": BUCKET_ARN, "tags": {"__redacted": "yes"}})
    assert _load(tmp_path, _document(entry)).resources[0].candidates.identifier == BUCKET_ARN


def test_an_empty_state_has_no_resources_and_names_no_version(tmp_path: Path) -> None:
    outcome = _load(tmp_path, {"format_version": "1.0"})
    assert outcome.resources == () and outcome.tool_version is None


# --- refused -------------------------------------------------------------------------------------


def test_a_plan_given_as_a_state_is_refused() -> None:
    with pytest.raises(InvalidInputError, match="This file is a plan, not a state"):
        load_state(APPLY / "change.plan.json")


def test_outputs_that_are_not_an_object_are_refused(tmp_path: Path) -> None:
    """Their sensitive values could not be found, so a copy of one could not be hidden."""
    with pytest.raises(InvalidInputError, match="outputs"):
        _load(tmp_path, {"format_version": "1.0", "values": {"outputs": []}})


def test_a_key_given_twice_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    path.write_text('{"format_version": "1.0", "format_version": "1.0"}', encoding="utf-8")
    with pytest.raises(InvalidInputError, match="A key appears twice"):
        load_state(path)


def _child(address: str, *resources: dict[str, Any]) -> dict[str, Any]:
    return {"address": address, "resources": list(resources)}


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ({"format_version": "2.0"}, "state format version is not supported"),
        ({"format_version": 1}, "state format version is not supported"),
        ({"terraform_version": "1.14.0"}, "missing format_version"),
        ({"format_version": "1.0", "terraform_version": "1.14\x1b[31m"}, "Terraform version is not plain text"),
        ({"format_version": "1.0", "terraform_version": 1.14}, "Terraform version is not plain text"),
        ({"format_version": "1.0", "values": []}, "values: This value is not an object"),
        ({"format_version": "1.0", "values": {"root_module": 5}}, "root_module: This value is not an object"),
        (_document(child_modules={}), "The child_modules value is not a list"),
        (_document(child_modules=[5]), "child_modules"),
        (_document(child_modules=[_child("other.x")]), "not under its parent module's"),
        (_document(child_modules=[{"resources": []}]), "not under its parent module's"),
        ({"format_version": "1.0", "values": {"root_module": {"resources": {}}}}, "The resources value is not a list"),
        (_document(5), "not an object"),
        (_document(_entry("a\x00b", "aws_s3_bucket", {})), "resource address, type or name is missing or not valid"),
        (_document(_entry("x" * 2049, "aws_s3_bucket", {})), "resource address, type or name is missing or not valid"),
        (_document(_entry("a.b", 7, {})), "resource address, type or name is missing or not valid"),
        (
            _document(_entry("aws_s3_bucket.a", "aws_iam_role", {}, name="a")),
            "address does not match its module, type and name",
        ),
        (_document(_entry("data.aws_s3_bucket.a", "aws_s3_bucket", {}, name="a")), "address does not match its module"),
        (_document(_entry("aws_s3_bucket.a[x]", "aws_s3_bucket", {}, name="a")), "address does not match its module"),
        (_document(_entry("aws_s3_bucket.a[01]", "aws_s3_bucket", {}, name="a")), "address does not match its module"),
        (
            _document(child_modules=[_child("module.m", _entry("aws_s3_bucket.a", "aws_s3_bucket", {}, name="a"))]),
            "address does not match its module",
        ),
        (_document(_entry("aws_s3_bucket.x", "aws_s3_bucket", {}, mode="Managed")), "neither a managed resource"),
        (_document({**_entry("aws_s3_bucket.x", "aws_s3_bucket", {}), "mode": None}), "neither a managed resource"),
        (_document(_entry("aws_s3_bucket.x", "aws_s3_bucket", {}, provider_name=None)), "provider_name"),
        (_document(_entry("aws_s3_bucket.x", "aws_s3_bucket", {}, provider_name="aws\x1b[31m")), "provider_name"),
        (_document(_entry("aws_s3_bucket.x", "aws_s3_bucket", [])), "values: This value is not an object"),
        (_document(_entry("aws_s3_bucket.x", "aws_s3_bucket", {}, sensitive_values=True)), "sensitive_values"),
        (_document(_entry("aws_s3_bucket.x", "aws_s3_bucket", {}, deposed_key=False)), "deposed_key"),
        (_document(_entry("aws_s3_bucket.x", "aws_s3_bucket", {}, deposed_key="")), "deposed_key"),
        (_document(_entry("aws_s3_bucket.x", "aws_s3_bucket", {}, deposed_key="0000000G")), "deposed_key"),
        (
            _document(_entry("aws_s3_bucket.x", "aws_s3_bucket", {}), _entry("aws_s3_bucket.x", "aws_s3_bucket", {})),
            "This is a second resource",
        ),
    ],
    ids=[
        "format major",
        "format not a string",
        "no format",
        "version not plain",
        "version not a string",
        "values not an object",
        "root not an object",
        "children not a list",
        "child not an object",
        "child not under its parent",
        "child without an address",
        "resources not a list",
        "resource not an object",
        "control character",
        "long address",
        "type not a string",
        "address of another type",
        "data address marked managed",
        "key not a key",
        "count with a leading zero",
        "root address inside a module",
        "unknown mode",
        "no mode",
        "no provider",
        "provider not plain",
        "resource values not an object",
        "sensitive values not an object",
        "deposed key not a string",
        "deposed key empty",
        "deposed key not hexadecimal",
        "one address twice",
    ],
)
def test_a_state_this_cannot_read_is_refused(tmp_path: Path, document: Any, message: str) -> None:
    with pytest.raises(InvalidInputError, match=message):
        _load(tmp_path, document)


def test_a_state_past_its_byte_cap_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(terraform_state, "MAX_STATE_BYTES", 32)
    with pytest.raises(InvalidInputError, match="larger than 32 bytes"):
        _load(tmp_path, _document())


def test_a_state_with_more_resources_than_the_contract_holds_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(terraform_state, "MAX_RESOURCES", 1)
    entries = (_entry("aws_s3_bucket.b", "aws_s3_bucket", {}), _entry("aws_s3_bucket.c", "aws_s3_bucket", {}))
    with pytest.raises(InvalidInputError, match="more than 1 managed resources"):
        _load(tmp_path, _document(*entries))


def test_a_state_with_more_deposed_objects_than_the_contract_holds_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(terraform_state, "MAX_RESOURCES", 1)
    entries = [
        _entry("random_id.swapped", "random_id", {"hex": "old"}, deposed_key=key) for key in ("00000001", "00000002")
    ]
    with pytest.raises(InvalidInputError, match="more than 1 deposed objects"):
        _load(tmp_path, _document(*entries))
