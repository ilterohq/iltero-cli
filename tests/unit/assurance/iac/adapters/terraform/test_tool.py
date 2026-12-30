"""What the Terraform tool says about its own parts of a record: deposed objects in an apply and in an identity."""

from __future__ import annotations

import dataclasses
import json

import pytest
from iltero_schemas.models.iac.deployment import Apply

from iltero.assurance.iac.adapters.terraform.tool import Terraform
from iltero.core.exceptions import InvalidInputError
from tests.conftest import TERRAFORM_FIXTURES
from tests.plan_digests import tool_run_deployment
from tests.unit.assurance.iac.adapters.conftest import apply_reading, plan_reading, state_reading

TERRAFORM = Terraform()


def _apply(name: str) -> Apply:
    return tool_run_deployment(plan_reading(name), apply_reading(name), state_reading(name)).apply


def test_without_an_apply_the_identity_counts_the_deposed_objects_and_no_destroyed_ones() -> None:
    data = TERRAFORM.identity_tool_data(state_reading("deposed-left"), None)
    assert (data.tool, data.deposed_deleted, data.deposed_remaining) == ("terraform", None, 1)


def test_after_an_apply_the_identity_counts_the_deposed_objects_it_destroyed() -> None:
    data = TERRAFORM.identity_tool_data(state_reading("deposed-cleared"), _apply("deposed-cleared"))
    assert (data.deposed_deleted, data.deposed_remaining) == (1, 0)


def test_a_state_another_tools_reader_made_is_refused() -> None:
    foreign = dataclasses.replace(state_reading("create"), detail=object())
    with pytest.raises(InvalidInputError, match="The state was not read as a Terraform state"):
        TERRAFORM.identity_tool_data(foreign, None)


def test_the_deletes_of_deposed_objects_are_named_by_address_with_their_outcome() -> None:
    assert TERRAFORM.set_aside_deletes(_apply("deposed-lone")) == [("terraform_data.server", "applied")]
    assert TERRAFORM.set_aside_deletes(_apply("create")) == []


def test_the_errors_the_apply_log_reports_are_counted() -> None:
    assert [TERRAFORM.errors_reported(_apply(name)) for name in ("create", "errored")] == [0, 1]


def test_a_log_that_ends_with_neither_counts_nor_an_error_was_cut_short() -> None:
    assert [TERRAFORM.log_cut_short(_apply(name)) for name in ("create", "errored", "killed")] == [False, False, True]


def test_the_scanner_plan_gives_the_resources_what_configures_them_and_what_is_unknown() -> None:
    """A scanner's results are read against these, the same way a reader of the record reads them."""
    document = json.loads((TERRAFORM_FIXTURES / "plan-create.json").read_bytes())
    plan = Terraform().scanner_plan("sha256:" + "2" * 64, document)
    assert plan.digest == "sha256:" + "2" * 64
    assert "aws_s3_bucket.logs" in plan.addresses and plan.addresses == sorted(plan.addresses)
    # The access block refers to the bucket, so it is one of the resources that configure it.
    assert plan.configures["aws_s3_bucket.logs"] == ["aws_s3_bucket_public_access_block.logs"]
    assert "server_side_encryption_configuration" in plan.unknown_paths["aws_s3_bucket.logs"]


def test_a_kept_plan_that_terraform_did_not_write_is_a_value_error() -> None:
    with pytest.raises(ValueError):
        Terraform().scanner_plan("sha256:" + "2" * 64, {"not": "a plan"})


@pytest.mark.parametrize(
    "change",
    [{"mode": "managed", "change": {}}, {"mode": "managed", "address": "a.b", "change": "not a change"}],
    ids=["no address", "a change that is not an object"],
)
def test_a_managed_change_without_its_address_or_its_change_is_a_value_error(change: dict[str, object]) -> None:
    with pytest.raises(ValueError, match="without its address or its change"):
        Terraform().scanner_plan("sha256:" + "2" * 64, {"resource_changes": [change]})
