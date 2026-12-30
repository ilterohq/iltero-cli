"""The resource addresses a pre-deploy stage reports to the server, as keyed digests, in a run the server opened."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical.common.run_digest_key import RunDigestKey
from iltero_schemas.canonical.iac import plan_addresses as contract_plan_addresses
from iltero_schemas.canonical.iac.plan_addresses import addresses_named_in_plan, keyed_addresses_named_in_plan
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.profiles import reads_server_held_parts
from pydantic import ValidationError

from iltero.assurance.car.change import iac_change
from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.iac.run.apply_job import ApplyJobFiles
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.prior import Prior
from iltero.cloud import reply as reply_module
from iltero.cloud.digest_rule import KeyedDigests
from iltero.cloud.iac import session as iac_session
from iltero.cloud.iac.plan_addresses import keyed_addresses_of_rendered_plan
from iltero.cloud.models.reply import MAX_REPLY_REQUEST_BYTES, ReplyRequest
from iltero.cloud.request_size import check_request_size
from iltero.core.exceptions import InvalidInputError
from iltero.core.exit_codes import ExitCode
from tests.conftest import TERRAFORM
from tests.unit.cloud.conftest import RUN_DIGEST_KEY_VALUE
from tests.unit.commands.iac.test_iac_check_pre_deploy_tracked import PRE_DEPLOY, REPLY_PATH
from tests.unit.commands.iac.test_iac_check_tracked import (
    APPROVAL_LEFT_OUT_BY_POLICY,
    PLAN,
    POST_DEPLOY,
    Tracked,
    _planned,
)

PLAN_DOCUMENT = json.loads(PLAN.read_text())
ADDRESSES = addresses_named_in_plan("terraform", PLAN_DOCUMENT)


def _asked(tracked: Tracked) -> dict[str, Any]:
    asked = next(request for request in tracked.server.requests if request.url.path == REPLY_PATH)
    body: dict[str, Any] = json.loads(asked.content)
    return body


def test_a_tracked_pre_deploy_sends_the_keyed_digests_the_contract_lists_for_the_plan(tracked: Tracked) -> None:
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.INDETERMINATE), output
    key = RunDigestKey.from_text(RUN_DIGEST_KEY_VALUE)
    assert ADDRESSES
    assert _asked(tracked)["addresses_named_in_the_plan"] == keyed_addresses_named_in_plan(
        "terraform", PLAN_DOCUMENT, key
    )


def test_the_digests_are_sorted_and_the_request_holds_no_plain_address(tracked: Tracked) -> None:
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.INDETERMINATE), output
    digests = _asked(tracked)["addresses_named_in_the_plan"]
    assert digests == sorted(digests) and len(digests) == len(ADDRESSES)
    sent = next(request for request in tracked.server.requests if request.url.path == REPLY_PATH).content.decode()
    assert not [address for address in ADDRESSES if address in sent]
    assert not [address for address in ADDRESSES if address in output]


IAC_STAGES_BESIDES_PRE_DEPLOY = [stage for stage in Stage if stage is not Stage.PRE_DEPLOY]


@pytest.mark.parametrize("stage", IAC_STAGES_BESIDES_PRE_DEPLOY, ids=lambda stage: stage.value)
def test_a_stage_other_than_pre_deploy_sends_no_addresses(tracked: Tracked, stage: Stage) -> None:
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.INDETERMINATE), output
    record = load_record(tracked.tmp_path / "out" / "units" / "root")
    car = record.car
    prior = Prior(car, {}, "sha256:" + "0" * 64, record)
    layout = OutLayout(tracked.tmp_path / "out", "root")
    expected = reads_server_held_parts(iac_change(car).activity, stage)
    request = iac_session._reply_request(prior, stage, layout, None, None, None)
    assert (request is None) == (not expected)
    if request is not None:
        assert (request.rendered_plan, request.addresses_named_in_the_plan) == (None, None)


def test_a_tracked_plan_stage_sends_no_addresses_to_the_server(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    job = Tracked(tmp_path, monkeypatch, capsys)
    code, output = job.tracked()
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.OK), output
    assert [r for r in job.server.requests if r.url.path == REPLY_PATH] == []


def test_a_tracked_post_deploy_stage_reads_no_reply_and_so_sends_no_plan_or_addresses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    job = Tracked(tmp_path, monkeypatch, capsys)
    _planned(job, **APPROVAL_LEFT_OUT_BY_POLICY)
    code, output = job.tracked(stage=POST_DEPLOY)
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.OK), output
    assert [r for r in job.server.requests if r.url.path == REPLY_PATH] == []


def test_addresses_without_a_rendered_plan_or_a_rendered_plan_without_addresses_is_refused() -> None:
    checked = {"kind": "container_image", "repository": "registry.example/app", "digest": "sha256:" + "6" * 64}
    rendered = {"digest": "hmac-sha256:" + "1" * 64, "digest_version": "1", "tool": "terraform"}
    base = {"unit": "root", "checked_content": checked, "saved_plan_file_digest": None}
    digests = ["hmac-sha256:" + "2" * 64]
    ReplyRequest.model_validate(base | {"rendered_plan": None, "addresses_named_in_the_plan": None})
    for changes in (
        {"rendered_plan": None, "addresses_named_in_the_plan": digests},
        {"rendered_plan": rendered, "addresses_named_in_the_plan": None},
    ):
        with pytest.raises(ValidationError, match="exactly when the rendered plan is"):
            ReplyRequest.model_validate(base | changes)


def test_a_plan_whose_current_and_previous_addresses_together_pass_the_limit_is_refused_with_5(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def entry(address: str, previous: str) -> dict[str, Any]:
        return {"mode": "managed", "address": address, "previous_address": previous}

    document = {
        "format_version": "1.2",
        "resource_changes": [entry("aws_s3_bucket.a", "aws_s3_bucket.c"), entry("aws_s3_bucket.b", "aws_s3_bucket.d")],
    }
    files = ApplyJobFiles(None, dataclasses.replace(TERRAFORM.read_plan(PLAN), document=document), None)
    digests = KeyedDigests(RunDigestKey.from_text(RUN_DIGEST_KEY_VALUE))
    assert len(keyed_addresses_of_rendered_plan(files, digests)) == 4
    monkeypatch.setattr(contract_plan_addresses, "MAX_RESOURCES", 3)
    with pytest.raises(InvalidInputError, match="--plan: The CLI cannot list the resources this plan names") as caught:
        keyed_addresses_of_rendered_plan(files, digests)
    assert caught.value.code == ExitCode.INVALID_INPUT
    assert not [address for address in ("aws_s3_bucket.a", "aws_s3_bucket.d") if address in caught.value.message]


def test_a_plan_the_contract_cannot_list_stops_the_stage_with_5_and_names_no_address(
    tracked: Tracked, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*_: object) -> list[str]:
        raise ValueError("the plan names more than 100000 resource addresses")

    monkeypatch.setattr("iltero.cloud.digest_rule.keyed_addresses_named_in_plan", refuse)
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code == ExitCode.INVALID_INPUT
    assert "--plan: The CLI cannot list the resources this plan names, because the plan names more than" in output
    assert not [address for address in ADDRESSES if address in output]
    assert REPLY_PATH not in [request.url.path for request in tracked.server.requests]


def test_a_request_over_the_server_s_size_limit_is_refused_before_any_request_is_sent(
    tracked: Tracked, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(reply_module, "GET_REPLY", dataclasses.replace(reply_module.GET_REPLY, request_cap=100))
    code, output = tracked.tracked(stage=PRE_DEPLOY)
    assert code == ExitCode.INVALID_INPUT and "the server accepts at most 100 bytes" in output
    assert REPLY_PATH not in [request.url.path for request in tracked.server.requests]


def test_the_reply_route_holds_the_servers_limit_of_16_mebibytes() -> None:
    assert reply_module.GET_REPLY.request_cap == MAX_REPLY_REQUEST_BYTES == 16 * 1024 * 1024


def test_a_body_at_the_limit_passes_and_one_byte_more_is_refused() -> None:
    check_request_size("fetching the reply of the run", b"x" * 10, 10)
    check_request_size("fetching the reply of the run", b"x" * 1000, None)
    with pytest.raises(InvalidInputError, match="While fetching the reply of the run, the request is 11 bytes"):
        check_request_size("fetching the reply of the run", b"x" * 11, 10)
