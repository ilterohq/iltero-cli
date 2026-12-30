"""A check of one bucket among several made by one ``for_each``, with the real pinned evaluator.

Each bucket is judged by its own encryption setting, never by another bucket's.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from iltero import cli
from iltero.core.exit_codes import ExitCode
from tests.conftest import git_project
from tests.smoke.conftest import OVERRIDE, requires_opa

pytestmark = requires_opa
CHECK = "ILT.IAC.RESOURCE.AWS.S3.KMS_ENCRYPTED"
BUCKET, ENCRYPTION = "aws_s3_bucket", "aws_s3_bucket_server_side_encryption_configuration"
AWS = "registry.terraform.io/hashicorp/aws"


def _change(resource_type: str, key: str, after: dict[str, Any]) -> dict[str, Any]:
    flags = {"after_unknown": {}, "before_sensitive": False, "after_sensitive": {}}
    return {
        "address": f'{resource_type}.this["{key}"]',
        "mode": "managed",
        "type": resource_type,
        "name": "this",
        "index": key,
        "provider_name": AWS,
        "change": {"actions": ["create"], "before": None, "after": after, **flags},
    }


def _configured(resource_type: str, *bucket: str) -> dict[str, Any]:
    return {
        "address": f"{resource_type}.this",
        "mode": "managed",
        "type": resource_type,
        "name": "this",
        "provider_config_key": "aws",
        "expressions": {"bucket": {"references": list(bucket)}},
        "schema_version": 0,
        "for_each_expression": {"references": ["var.buckets"]},
    }


def _plan(algorithms: dict[str, str]) -> dict[str, Any]:
    """A plan of one bucket for each key, and its encryption setting with that algorithm. The setting names its bucket
    as ``aws_s3_bucket.this[each.key].id``."""
    changes = [_change(BUCKET, key, {"bucket": f"example-{key}"}) for key in algorithms]
    for key, algorithm in algorithms.items():
        rule = {"apply_server_side_encryption_by_default": [{"sse_algorithm": algorithm}]}
        changes.append(_change(ENCRYPTION, key, {"rule": [rule]}))
    resources = [_configured(BUCKET, "each.key"), _configured(ENCRYPTION, f"{BUCKET}.this", "each.key")]
    return {
        "format_version": "1.2",
        "terraform_version": "1.14.0",
        "planned_values": {"root_module": {}},
        "resource_changes": changes,
        "configuration": {"root_module": {"resources": resources, "variables": {"buckets": {}}}},
        "complete": True,
        "applyable": True,
        "errored": False,
    }


def test_a_bucket_without_a_kms_key_fails_beside_one_that_has_a_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(git_project(tmp_path / "project", CHECK))
    if OVERRIDE:  # the root fixtures clear it; the command reads it as a setting
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    plan, out = tmp_path / "plan.json", tmp_path / "out"
    plan.write_text(json.dumps(_plan({"kms": "aws:kms", "plain": "AES256"})), encoding="utf-8")
    argv = ["--scratch-dir", str(tmp_path / "state"), "iac", "check", "--stage", "plan", "--plan", str(plan)]
    monkeypatch.setattr(sys, "argv", ["iltero", *argv, "--out", str(out)])
    assert cli._run() == ExitCode.ASSERTION_FAILED, capsys.readouterr()
    events = json.loads((out / "units" / "root" / "car.json").read_bytes())["events"]
    assert {event["subject"]["identities"][0]["value"]: event["evaluation"]["status"] for event in events} == {
        f'{BUCKET}.this["kms"]': "pass",
        f'{BUCKET}.this["plain"]': "fail",
    }
