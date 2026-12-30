"""A check of a bucket whose name is known only after the deployment, with the real pinned evaluator."""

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
CHECK = "ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED"
BUCKET, BLOCK = "aws_s3_bucket", "aws_s3_bucket_public_access_block"
SETTINGS = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")


def _change(kind: str, name: str, after: dict[str, Any], *unknown: str) -> dict[str, Any]:
    flags = {"after_unknown": dict.fromkeys(unknown, True), "before_sensitive": False, "after_sensitive": {}}
    return {
        "address": f"{kind}.{name}",
        "mode": "managed",
        "type": kind,
        "name": name,
        "provider_name": "registry.terraform.io/hashicorp/aws",
        "change": {"actions": ["create"], "before": None, "after": after, **flags},
    }


def test_a_block_that_may_replace_the_right_one_leaves_the_check_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The second block names a bucket as text, and only depends on this one. The two names can turn out equal."""
    blocks = [
        {"address": f"{BLOCK}.good", "expressions": {"bucket": {"references": [f"{BUCKET}.a.id", f"{BUCKET}.a"]}}},
        {
            "address": f"{BLOCK}.bad",
            "expressions": {"bucket": {"constant_value": "logs-1"}},
            "depends_on": [f"{BUCKET}.a"],
        },
    ]
    document = {
        "format_version": "1.2",
        "terraform_version": "1.14.0",
        "planned_values": {"root_module": {}},
        "resource_changes": [
            _change(BUCKET, "a", {}, "bucket"),
            _change(BLOCK, "good", dict.fromkeys(SETTINGS, True), "bucket"),
            _change(BLOCK, "bad", {"bucket": "logs-1", **dict.fromkeys(SETTINGS, False)}),
        ],
        "configuration": {"root_module": {"resources": [{"address": f"{BUCKET}.a"}, *blocks]}},
        "complete": True,
        "applyable": True,
        "errored": False,
    }
    monkeypatch.chdir(git_project(tmp_path / "project", CHECK))
    if OVERRIDE:  # the root fixtures clear it; the command reads it as a setting
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    plan, out = tmp_path / "plan.json", tmp_path / "out"
    plan.write_text(json.dumps(document), encoding="utf-8")
    argv = ["--scratch-dir", str(tmp_path / "state"), "iac", "check", "--stage", "plan", "--plan", str(plan)]
    monkeypatch.setattr(sys, "argv", ["iltero", *argv, "--out", str(out)])
    # The check is postponed until the names are known.
    assert cli._run() == ExitCode.OK, capsys.readouterr()
    (event,) = json.loads((out / "units" / "root" / "car.json").read_bytes())["events"]
    assert event["evaluation"]["status"] == "unknown"
