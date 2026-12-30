"""What ``identity extract`` tells its user: counts per reason, and what the counts alone would hide."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from iltero_schemas.models.iac.resource_identities import ResourceIdentities

from iltero.assurance.iac.identity_extract import Extracted, extract_identities
from iltero.assurance.redaction.policy import policy_from_config
from tests.conftest import TERRAFORM

ARN = ":".join(("arn", "aws", "s3", "", "", "logs-bucket"))


def _document(
    verified: list[str], bindings: list[dict[str, Any]], unresolved: list[dict[str, Any]]
) -> ResourceIdentities:
    return ResourceIdentities.model_validate(
        {
            "apiVersion": "iltero.com/v1",
            "kind": "ResourceIdentities",
            "unit": "root",
            "metadata": {"generator": {"name": "iltero", "version": "0.1.0"}},
            "sources": {
                "state": {
                    "digest": "sha256:" + "5" * 64,
                    "digest_version": "redacted-1",
                    "tool": "terraform",
                    "tool_version": "1.14.0",
                },
                "read_from": "state_file",
                "plan": None,
            },
            "resolvers": [{"provider": "aws", "version": "1.0.0", "supported_resource_types": verified}],
            "resolved": bindings,
            "unresolved": unresolved,
            "removed": None,
            "removed_unresolved": None,
            "tool_data": {"tool": "terraform", "deposed_deleted": None, "deposed_remaining": 0},
        }
    )


def test_the_counts_name_each_reason_and_the_only_warning_is_about_what_left_the_state() -> None:
    resolved = {
        "iac": {"tool": "terraform", "unit": "root", "address": "aws_s3_bucket.b"},
        "cloud": {"provider": "aws", "resource_type": "s3_bucket", "identifier": {"scheme": "aws_arn", "value": ARN}},
        "resolution": "resolved",
    }
    unresolved = [
        {"address": "a.x", "reason": "no_resolver"},
        {"address": "a.y", "reason": "identifier_missing"},
        {"address": "a.z", "reason": "no_resolver"},
    ]
    extracted = Extracted(Path("x"), _document(["s3_bucket"], [resolved], unresolved))
    assert extracted.lines == ["1 resolved, 3 unresolved", "  identifier_missing: 1", "  no_resolver: 2"]
    assert extracted.warnings == [
        "The CLI did not check which objects left the state. The post-deploy stage reports that from the apply log."
    ]


def test_a_shipped_verified_type_is_bound_by_its_arn(tmp_path: Path) -> None:
    """Runs everywhere: with the verified set as it ships, an S3 bucket in a state is resolved to its ARN."""
    state = {
        "format_version": "1.0",
        "terraform_version": "1.14.0",
        "values": {
            "root_module": {
                "resources": [
                    {
                        "address": "aws_s3_bucket.logs",
                        "mode": "managed",
                        "type": "aws_s3_bucket",
                        "name": "logs",
                        "provider_name": "registry.terraform.io/hashicorp/aws",
                        "schema_version": 0,
                        "values": {"id": "logs-bucket", "bucket": "logs-bucket", "arn": ARN},
                        "sensitive_values": {},
                    }
                ]
            }
        },
    }
    source = tmp_path / "state.json"
    source.write_text(json.dumps(state), encoding="utf-8")
    extracted = extract_identities(source, TERRAFORM, "root", tmp_path / "out", policy_from_config(None))
    (binding,) = extracted.document.resolved
    assert (binding.iac.address, binding.cloud.identifier.value) == ("aws_s3_bucket.logs", ARN)
    assert extracted.lines == ["1 resolved, 0 unresolved"]
