"""The AWS resource types the resolver has checked against real output, and so may bind.

A type earns a place here only when real captured output of both sides —
Terraform's state and the cloud's own description of the same resource —
has shown it reaches the same identity. Every resource of a type not listed
stays unresolved (``resolver_unverified``), so a record never claims a link
that was not shown to hold. The registry builds the AWS resolver with this
set. The resolver never reads it on its own, so a test can build one with
another set without changing what ships.

Each listed type names the capture it was checked against: when, with which
provider, and a SHA-256 digest of both files. The files are real AWS output,
so they hold ARNs and an account id and are kept outside this repository.
The digests reveal neither. ``tests/unit/assurance/iac/identity/aws/test_resolver.py``
checks, wherever ``ILTERO_AWS_CAPTURES`` names the folder holding the files,
that they are these exact files and that both sides name the same ARN for each resource of the type. Elsewhere,
as in CI, that check is skipped, and only the table's shape is checked.

The captures cover one provider version and the commercial ``aws`` partition.
A new provider version, or another partition, needs a new capture.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

from iltero_schemas.models.providers.aws import AwsResourceType


@dataclass(frozen=True)
class Capture:
    """The real output a type was checked against."""

    captured: str
    provider: str
    # SHA-256 of ``terraform show -json`` of the state, and of the AWS CLI's description of the same resource.
    state_sha256: str
    cloud_sha256: str


_PROVIDER = "hashicorp/aws 6.66.0"
_STATE = "6c9a977af0df08ae478d18ad4f8d8359f2574b21e820846374a5707d1266132e"

# What each verified type was checked against. The RDS capture describes four instances in one region. Two are
# in the state it is paired with, one belongs to another Terraform state, and one is not managed by Terraform.
VERIFIED_AGAINST: Mapping[AwsResourceType, Capture] = MappingProxyType(
    {
        "iam_role": Capture(
            "2026-09-23", _PROVIDER, _STATE, "ebc0095a6987e513f9fe68ba890ba9e3823cb692f65e7e81401835b9cf65a068"
        ),
        "kms_key": Capture(
            "2026-09-23", _PROVIDER, _STATE, "3d41142a430a7e5eb96d663068dae93d7b76a2a055da9c22be8638e001eb476a"
        ),
        "rds_instance": Capture(
            "2026-12-04",
            _PROVIDER,
            "03804f61ca382c65d625dec4fae6a783d40386299e711d41df30832ce82bad0e",
            "337d19c2cf7915de23e5119b4d4c6de9ee64bf173eeba96908d9f0af19ec3536",
        ),
        "s3_bucket": Capture(
            "2026-09-23", _PROVIDER, _STATE, "f4495abf3d01a7af73991303a7b2699b3423584a76a46686047c5bf3538e8e00"
        ),
        "security_group": Capture(
            "2026-09-23", _PROVIDER, _STATE, "c9857d9e603fba206e3bcac8e52edc7d58e0289960f0197b35af5b54b683e723"
        ),
    }
)
# The types that may bind: exactly those with a capture above.
VERIFIED_RESOLVERS: frozenset[AwsResourceType] = frozenset(VERIFIED_AGAINST)
