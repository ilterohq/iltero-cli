"""Which Terraform providers are a cloud's own, and where each writes a resource's cloud identifier.

A resource names a cloud resource only when that cloud's own provider manages
it. A provider whose source merely ends in the cloud's name is someone else's,
so the full source is compared, from either registry. Each cloud's provider
writes the resource's identifier under its own key: for AWS, its ARN (Amazon
Resource Name) under ``arn``. These are facts about Terraform's providers, so
they live with the Terraform adapter. The cloud resolvers read only the cloud's
name, the resource's category and the identifier.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

# Each cloud's own provider, by its full source, from either registry, and the cloud's name.
CLOUD_PROVIDERS: Mapping[str, str] = MappingProxyType(
    {
        "registry.terraform.io/hashicorp/aws": "aws",
        "registry.opentofu.org/hashicorp/aws": "aws",
    }
)
# Types the contract gives a category that a cloud resolver knows, but that no captured real output has shown to reach
# that resource. Each stays without a resolver until one does.
TYPES_NOT_CAPTURED: frozenset[str] = frozenset(
    {
        "aws_default_security_group",
        "aws_iam_service_linked_role",
        "aws_kms_external_key",
        "aws_kms_replica_external_key",
    }
)
# The key in a resource's values that each cloud's own provider writes the resource's cloud identifier under.
IDENTIFIER_KEYS: Mapping[str, str] = MappingProxyType({"aws": "arn"})
