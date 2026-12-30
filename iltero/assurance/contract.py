"""Identifying the installed shared contract (``iltero-schemas``).

A record names the contract package by its version and by the digest the
package itself defines (``iltero_schemas.distribution``). Before the digest is
reported, the package checks every one of its files against the list its
wheel carries. A development checkout installed in editable mode has no such
list, so it has no digest.
"""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version
from typing import Final

from iltero_schemas.distribution import ContractIdentity, ContractIntegrityError, installed_identity

from iltero.core.exceptions import EvaluatorError, IntegrityError


def contract_identity() -> ContractIdentity:
    """The installed contract package. Raises when it cannot be identified, or when its files were changed."""
    try:
        identity = installed_identity()
    except ContractIntegrityError as exc:
        raise IntegrityError(f"The installed iltero-schemas does not match its own file list: {exc}") from None
    if identity is None:
        raise EvaluatorError("The installed iltero-schemas has no package metadata, so a record cannot name it.")
    return identity


# What is shown as the contract version when the installed package has no metadata, as in a source checkout.
UNKNOWN_CONTRACT_VERSION: Final = "unknown"


def contract_version() -> str:
    """The version of the installed contract package, or ``unknown`` when it has no metadata. It is only shown."""
    try:
        return version("iltero-schemas")
    except PackageNotFoundError:
        return UNKNOWN_CONTRACT_VERSION
