"""Who signed an audit package or a run statement, and what made a check and when, as text and as JSON."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from iltero.assurance.car.audit_package.package_files import time_text
from iltero.assurance.car.report.display import audit_package_signed_by, signed_by
from iltero.assurance.car.signer import Signer
from iltero.assurance.contract import contract_version
from iltero.version import __version__


def statement_signer(source: Signer) -> str:
    """Who signed a run statement, in the contract's words."""
    return signed_by(source.key_id, source.file)


def package_signer(source: Signer) -> str:
    """Who signed the audit package, in the contract's words."""
    return audit_package_signed_by(source.key_id, source.file)


def signer_json(source: Signer, sentence: str) -> dict[str, Any]:
    return {"key_id": source.key_id, "sentence": sentence}


def checked_by_sentence(checked_at: datetime) -> str:
    """The version of the CLI and of the contract that made a check, and when."""
    at = time_text(checked_at)
    return f"Checked by iltero {__version__} with contract version {contract_version()} at {at}."


def checked_by_json(checked_at: datetime) -> dict[str, str]:
    return {"cli_version": __version__, "contract_version": contract_version(), "checked_at": time_text(checked_at)}
