"""A record that names a bundle signing key the signing keys file lacks does not hold together."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.trust import KeyNotHeldError

from iltero.assurance.car import verified
from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.verified import verify_record
from iltero.core.exceptions import IntegrityError
from iltero.core.exit_codes import ExitCode
from tests.signing_keys_helper import signing_keys_source


def _raising(error: Exception) -> Any:
    def report(*args: Any, **kwargs: Any) -> Any:
        raise error

    return report


def test_a_key_the_signing_keys_file_does_not_hold_is_an_integrity_failure(
    recorded: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(verified, "verification_report", _raising(KeyNotHeldError("a-key")))
    with pytest.raises(IntegrityError, match="bundle signing key that the signing keys file does not list") as caught:
        verify_record(
            load_record(recorded / "units" / "root"),
            signing_keys_source(),
            None,
            cited_files_hold=True,
            compare_with=NO_RECORDS_TO_COMPARE,
        )
    assert caught.value.code is ExitCode.INTEGRITY_FAILED
