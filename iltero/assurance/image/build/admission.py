"""Deciding whether to admit an image a tracked build checked, from the files the build attached to it.

The contract's ``admit_image`` makes the decision. The CLI reads the four files it needs, each within its limit, and
the signing keys file. The decision admits an image only when the build's record, attached to the image, is the record
the run statement lists as the one that counts, the run statement's signature holds against those keys, and the record
says the checks the server required were met with its evidence whole. Any failure of the decision itself means not
admitted.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from iltero_schemas.admission import AdmissionDecision, AdmissionExpectations, admit_image
from iltero_schemas.canonical import now_rfc3339_milliseconds
from iltero_schemas.models.common.sent_documents import RECORD_LIMITS
from iltero_schemas.models.image.attached_build_record import ATTACHED_BUILD_RECORD_LIMITS
from iltero_schemas.statement import read_run_statement
from iltero_schemas.statement.envelope import read_envelope
from iltero_schemas.trust import SigningKeysFile
from pydantic import ValidationError

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.bundle.trust import es256_signature_verifies
from iltero.assurance.car.run_statement_file import statement_bytes
from iltero.assurance.car.signer import (
    reported,
    signing_keys_file_notes,
    signing_keys_file_words,
    statement_signed_at,
)
from iltero.core.console import print_detail, print_info
from iltero.core.exceptions import EvaluatorError, InvalidInputError
from iltero.core.fs import read_capped
from iltero.core.strict_json import DuplicateKeyError, strict_loads
from iltero.core.trusted_file import read_capped_unreplaceable

# The largest expectations file the CLI reads. The contract caps what the file lists (256 sources, 256 pipeline
# definitions and 1,024 assertion digests), which fits well within this size.
MAX_EXPECTATIONS_BYTES: Final = 1024 * 1024
# How many of the problems found in an expectations file the CLI names. The rest are counted.
MAX_EXPECTATIONS_PROBLEMS_SHOWN: Final = 5
# What the text output says an admitted image matched: the build's image, or one of its platform images.
MATCHED: Final = {"image": "the build's image", "platform_image": "a platform image of the build"}


@dataclass(frozen=True)
class AdmissionFiles:
    """The image asked about, by digest, and the files its admission is decided from.

    ``manifest`` is the build's record attached to the image. ``record`` and ``statement`` are the two files the
    manifest names: the build's record and the run statement's envelope. ``expectations`` says what the check expects
    of the build.
    """

    image_digest: str
    manifest: Path
    record: Path
    statement: Path
    expectations: Path


def read_expectations(path: Path) -> AdmissionExpectations:
    """The expectations in the file at ``path``, read as strict JSON and then by the contract's model.

    The file decides which builds are admitted and nothing signs it, so the CLI refuses it when another user could
    replace it. A file the contract does not accept is an input error.
    """
    data = read_capped_unreplaceable(path, MAX_EXPECTATIONS_BYTES)
    try:
        # Strict JSON first, so a key given twice is refused rather than read as its last value.
        strict_loads(data)
    except DuplicateKeyError:
        raise InvalidInputError(f"{path}: This is not strict JSON, because a key is given twice.") from None
    except (ValueError, RecursionError) as exc:
        raise InvalidInputError(f"{path}: This is not strict JSON: {exc}") from None
    try:
        return AdmissionExpectations.model_validate_json(data)
    except ValidationError as exc:
        raise InvalidInputError(
            f"{path}: This is not an admission expectations file that this CLI reads: {_problems(exc)}"
        ) from None


def _problems(exc: ValidationError) -> str:
    """The first problems the contract's model found, each as where it is and what is wrong."""
    errors = exc.errors()
    shown = [f"{'.'.join(str(part) for part in error['loc'])}: {error['msg']}" for error in errors]
    more = len(errors) - MAX_EXPECTATIONS_PROBLEMS_SHOWN
    return "; ".join(shown[:MAX_EXPECTATIONS_PROBLEMS_SHOWN]) + (f"; and {more} more" if more > 0 else "")


def decide_admission(files: AdmissionFiles, signing_keys_source: SigningKeysSource) -> tuple[AdmissionDecision, bytes]:
    """Whether to admit the image ``files`` names, with the bytes of the run statement the decision was made from.

    Files the CLI cannot read, and a signing keys file that is refused or expired, are input errors. A failure of the
    decision itself is an evaluator error, so it never admits."""
    # The signing keys file first: admission is a live decision, so it needs a file that has not expired.
    signing_keys = signing_keys_source.current_file(now_rfc3339_milliseconds())
    manifest = read_capped(files.manifest, ATTACHED_BUILD_RECORD_LIMITS.max_bytes)
    record = read_capped(files.record, RECORD_LIMITS.max_bytes)
    statement = statement_bytes(files.statement)
    expectations = read_expectations(files.expectations)
    try:
        decision = admit_image(
            files.image_digest,
            manifest,
            record,
            statement,
            expectations,
            keys=signing_keys.keys,
            signature_check=es256_signature_verifies,
        )
    except Exception as exc:
        raise EvaluatorError(
            f"Not admitted: the CLI could not make the admission decision ({type(exc).__name__})."
        ) from None
    return decision, statement


def admission_file_notes(decision: AdmissionDecision, signing_keys: SigningKeysFile, statement: bytes) -> list[str]:
    """The notes on the age of the signing keys file. ``statement`` is the run statement the decision was made with,
    which a decision that names a run has verified."""
    signed_at = []
    if decision.run_id is not None:
        payload = read_envelope(statement).payload
        signed_at.append(statement_signed_at(read_run_statement(payload).predicate))
    return signing_keys_file_notes(
        reported(signing_keys),
        checked_at=now_rfc3339_milliseconds(),
        signed_at=signed_at,
        signature_verified=decision.run_id is not None,
    )


def render_admission_text(
    decision: AdmissionDecision, signing_keys: SigningKeysFile, file_notes: Sequence[str]
) -> None:
    """Print the decision, then what it was made against."""
    # The contract starts an admitted decision's sentence with "admitted:". Any other sentence says why not.
    sentence = decision.sentence if decision.admitted else f"not admitted: {decision.sentence}"
    print_info(f"{sentence[0].upper()}{sentence[1:]}.")
    print_detail("Image", decision.image_digest)
    if decision.matched is not None:
        print_detail("Matched", MATCHED[decision.matched])
    if decision.run_id is not None:
        print_detail("Run", decision.run_id)
        print_detail("Run ended at", decision.run_ended_at)
        print_detail("Record", decision.record_digest)
        print_detail("Signed by", decision.key_id)
    print_detail("Expectations", decision.expectations_digest)
    print_detail("Signing keys file", signing_keys_file_words(reported(signing_keys)))
    for note in file_notes:
        print_info(f"  {note}")
