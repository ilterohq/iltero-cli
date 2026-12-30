"""The build's attestation: a signed statement of how the image was built, kept as a Sigstore bundle.

The CLI keeps the bundle as the pipeline gave it and does not check its
signature, so the record says it was not verified. It does read what the
bundle says, by the contract's rule: the bundle must carry a signed in-toto
statement of the build's SLSA provenance, and the statement must name the
image by its own digest. For an image built for several platforms, that is the
index digest. A plain signature of the image says nothing about how it was
built, so the CLI refuses it. The CLI also decodes the statement so that the
redaction check covers it.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from iltero_schemas.models.image.attestation import (
    MAX_ATTESTATION_BYTES,
    attestation_statement_of,
    check_attestation_subject,
)

from iltero.assurance.adapters._io import parse_json
from iltero.assurance.given import GivenJson, given_file, read_given_json
from iltero.core.exceptions import InvalidInputError


@dataclass(frozen=True, repr=False)
class Attestation:
    """A Sigstore bundle, the digests its statement names, and the statement itself."""

    given: GivenJson
    subject_digests: frozenset[str]
    # The in-toto statement the bundle signs, decoded, so the redaction check reads it too.
    statement: Any


def read_attestation(path: Path, image_digest: str) -> Attestation:
    """Read ``path`` as the attestation of the image whose own digest is ``image_digest``."""
    data, document = read_given_json(path, max_bytes=MAX_ATTESTATION_BYTES)
    return attestation_of(data, document, path, image_digest)


def attestation_of(data: bytes, document: Any, path: Path, image_digest: str) -> Attestation:
    """The Sigstore bundle ``document``, parsed from ``data`` read from ``path``, about the image ``image_digest``.

    ``image check`` reads the attestation it is given with it.
    """
    try:
        found = attestation_statement_of(data)
        check_attestation_subject(image_digest, found)
    except ValueError as exc:
        raise InvalidInputError(f"{path}: {exc}") from None
    payload = document["dsseEnvelope"]["payload"]
    try:
        statement = parse_json(base64.b64decode(payload, validate=True), str(path), markers_allowed=False)
    except (binascii.Error, ValueError):
        raise InvalidInputError(f"{path}: The bundle's statement is not base64.") from None
    return Attestation(
        GivenJson(given_file(path, data, document["mediaType"]), document), frozenset(found.subject_digests), statement
    )
