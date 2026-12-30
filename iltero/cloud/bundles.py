"""Downloading the run's signed bundle of checks, and trusting it only after every check passes.

A tracked run evaluates the assertions the server signed into the run's
bundle. Before the CLI uses the bundle it checks, in order:

1. The bundle is the one the run settings name: the same content digest and tarball digest.
2. This CLI is not older than the oldest version the bundle allows.
3. The contract package's own check passes. It rebuilds every module from
   the assertion sources the bundle carries and requires the tarball to hold
   exactly those files. It refuses a key the signing keys file does not list.
4. The ES256 signature verifies with that key.
5. Every assertion the run owes is in the bundle, with the same version and digest.

The keys are those of the server's signing keys file. A record keeps the digest
of the file, so it says which file its stage used.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final
from urllib.parse import urlparse

from iltero_schemas.bundle import BundleError, check_descriptor, signature_of
from iltero_schemas.models.common.bundle import BundleAssertion, BundleDescriptor
from iltero_schemas.trust import SigningKeysFile

from iltero.assurance.bundle.build import ServedBundleIdentity
from iltero.assurance.bundle.signing_keys import SigningKeyRefusedError
from iltero.assurance.bundle.trust import verify_es256
from iltero.cloud.cli_version import refuse_an_older_cli
from iltero.cloud.credentials import RunToken
from iltero.cloud.models.runs import RunTermsResponse
from iltero.cloud.route import Route
from iltero.cloud.transport import SERVER, Transport
from iltero.core.exceptions import IntegrityError

# Far more than any bundle the server serves. A larger answer is refused before it is read whole.
BUNDLE_ANSWER_CAP: Final = 64 * 1024 * 1024

GET_BUNDLE: Final[Route[Any, BundleDescriptor, RunToken, Any]] = Route(
    name="get_bundle",
    purpose="fetching the run's assertion bundle",
    peer=SERVER,
    method="GET",
    path="assurance/bundle",
    credential=RunToken,
    query=None,
    request=None,
    answer=BundleDescriptor,
    success=200,
    statuses=frozenset({200, 401, 429, 503}),
    answer_cap=BUNDLE_ANSWER_CAP,
    idempotent=True,
    body_is_file=False,
    other_answers={},
    request_cap=None,
)


@dataclass(frozen=True)
class TrustedBundle:
    """A bundle that passed every check: the descriptor, its files as compared, the key that signed it, and the digest
    of the signing keys file that lists that key."""

    descriptor: BundleDescriptor
    files: Mapping[str, bytes]
    key_id: str
    signing_keys_file_digest: str
    # The bundle's assertions the run owes, with their sources.
    owed: tuple[BundleAssertion, ...]
    # Every assertion the bundle holds, whether or not the run owes it.
    bundled: tuple[BundleAssertion, ...]

    @property
    def tarball(self) -> bytes:
        """The signed tarball, as the server served it."""
        return base64.b64decode(self.descriptor.tarball)

    @property
    def identity(self) -> ServedBundleIdentity:
        """How the descriptor names the bundle: its two digests and the key that signed it."""
        return ServedBundleIdentity(
            self.descriptor.tarball_digest, self.descriptor.content_digest, self.key_id, self.signing_keys_file_digest
        )


def fetch_bundle(
    transport: Transport,
    token: RunToken,
    terms: RunTermsResponse,
    signing_keys: SigningKeysFile,
    api_url: str,
    *,
    signing_keys_named: str,
) -> TrustedBundle:
    """Download the bundle of the token's run and return it once ``trusted`` accepts it."""
    descriptor = transport.call(GET_BUNDLE, token)
    return trusted(descriptor, terms, signing_keys, api_url, signing_keys_named=signing_keys_named)


def trusted(
    descriptor: BundleDescriptor,
    terms: RunTermsResponse,
    signing_keys: SigningKeysFile,
    api_url: str,
    *,
    signing_keys_named: str,
) -> TrustedBundle:
    """``descriptor`` once it passes every check above under the keys of ``signing_keys``. Raise otherwise.

    ``api_url`` is the server the project is linked to, which a refusal of the signing key names.
    ``signing_keys_named`` says where the signing keys file came from, as that refusal says it.
    """
    named = terms.run_settings.bundle
    if (descriptor.content_digest, descriptor.tarball_digest) != (named.content_digest, named.tarball_digest):
        raise IntegrityError("The server sent a bundle other than the one the run settings name.")
    if descriptor.minimum_cli_version != terms.run_settings.minimum_cli_version:
        raise IntegrityError("The bundle and the run settings name different minimum CLI versions.")
    refuse_an_older_cli(descriptor.minimum_cli_version)
    _refuse_a_key_the_file_does_not_allow(descriptor.key_id, signing_keys, api_url, signing_keys_named)
    try:
        checked = check_descriptor(descriptor, signing_keys.keys)
        signed, signature = signature_of(descriptor)
    except BundleError as exc:
        raise IntegrityError(f"The bundle fails its check: {exc}") from exc
    verify_es256(checked.key, signed, signature, document="the bundle")
    owed = {(a.id, a.version, a.digest) for a in terms.run_settings.required_assertions}
    held = {(a.id, a.version, a.digest): a for a in descriptor.assertions}
    if not owed <= set(held):
        raise IntegrityError("The bundle lacks an assertion the run requires, or holds it at another version.")
    return TrustedBundle(
        descriptor,
        checked.files,
        descriptor.key_id,
        signing_keys.file_digest,
        tuple(held[ref] for ref in sorted(owed)),
        tuple(descriptor.assertions),
    )


def _refuse_a_key_the_file_does_not_allow(key_id: str, signing_keys: SigningKeysFile, api_url: str, named: str) -> None:
    """Raise when the file does not list the bundle's signing key, or lists it as revoked."""
    key = signing_keys.keys.get(key_id)
    if key is not None and key.can_verify:
        return
    refusal = "does not list" if key is None else "lists as revoked"
    raise SigningKeyRefusedError(
        f"The server's bundle is signed by key {key_id}, which the signing keys file {named} {refusal}. The project "
        f"is linked to {urlparse(api_url).netloc}."
    )
