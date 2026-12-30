"""Storage in an Amazon S3 bucket, whose objects S3 Object Lock keeps until a date.

The CLI stores each file with one single-part ``PUT``, with the pipeline's own
AWS role from the standard credential chain. Each ``PUT`` carries:

- the SHA-256 of the file, so S3 refuses bytes that do not match it;
- ``If-None-Match: *``, so S3 never replaces an object that is already there;
- a ``COMPLIANCE`` lock until the storage's date, which no one can shorten;
- the pipeline's own account as the bucket's expected owner, so S3 refuses
  the upload when anyone else owns the bucket;
- the bucket's key, when the storage names one. The server names it by its bare
  id, and the CLI builds the full key ARN (Amazon Resource Name) from the
  bucket's region and the pipeline's own account.

When an object of that name is already there, the CLI reads its lock date and
extends it to the storage's date when that is later. When another upload of the
same name is in progress, it tries again.

The client, boto3, is installed with the ``aws`` extra.
"""

from __future__ import annotations

import base64
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Final

from iltero.assurance.car.storage_fetch.objects import ObjectReader
from iltero.cloud.artifacts.aws_read import S3Reader, parse_location
from iltero.cloud.artifacts.aws_requests import (
    NOT_FOUND,
    URI_SCHEME,
    Clients,
    SessionClients,
    error_of,
    find_region,
)
from iltero.cloud.artifacts.protocol import ArtifactFile, Stored
from iltero.cloud.models.artifact_store import ArtifactStore
from iltero.core.exceptions import EvaluatorError, RecordNotSavedError, UsageError

try:
    import boto3  # noqa: F401  # Imported to find out whether the client is installed.
    from botocore.exceptions import BotoCoreError, ClientError
except ModuleNotFoundError:  # The aws extra is not installed: ``check_installed`` says how to install it.
    _CLIENT_INSTALLED = False
else:
    _CLIENT_INSTALLED = True

if TYPE_CHECKING:
    from mypy_boto3_s3 import S3Client
    from mypy_boto3_s3.type_defs import PutObjectRequestTypeDef

PROVIDER: Final = "aws"
INSTALL_HINT: Final = "--store requires the AWS client. Install it with `pip install 'iltero-cli[aws]'`."
READ_INSTALL_HINT: Final = (
    "Reading this storage requires the AWS client. Install it with `pip install 'iltero-cli[aws]'`."
)
# The errors S3 gives when an object of that name is already there, and while another upload of it is in progress.
_ALREADY_THERE: Final = "PreconditionFailed"
_IN_PROGRESS: Final = "ConditionalRequestConflict"
# How many times the CLI sends one file while another upload of the same name is in progress, and the wait between.
_UPLOAD_ATTEMPTS: Final = 3
_RETRY_WAIT_SECONDS: Final = 1.0
# The error S3 gives when an object has no lock to read.
_NO_LOCK: Final = "NoSuchObjectLockConfiguration"


@dataclass(frozen=True)
class _Bucket:
    """The bucket one stage stores in, and what every request to it names."""

    s3: S3Client
    name: str
    prefix: str
    # The pipeline's own account, which must own the bucket.
    account: str
    store: ArtifactStore
    until: datetime
    key_arn: str | None


class S3Storage:
    """Keeps a run's files in an S3 bucket of the pipeline's own AWS account, and reads them back."""

    def __init__(
        self,
        clients: Callable[[], Clients] = SessionClients,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._clients = clients
        self._sleep = sleep

    @property
    def provider(self) -> str:
        return PROVIDER

    @property
    def uri_scheme(self) -> str:
        return URI_SCHEME

    @property
    def location_example(self) -> str:
        return f"{URI_SCHEME}<bucket>/<folder>/"

    def check_installed(self) -> None:
        if not _CLIENT_INSTALLED:
            raise UsageError(INSTALL_HINT)

    def reader(self, location: str, bucket_owner: str | None) -> ObjectReader:
        parsed = parse_location(location, bucket_owner)
        if not _CLIENT_INSTALLED:
            raise EvaluatorError(READ_INSTALL_HINT)
        return S3Reader(PROVIDER, parsed)

    def store(self, store: ArtifactStore, files: Sequence[ArtifactFile]) -> list[Stored]:
        self.check_installed()
        name, _, prefix = store.uri_prefix.removeprefix(URI_SCHEME).partition("/")
        try:
            clients = self._clients()
            caller = clients.sts().get_caller_identity()
            account = caller["Account"]
            # The key's ARN is in the pipeline's own partition, as the ARN of its own identity names it.
            partition = caller["Arn"].split(":")[1]
            region = _bucket_region(clients.s3(None), name, account)
            key_arn = (
                None
                if store.encryption_key_id is None
                else f"arn:{partition}:kms:{region}:{account}:key/{store.encryption_key_id}"
            )
            bucket = _Bucket(
                clients.s3(region), name, prefix, account, store, datetime.fromisoformat(store.retention_until), key_arn
            )
            return [self._put(bucket, file) for file in files]
        except ClientError as exc:
            raise RecordNotSavedError(f"The CLI could not reach the run's storage: {error_of(exc)}.") from None
        except BotoCoreError as exc:
            raise RecordNotSavedError(f"The CLI could not reach the run's storage: {type(exc).__name__}.") from None

    def _put(self, bucket: _Bucket, file: ArtifactFile) -> Stored:
        key = f"{bucket.prefix}{file.name}"
        request: PutObjectRequestTypeDef = {
            "Bucket": bucket.name,
            "Key": key,
            "Body": file.content,
            "ContentType": file.media_type,
            "ChecksumSHA256": base64.b64encode(bytes.fromhex(file.hex_digest)).decode("ascii"),
            "IfNoneMatch": "*",
            "ObjectLockMode": bucket.store.retention_mode,
            "ObjectLockRetainUntilDate": bucket.until,
            "ExpectedBucketOwner": bucket.account,
        }
        if bucket.key_arn is not None:
            request["ServerSideEncryption"] = "aws:kms"
            request["SSEKMSKeyId"] = bucket.key_arn
        for attempt in range(1, _UPLOAD_ATTEMPTS + 1):
            try:
                bucket.s3.put_object(**request)
                return Stored.STORED
            except ClientError as exc:
                code = exc.response.get("Error", {}).get("Code")
                if code == _ALREADY_THERE:
                    return _extend_lock(bucket, key, file)
                if code != _IN_PROGRESS:
                    raise _not_stored(file, exc) from None
            if attempt < _UPLOAD_ATTEMPTS:
                self._sleep(_RETRY_WAIT_SECONDS)
        raise RecordNotSavedError(
            f"{file.path}: Another upload of the same file was still in progress after {_UPLOAD_ATTEMPTS} attempts."
        )


def _bucket_region(s3: S3Client, bucket: str, account: str) -> str:
    region, status = find_region(s3, bucket, account)
    if region:
        return region
    if status == NOT_FOUND:
        raise RecordNotSavedError(f"The run's storage bucket {bucket} was not found.")
    raise RecordNotSavedError(f"The CLI could not find the region of the run's storage bucket {bucket}.")


def _extend_lock(bucket: _Bucket, key: str, file: ArtifactFile) -> Stored:
    """Keep an object that is already there locked in the storage's mode, at least until the storage's date."""
    mode = bucket.store.retention_mode
    try:
        held = bucket.s3.get_object_retention(Bucket=bucket.name, Key=key, ExpectedBucketOwner=bucket.account)
        retention = held.get("Retention", {})
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != _NO_LOCK:
            raise _not_stored(file, exc) from None
        retention = {}
    held_until = retention.get("RetainUntilDate")
    if retention.get("Mode") == mode and held_until is not None and held_until >= bucket.until:
        return Stored.ALREADY_STORED
    try:
        bucket.s3.put_object_retention(
            Bucket=bucket.name,
            Key=key,
            Retention={"Mode": mode, "RetainUntilDate": max(bucket.until, held_until or bucket.until)},
            ExpectedBucketOwner=bucket.account,
        )
    except ClientError as exc:
        raise _not_stored(file, exc) from None
    return Stored.LOCK_EXTENDED


def _not_stored(file: ArtifactFile, exc: ClientError) -> RecordNotSavedError:
    return RecordNotSavedError(f"{file.path}: The run's storage refused the file ({error_of(exc)}).")


AWS_S3: Final = S3Storage()
