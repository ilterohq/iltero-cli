"""Reading kept files back from an Amazon S3 bucket, with the reader's own AWS credentials.

Each request names one exact key, and the account expected to own the bucket. The CLI lists only the versions of one
key, never the bucket. A body is read to the most the caller asks for, whatever length S3 announces.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final

from iltero_schemas.models.common.fields import STORE_PREFIX_MAX_BYTES

from iltero.assurance.car.storage_fetch.objects import (
    ObjectAbsentError,
    ObjectDeletedError,
    ObjectNotReadError,
    StoredBytes,
    StoredVersion,
    StoredVersions,
)
from iltero.cloud.artifacts.aws_requests import (
    NOT_FOUND,
    URI_SCHEME,
    Clients,
    SessionClients,
    error_of,
    find_region,
)
from iltero.cloud.models.aws_artifact_store import S3_PREFIX_PATTERN
from iltero.core.exceptions import UsageError

try:
    from botocore.config import Config
    from botocore.exceptions import BotoCoreError, ClientError
    from urllib3.exceptions import HTTPError
except ModuleNotFoundError:  # The aws extra is not installed: no reader is made.
    pass

if TYPE_CHECKING:
    from mypy_boto3_s3 import S3Client
    from mypy_boto3_s3.type_defs import GetObjectRequestTypeDef, ListObjectVersionsRequestTypeDef

# How long the CLI waits to connect, and for S3 to send more of an answer, before it gives up on a request.
CONNECT_TIMEOUT_SECONDS: Final = 10
READ_TIMEOUT_SECONDS: Final = 60
# How many times a request is sent in all, the first included, when S3 is busy or cannot be reached.
REQUEST_ATTEMPTS: Final = 3
# The most versions of one key the CLI looks at, and the most pages of the version list it asks for.
MAX_VERSIONS: Final = 20
MAX_VERSION_PAGES: Final = 5
_CHUNK_BYTES: Final = 1024 * 1024
_ACCOUNT: Final = re.compile(r"[0-9]{12}")
_NO_SUCH_KEY: Final = "NoSuchKey"
_DELETE_MARKER_HEADER: Final = "x-amz-delete-marker"
_ACCESS_DENIED: Final = "AccessDenied"
# S3 answers a read of an object that is not there with this error too, when the caller may not list the bucket.
_LATEST_DENIED_HINT: Final = "the file may be missing, or the credentials may lack permission"
_DENIED_HINT: Final = "the credentials may lack permission"


@dataclass(frozen=True)
class Location:
    """A checked location: the bucket, the folders under it and the account that must own the bucket, when named."""

    uri: str
    bucket: str
    prefix: str
    owner: str | None


def parse_location(uri: str, bucket_owner: str | None) -> Location:
    """The bucket and folders ``uri`` names. It is the prefix above the run folders."""
    if not uri.endswith("/"):
        raise UsageError(f"--from must end with '/'. Did you mean {uri}/ ?")
    if not re.fullmatch(S3_PREFIX_PATTERN, uri) or len(uri.encode()) > STORE_PREFIX_MAX_BYTES:
        raise UsageError(
            f"--from must be {URI_SCHEME}, then a bucket and at least one folder. It must end with '/' and have at "
            f"most {STORE_PREFIX_MAX_BYTES} bytes."
        )
    bucket, _, prefix = uri.removeprefix(URI_SCHEME).partition("/")
    if bucket_owner is not None and not _ACCOUNT.fullmatch(bucket_owner):
        raise UsageError("--bucket-owner must be an account id of 12 digits.")
    return Location(uri, bucket, prefix, bucket_owner)


def _client_config() -> Config:
    return Config(
        connect_timeout=CONNECT_TIMEOUT_SECONDS,
        read_timeout=READ_TIMEOUT_SECONDS,
        retries={"total_max_attempts": REQUEST_ATTEMPTS, "mode": "standard"},
    )


def read_clients() -> Clients:
    """The caller's clients, with the time limits and retries of a read."""
    return SessionClients(_client_config())


@dataclass(frozen=True)
class _Bucket:
    s3: S3Client
    owner: str


class S3Reader:
    """Reads the objects under one location. The first read finds the account and the bucket's region."""

    def __init__(self, provider: str, location: Location, clients: Callable[[], Clients] = read_clients) -> None:
        self._provider = provider
        self._location = location
        self._clients = clients
        self._bucket: _Bucket | ObjectNotReadError | None = None

    @property
    def provider(self) -> str:
        return self._provider

    @property
    def location(self) -> str:
        return self._location.uri

    def _open(self) -> _Bucket:
        """The bucket, found once. A failure is kept, so every key reports it without asking again."""
        if self._bucket is None:
            try:
                self._bucket = self._find_bucket()
            except ClientError as exc:
                self._bucket = ObjectNotReadError(f"the storage could not be reached: {error_of(exc)}")
            except BotoCoreError as exc:
                self._bucket = ObjectNotReadError(f"the storage could not be reached: {type(exc).__name__}")
            except ObjectNotReadError as exc:
                self._bucket = exc
        if isinstance(self._bucket, ObjectNotReadError):
            raise self._bucket
        return self._bucket

    def _find_bucket(self) -> _Bucket:
        clients = self._clients()
        owner = self._location.owner or clients.sts().get_caller_identity()["Account"]
        region, status = find_region(clients.s3(None), self._location.bucket, owner)
        if region is None:
            what = "was not found" if status == NOT_FOUND else "did not name its region"
            raise ObjectNotReadError(f"the bucket {self._location.bucket} {what}")
        return _Bucket(clients.s3(region), owner)

    def latest(self, key: str, most: int) -> StoredBytes:
        return self._get(key, None, most)

    def version(self, key: str, version_id: str, most: int) -> StoredBytes:
        return self._get(key, version_id, most)

    def _get(self, key: str, version_id: str | None, most: int) -> StoredBytes:
        bucket = self._open()
        request: GetObjectRequestTypeDef = {
            "Bucket": self._location.bucket,
            "Key": f"{self._location.prefix}{key}",
            "ExpectedBucketOwner": bucket.owner,
        }
        if version_id is not None:
            request["VersionId"] = version_id
        try:
            answer = bucket.s3.get_object(**request)
            body = answer["Body"]
            try:
                content = _read_up_to(body, most)
            finally:
                body.close()
        except ClientError as exc:
            if version_id is None and exc.response.get("Error", {}).get("Code") == _NO_SUCH_KEY:
                headers = exc.response.get("ResponseMetadata", {}).get("HTTPHeaders", {})
                if headers.get(_DELETE_MARKER_HEADER) == "true":
                    raise ObjectDeletedError from None
                raise ObjectAbsentError from None
            raise ObjectNotReadError(_reason(exc, latest=version_id is None)) from None
        except (BotoCoreError, HTTPError, OSError) as exc:
            raise ObjectNotReadError(type(exc).__name__) from None
        return StoredBytes(content, answer.get("VersionId"))

    def versions(self, key: str) -> StoredVersions:
        bucket = self._open()
        exact = f"{self._location.prefix}{key}"
        request: ListObjectVersionsRequestTypeDef = {
            "Bucket": self._location.bucket,
            "Prefix": exact,
            "MaxKeys": MAX_VERSIONS + 1,
            "ExpectedBucketOwner": bucket.owner,
        }
        found: list[StoredVersion] = []
        more = True
        try:
            for _ in range(MAX_VERSION_PAGES):
                page = bucket.s3.list_object_versions(**request)
                entries = page.get("Versions", [])
                found.extend(StoredVersion(e["VersionId"], e["Size"]) for e in entries if e["Key"] == exact)
                # Keys come in order, and the exact key sorts before every longer key that starts with it. So a
                # longer key means every version of the exact key has been seen.
                keys = [e["Key"] for e in entries] + [e["Key"] for e in page.get("DeleteMarkers", [])]
                if not page.get("IsTruncated") or any(each != exact for each in keys):
                    more = False
                    break
                if len(found) > MAX_VERSIONS:
                    break
                request["KeyMarker"] = page["NextKeyMarker"]
                request["VersionIdMarker"] = page["NextVersionIdMarker"]
        except ClientError as exc:
            raise ObjectNotReadError(_reason(exc, latest=False)) from None
        except BotoCoreError as exc:
            raise ObjectNotReadError(type(exc).__name__) from None
        return StoredVersions(tuple(found[:MAX_VERSIONS]), more or len(found) > MAX_VERSIONS)


def _reason(exc: ClientError, *, latest: bool) -> str:
    """Why a request about an object failed, without the provider's message. ``latest`` says that the request read
    the latest version."""
    if exc.response.get("Error", {}).get("Code") != _ACCESS_DENIED:
        return error_of(exc)
    return f"{error_of(exc)}: {_LATEST_DENIED_HINT if latest else _DENIED_HINT}"


def _read_up_to(body: Any, most: int) -> bytes:
    """At most ``most`` bytes of a streaming body, read until it ends."""
    held = bytearray()
    while len(held) < most:
        chunk = body.read(min(_CHUNK_BYTES, most - len(held)))
        if not chunk:
            break
        held += chunk
    return bytes(held)
