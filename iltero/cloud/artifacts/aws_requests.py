"""What storing to and reading from an S3 bucket both need of S3's answers."""

from __future__ import annotations

from typing import TYPE_CHECKING, Final, Protocol

try:
    import boto3
    import botocore.session
    from botocore.config import Config
    from botocore.exceptions import ClientError
except ModuleNotFoundError:  # The aws extra is not installed, so no request is ever made.
    pass

if TYPE_CHECKING:
    from mypy_boto3_s3 import S3Client
    from mypy_boto3_sts import STSClient

URI_SCHEME: Final = "s3://"
# The status S3 gives for a bucket that does not exist.
NOT_FOUND: Final = 404
# The header S3 names a bucket's region in, also on an answer that refuses the request.
_REGION_HEADER: Final = "x-amz-bucket-region"


class Clients(Protocol):
    """The AWS clients a request is made with, from the caller's own credentials."""

    def sts(self) -> STSClient: ...

    def s3(self, region: str | None) -> S3Client: ...


class SessionClients:
    """The clients of one boto3 session, which reads the standard AWS credential chain. ``config`` sets a client's
    time limits and retries; ``None`` leaves boto3's own.

    An endpoint URL set in the environment or in an AWS configuration file is ignored, also by the AWS clients the
    credential chain creates.
    """

    def __init__(self, config: Config | None = None) -> None:
        session = botocore.session.get_session()
        # The published types leave this option out.
        aws_endpoints_only = Config(ignore_configured_endpoint_urls=True)  # type: ignore[call-arg]
        session.set_default_client_config(aws_endpoints_only)
        self._session = boto3.session.Session(botocore_session=session)
        self._config = config

    def sts(self) -> STSClient:
        return self._session.client("sts", config=self._config)

    def s3(self, region: str | None) -> S3Client:
        return self._session.client("s3", region_name=region, config=self._config)


def error_of(exc: ClientError) -> str:
    """The error's code and the request id AWS gave it. AWS's own message is left out: it can name the account."""
    code = exc.response.get("Error", {}).get("Code", "no error code")
    request_id = exc.response.get("ResponseMetadata", {}).get("RequestId")
    return f"{code} (request id {request_id})" if request_id else code


def find_region(s3: S3Client, bucket: str, account: str) -> tuple[str | None, int | None]:
    """The bucket's region, which S3 names in its answer to ``HeadBucket`` even when it refuses the request, and the
    status of that answer."""
    status: int | None
    try:
        answered = s3.head_bucket(Bucket=bucket, ExpectedBucketOwner=account)["ResponseMetadata"]
        status, headers = answered["HTTPStatusCode"], answered["HTTPHeaders"]
    except ClientError as exc:
        refused = exc.response.get("ResponseMetadata", {})
        status, headers = refused.get("HTTPStatusCode"), refused.get("HTTPHeaders", {})
    return headers.get(_REGION_HEADER), status
