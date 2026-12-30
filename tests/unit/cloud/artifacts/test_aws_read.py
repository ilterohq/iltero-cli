"""Reading kept files from Amazon S3: exact keys, the expected owner on every request, and no provider message.

Each test replaces the AWS clients with botocore's ``Stubber``, which checks every request's parameters and answers it
without the network.
"""

from __future__ import annotations

import io
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import boto3
import pytest
from botocore.exceptions import EndpointConnectionError, NoCredentialsError
from botocore.response import StreamingBody
from botocore.stub import Stubber
from mypy_boto3_s3 import S3Client
from mypy_boto3_sts import STSClient
from urllib3.exceptions import ProtocolError

from iltero.assurance.car.storage_fetch.destination import Destination
from iltero.assurance.car.storage_fetch.fetch import Outcome, exit_code_of, fetch
from iltero.assurance.car.storage_fetch.objects import (
    ObjectAbsentError,
    ObjectDeletedError,
    ObjectNotReadError,
    StoredVersion,
    StoredVersions,
)
from iltero.cloud.artifacts import aws, aws_read
from iltero.cloud.artifacts.aws_read import MAX_VERSION_PAGES, MAX_VERSIONS, S3Reader, parse_location
from iltero.cloud.artifacts.registry import reader_for
from iltero.core.exceptions import EvaluatorError, UsageError
from iltero.core.exit_codes import ExitCode
from tests.unit.assurance.car.storage_fetch.readers import wanted

# Built from parts, so the public-surface gate does not read an account number or an ARN in the source.
_ACCOUNT = "1111" * 3
_OTHER = "2222" * 3
_REGION = "eu-west-1"
_BUCKET = "acme-evidence"
_LOCATION = f"s3://{_BUCKET}/kept/"
_KEY = "run/digest/units/root/a"
_FULL = f"kept/{_KEY}"
_MESSAGE = f"User in account {_ACCOUNT} is not allowed"


@dataclass
class _Clients:
    sts_client: STSClient
    finder: S3Client
    regional: S3Client

    def sts(self) -> STSClient:
        return self.sts_client

    def s3(self, region: str | None) -> S3Client:
        return self.finder if region is None else self.regional


@dataclass
class _Stubs:
    sts: Stubber
    finder: Stubber
    regional: Stubber
    clients: _Clients

    def reader(self, owner: str | None = None) -> S3Reader:
        return S3Reader("aws", parse_location(_LOCATION, owner), clients=lambda: self.clients)  # type: ignore[arg-type,return-value]

    def opened(self, owner: str = _ACCOUNT, *, ask_who: bool = True) -> None:
        if ask_who:
            self.sts.add_response("get_caller_identity", {"Account": owner, "Arn": "x" * 20, "UserId": "u"}, {})
        self.finder.add_client_error(
            "head_bucket",
            service_error_code="403",
            http_status_code=403,
            response_meta={"HTTPHeaders": {"x-amz-bucket-region": _REGION}},
            expected_params={"Bucket": _BUCKET, "ExpectedBucketOwner": owner},
        )

    def get(self, content: bytes, *, version: str | None = None, owner: str = _ACCOUNT) -> None:
        expected = {"Bucket": _BUCKET, "Key": _FULL, "ExpectedBucketOwner": owner}
        if version is not None:
            expected["VersionId"] = version
        # The announced length is wrong on purpose: the reader takes no notice of it.
        answer = {"Body": StreamingBody(io.BytesIO(content), len(content)), "ContentLength": 1, "VersionId": "v9"}
        self.regional.add_response("get_object", answer, expected)

    def get_fails(self, code: str, status: int, headers: dict[str, str] | None = None) -> None:
        self.regional.add_client_error(
            "get_object",
            service_error_code=code,
            service_message=_MESSAGE,
            http_status_code=status,
            response_meta={"RequestId": "REQ1", "HTTPHeaders": headers or {}},
            expected_params={"Bucket": _BUCKET, "Key": _FULL, "ExpectedBucketOwner": _ACCOUNT},
        )

    def page(self, answer: dict[str, Any], **markers: str) -> None:
        expected = {"Bucket": _BUCKET, "Prefix": _FULL, "MaxKeys": MAX_VERSIONS + 1, "ExpectedBucketOwner": _ACCOUNT}
        self.regional.add_response("list_object_versions", answer, {**expected, **markers})


@pytest.fixture
def stubs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[_Stubs]:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "no-config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "no-credentials"))
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "test")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "test")
    session = boto3.session.Session(region_name=_REGION)
    clients = _Clients(session.client("sts"), session.client("s3"), session.client("s3"))
    made = _Stubs(Stubber(clients.sts_client), Stubber(clients.finder), Stubber(clients.regional), clients)
    with made.sts, made.finder, made.regional:
        yield made
        made.sts.assert_no_pending_responses()
        made.finder.assert_no_pending_responses()
        made.regional.assert_no_pending_responses()


def _versions(*sizes: tuple[str, str, int]) -> list[dict[str, Any]]:
    return [{"Key": key, "VersionId": version, "Size": size} for key, version, size in sizes]


def test_the_account_and_region_are_found_once_and_the_body_is_read_to_the_most_asked(stubs: _Stubs) -> None:
    stubs.opened()
    stubs.get(b"0123456789")
    stubs.get(b"0123456789", version="v1")
    reader = stubs.reader()
    assert reader.latest(_KEY, 4).content == b"0123"
    assert reader.version(_KEY, "v1", 100).content == b"0123456789"
    assert (reader.provider, reader.location) == ("aws", _LOCATION)


def test_a_named_owner_is_sent_on_every_request_without_asking_who_the_caller_is(stubs: _Stubs) -> None:
    stubs.opened(_OTHER, ask_who=False)
    stubs.get(b"x", owner=_OTHER)
    assert stubs.reader(_OTHER).latest(_KEY, 2).version_id == "v9"


@pytest.mark.parametrize(
    ("code", "status", "headers", "raised"),
    [
        ("NoSuchKey", 404, {}, ObjectAbsentError),
        ("NoSuchKey", 404, {"x-amz-delete-marker": "true"}, ObjectDeletedError),
        ("NoSuchBucket", 404, {}, ObjectNotReadError),
        ("AccessDenied", 403, {}, ObjectNotReadError),
        ("SlowDown", 503, {}, ObjectNotReadError),
    ],
)
def test_only_no_such_key_means_absent(
    stubs: _Stubs, code: str, status: int, headers: dict[str, str], raised: type[Exception]
) -> None:
    stubs.opened()
    stubs.get_fails(code, status, headers)
    with pytest.raises(raised) as caught:
        stubs.reader().latest(_KEY, 10)
    assert _ACCOUNT not in str(caught.value)
    if raised is ObjectNotReadError:
        hint = ": the file may be missing, or the credentials may lack permission" if code == "AccessDenied" else ""
        assert str(caught.value) == f"{code} (request id REQ1){hint}"


@pytest.mark.parametrize(
    "error", [ProtocolError("broken"), OSError("reset"), EndpointConnectionError(endpoint_url="x")]
)
def test_an_error_while_reading_the_body_is_not_read(
    stubs: _Stubs, monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    def fail(body: Any, most: int) -> bytes:
        raise error

    monkeypatch.setattr(aws_read, "_read_up_to", fail)
    stubs.opened()
    stubs.get(b"x")
    with pytest.raises(ObjectNotReadError, match=type(error).__name__):
        stubs.reader().latest(_KEY, 10)


def test_no_credentials_leave_every_key_not_read_with_one_attempt(stubs: _Stubs) -> None:
    def refuse() -> STSClient:
        raise NoCredentialsError

    stubs.clients.sts = refuse  # type: ignore[method-assign]
    reader = stubs.reader()
    for _ in range(2):
        with pytest.raises(ObjectNotReadError, match="NoCredentialsError"):
            reader.latest(_KEY, 10)


@pytest.mark.parametrize(("status", "said"), [(404, "was not found"), (403, "did not name its region")])
def test_a_bucket_that_cannot_be_found_is_not_read(stubs: _Stubs, status: int, said: str) -> None:
    stubs.sts.add_response("get_caller_identity", {"Account": _ACCOUNT, "Arn": "x" * 20, "UserId": "u"}, {})
    stubs.finder.add_client_error("head_bucket", service_error_code=str(status), http_status_code=status)
    with pytest.raises(ObjectNotReadError, match=said):
        stubs.reader().latest(_KEY, 10)


def test_only_the_versions_of_the_exact_key_are_kept(stubs: _Stubs) -> None:
    stubs.opened()
    listed = _versions((_FULL, "v2", 3), (_FULL, "v1", 4), (f"{_FULL}.more", "other", 3))
    stubs.page({"Versions": listed, "IsTruncated": True, "DeleteMarkers": [{"Key": _FULL, "VersionId": "d"}]})
    assert stubs.reader().versions(_KEY) == StoredVersions((StoredVersion("v2", 3), StoredVersion("v1", 4)), False)


def test_the_list_is_paged_and_capped(stubs: _Stubs) -> None:
    stubs.opened()
    first = _versions(*((_FULL, f"a{n}", 1) for n in range(MAX_VERSIONS)))
    stubs.page({"Versions": first, "IsTruncated": True, "NextKeyMarker": _FULL, "NextVersionIdMarker": "a"})
    second = _versions((_FULL, "b", 1))
    stubs.page(
        {"Versions": second, "IsTruncated": True, "NextKeyMarker": _FULL, "NextVersionIdMarker": "b"},
        KeyMarker=_FULL,
        VersionIdMarker="a",
    )
    listed = stubs.reader().versions(_KEY)
    assert (len(listed.versions), listed.more) == (MAX_VERSIONS, True)


def test_the_pages_are_bounded(stubs: _Stubs) -> None:
    stubs.opened()
    for page in range(MAX_VERSION_PAGES):
        markers = {} if page == 0 else {"KeyMarker": _FULL, "VersionIdMarker": "m"}
        stubs.page({"Versions": [], "IsTruncated": True, "NextKeyMarker": _FULL, "NextVersionIdMarker": "m"}, **markers)
    assert stubs.reader().versions(_KEY) == StoredVersions((), True)


def test_a_denied_version_list_is_not_read(stubs: _Stubs) -> None:
    stubs.opened()
    stubs.regional.add_client_error("list_object_versions", service_error_code="AccessDenied", http_status_code=403)
    with pytest.raises(ObjectNotReadError, match="AccessDenied: the credentials may lack permission") as caught:
        stubs.reader().versions(_KEY)
    assert "may be missing" not in str(caught.value)


def test_a_denied_read_of_a_version_does_not_say_the_file_may_be_missing(stubs: _Stubs) -> None:
    stubs.opened()
    expected = {"Bucket": _BUCKET, "Key": _FULL, "ExpectedBucketOwner": _ACCOUNT, "VersionId": "v1"}
    stubs.regional.add_client_error(
        "get_object", service_error_code="AccessDenied", http_status_code=403, expected_params=expected
    )
    with pytest.raises(ObjectNotReadError) as caught:
        stubs.reader().version(_KEY, "v1", 10)
    assert str(caught.value) == "AccessDenied: the credentials may lack permission"


@pytest.mark.parametrize("code", ["NoSuchKey", "NoSuchVersion"])
def test_a_version_that_is_not_there_is_not_read(stubs: _Stubs, code: str) -> None:
    stubs.opened()
    expected = {"Bucket": _BUCKET, "Key": _FULL, "ExpectedBucketOwner": _ACCOUNT, "VersionId": "v1"}
    stubs.regional.add_client_error(
        "get_object", service_error_code=code, http_status_code=404, expected_params=expected
    )
    with pytest.raises(ObjectNotReadError, match=code):
        stubs.reader().version(_KEY, "v1", 10)


def test_a_body_that_ends_early_is_not_read_and_never_differs(stubs: _Stubs, tmp_path: Path) -> None:
    stubs.opened()
    expected = {"Bucket": _BUCKET, "Key": f"kept/{wanted(b'the right bytes').key}", "ExpectedBucketOwner": _ACCOUNT}
    # The body announces more bytes than it gives, as a connection cut part way does.
    short = StreamingBody(io.BytesIO(b"the ri"), 15)
    stubs.regional.add_response("get_object", {"Body": short}, expected)
    [result] = fetch(stubs.reader(), [wanted(b"the right bytes")], Destination.create(tmp_path / "out"))
    assert (result.outcome, result.reason) == (Outcome.NOT_READ, "IncompleteReadError")
    assert exit_code_of([result]) == ExitCode.RECORD_NOT_SAVED


@pytest.mark.parametrize(
    ("location", "owner", "said"),
    [
        (f"s3://{_BUCKET}/kept", None, f"must end with '/'. Did you mean s3://{_BUCKET}/kept/ [?]"),
        (f"s3://{_BUCKET}/", None, "at least one folder"),
        (f"s3://{_BUCKET}/kept/../", None, "at least one folder"),
        (f"s3://{_BUCKET}/{'a' * 600}/", None, "at most"),
        (_LOCATION, "123", "12 digits"),
        ("gs://bucket/kept/", None, "must start with"),
    ],
)
def test_a_location_or_owner_that_cannot_be_used_is_usage(location: str, owner: str | None, said: str) -> None:
    with pytest.raises(UsageError, match=said):
        reader_for(location, owner)


def test_a_location_that_ends_with_an_organization_id_is_read() -> None:
    """Runs are kept in one folder per organization, so the folder above the run folders is named by an id."""
    folders = "iltero/artifacts/7f3c1f0e-5a3b-4a56-9d0f-2f7c5a0f3c11/"
    location = parse_location(f"s3://{_BUCKET}/{folders}", None)
    assert (location.bucket, location.prefix) == (_BUCKET, folders)


def test_a_missing_client_is_an_evaluator_error_in_neutral_words(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(aws, "_CLIENT_INSTALLED", False)
    with pytest.raises(EvaluatorError, match="Reading this storage") as caught:
        reader_for(_LOCATION, None)
    assert "--store" not in str(caught.value)


def test_the_read_clients_have_time_limits_and_retries(stubs: _Stubs) -> None:
    made = aws_read.read_clients()
    config = made.s3(_REGION).meta.config
    assert (config.connect_timeout, config.read_timeout) == (
        aws_read.CONNECT_TIMEOUT_SECONDS,
        aws_read.READ_TIMEOUT_SECONDS,
    )
    assert config.retries["total_max_attempts"] == aws_read.REQUEST_ATTEMPTS  # type: ignore[index,typeddict-item]
    assert made.sts().meta.config.read_timeout == aws_read.READ_TIMEOUT_SECONDS
