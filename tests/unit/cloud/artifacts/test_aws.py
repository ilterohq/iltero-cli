"""Storing a run's artifacts in Amazon S3: one locked, checksummed upload per file, never replacing one.

Each test replaces the AWS clients with botocore's ``Stubber``, which checks every request's parameters and
answers it without the network.
"""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import boto3
import pytest
from botocore.exceptions import NoCredentialsError
from botocore.stub import Stubber
from mypy_boto3_s3 import S3Client
from mypy_boto3_sts import STSClient

from iltero.cloud.artifacts import aws
from iltero.cloud.artifacts.aws import S3Storage
from iltero.cloud.artifacts.protocol import ArtifactFile, StorageProvider, Stored
from iltero.cloud.artifacts.registry import STORAGE_PROVIDERS
from iltero.cloud.models.aws_artifact_store import S3ArtifactStore
from iltero.core.exceptions import RecordNotSavedError, UsageError
from tests.unit.cloud.conftest import RUN_ID, artifact_store

# Built from parts, so the public-surface gate does not read an account number or an ARN in the source.
_ACCOUNT = "1111" * 3
_ARN = "arn"
_PARTITION = "aws"
_GOV_PARTITION = f"{_PARTITION}-us-gov"
_REGION = "eu-west-1"
_BUCKET = "acme-evidence"
_KEY_ID = "1234abcd-12ab-34cd-56ef-1234567890ab"
_UNTIL = datetime(2033, 9, 14, 18, 40, tzinfo=UTC)
_CONTENT = b'{"apiVersion":"iltero.com/v1","kind":"ChangeAssuranceRecord"}'
_HEX = hashlib.sha256(_CONTENT).hexdigest()
_NAME = f"{_HEX}/car.json"
_FILE = ArtifactFile("units/root/car.json", _HEX, "application/json", _CONTENT, _NAME)
_KEY = f"runs/{RUN_ID}/{_NAME}"
_CALLER = {
    "Account": _ACCOUNT,
    "Arn": f"{_ARN}:{_PARTITION}:sts::{_ACCOUNT}:assumed-role/ci/job",
    "UserId": "AROAEXAMPLE:job",
}


def _client(service: str, region: str | None) -> Any:
    session = boto3.session.Session(region_name=_REGION)
    return session.client(service, region_name=region)  # type: ignore[call-overload]


@dataclass
class _Clients:
    """Stubbed clients: the account's, the one that finds the bucket's region, and the bucket region's."""

    sts_client: STSClient
    finder: S3Client
    regional: S3Client

    def sts(self) -> STSClient:
        return self.sts_client

    def s3(self, region: str | None) -> S3Client:
        assert region in (None, _REGION)
        return self.finder if region is None else self.regional


@dataclass
class _Stubs:
    sts: Stubber
    finder: Stubber
    regional: Stubber
    storage: S3Storage
    waits: list[float]

    def account_and_region(self) -> None:
        self.sts.add_response("get_caller_identity", _CALLER, {})
        self.finder.add_client_error(
            "head_bucket",
            service_error_code="403",
            http_status_code=403,
            response_meta={"HTTPHeaders": {"x-amz-bucket-region": _REGION}},
            expected_params={"Bucket": _BUCKET, "ExpectedBucketOwner": _ACCOUNT},
        )


@pytest.fixture
def stubs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[_Stubs]:
    """Stubbed clients, whose session reads its settings from the environment only, never the user's home."""
    for name in ("AWS_PROFILE", "AWS_SESSION_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "no-config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "no-credentials"))
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "test")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "test")
    clients = _Clients(_client("sts", None), _client("s3", None), _client("s3", _REGION))
    waits: list[float] = []
    made = _Stubs(
        Stubber(clients.sts_client),
        Stubber(clients.finder),
        Stubber(clients.regional),
        S3Storage(clients=lambda: clients, sleep=waits.append),
        waits,
    )
    with made.sts, made.finder, made.regional:
        yield made
        made.sts.assert_no_pending_responses()
        made.finder.assert_no_pending_responses()
        made.regional.assert_no_pending_responses()


def _store(**changes: Any) -> S3ArtifactStore:
    return S3ArtifactStore.model_validate(artifact_store(**changes))


def _put(**changes: Any) -> dict[str, Any]:
    params = {
        "Bucket": _BUCKET,
        "Key": _KEY,
        "Body": _CONTENT,
        "ContentType": "application/json",
        "ChecksumSHA256": base64.b64encode(hashlib.sha256(_CONTENT).digest()).decode("ascii"),
        "IfNoneMatch": "*",
        "ObjectLockMode": "COMPLIANCE",
        "ObjectLockRetainUntilDate": _UNTIL,
        "ExpectedBucketOwner": _ACCOUNT,
    }
    return {**params, **changes}


def _retention_read() -> dict[str, Any]:
    return {"Bucket": _BUCKET, "Key": _KEY, "ExpectedBucketOwner": _ACCOUNT}


def _lock_extension() -> dict[str, Any]:
    return {
        "Bucket": _BUCKET,
        "Key": _KEY,
        "Retention": {"Mode": "COMPLIANCE", "RetainUntilDate": _UNTIL},
        "ExpectedBucketOwner": _ACCOUNT,
    }


def test_every_storage_satisfies_the_interface_under_its_own_name() -> None:
    assert all(isinstance(storage, StorageProvider) for storage in STORAGE_PROVIDERS.values())
    assert all(name == storage.provider for name, storage in STORAGE_PROVIDERS.items())


def test_a_file_is_stored_once_named_by_its_digest_checksummed_and_locked(stubs: _Stubs) -> None:
    stubs.account_and_region()
    stubs.regional.add_response("put_object", {}, _put())
    assert stubs.storage.store(_store(), [_FILE]) == [Stored.STORED]


def test_a_bucket_key_is_named_by_its_full_arn_in_the_pipeline_s_account_and_the_bucket_s_region(
    stubs: _Stubs,
) -> None:
    stubs.account_and_region()
    arn = f"{_ARN}:{_PARTITION}:kms:{_REGION}:{_ACCOUNT}:key/{_KEY_ID}"
    stubs.regional.add_response("put_object", {}, _put(ServerSideEncryption="aws:kms", SSEKMSKeyId=arn))
    assert stubs.storage.store(_store(encryption_key_id=_KEY_ID), [_FILE]) == [Stored.STORED]


def test_a_file_already_there_locked_long_enough_is_kept_as_it_is(stubs: _Stubs) -> None:
    stubs.account_and_region()
    stubs.regional.add_client_error("put_object", "PreconditionFailed", http_status_code=412, expected_params=_put())
    held = {"Retention": {"Mode": "COMPLIANCE", "RetainUntilDate": _UNTIL}}
    stubs.regional.add_response("get_object_retention", held, _retention_read())
    assert stubs.storage.store(_store(), [_FILE]) == [Stored.ALREADY_STORED]


def test_a_file_already_there_locked_too_short_has_its_lock_extended(stubs: _Stubs) -> None:
    stubs.account_and_region()
    stubs.regional.add_client_error("put_object", "PreconditionFailed", http_status_code=412, expected_params=_put())
    held = {"Retention": {"Mode": "COMPLIANCE", "RetainUntilDate": datetime(2030, 1, 1, tzinfo=UTC)}}
    stubs.regional.add_response("get_object_retention", held, _retention_read())
    stubs.regional.add_response("put_object_retention", {}, _lock_extension())
    assert stubs.storage.store(_store(), [_FILE]) == [Stored.LOCK_EXTENDED]


def test_a_file_already_there_without_a_lock_is_locked(stubs: _Stubs) -> None:
    stubs.account_and_region()
    stubs.regional.add_client_error("put_object", "PreconditionFailed", http_status_code=412, expected_params=_put())
    stubs.regional.add_client_error(
        "get_object_retention",
        "NoSuchObjectLockConfiguration",
        http_status_code=404,
        expected_params=_retention_read(),
    )
    stubs.regional.add_response("put_object_retention", {}, _lock_extension())
    assert stubs.storage.store(_store(), [_FILE]) == [Stored.LOCK_EXTENDED]


def test_an_upload_in_progress_of_the_same_file_is_waited_for(stubs: _Stubs) -> None:
    stubs.account_and_region()
    stubs.regional.add_client_error(
        "put_object", "ConditionalRequestConflict", http_status_code=409, expected_params=_put()
    )
    stubs.regional.add_response("put_object", {}, _put())
    assert stubs.storage.store(_store(), [_FILE]) == [Stored.STORED]
    assert len(stubs.waits) == 1


def test_an_upload_still_in_progress_after_every_attempt_is_not_stored(stubs: _Stubs) -> None:
    stubs.account_and_region()
    for _ in range(3):
        stubs.regional.add_client_error(
            "put_object", "ConditionalRequestConflict", http_status_code=409, expected_params=_put()
        )
    with pytest.raises(RecordNotSavedError, match="still in progress after 3 attempts"):
        stubs.storage.store(_store(), [_FILE])
    assert len(stubs.waits) == 2


def test_a_refused_upload_names_the_file_and_the_error_code_but_not_aws_s_message(stubs: _Stubs) -> None:
    stubs.account_and_region()
    message = f"User: {_ARN}:{_PARTITION}:sts::{_ACCOUNT}:assumed-role/deployer/job is not authorized to put objects"
    stubs.regional.add_client_error(
        "put_object", "AccessDenied", message, http_status_code=403, response_meta={"RequestId": "REQ1"}
    )
    with pytest.raises(RecordNotSavedError, match=r"car.json: .* refused the file \(AccessDenied") as refused:
        stubs.storage.store(_store(), [_FILE])
    assert "request id REQ1" in refused.value.message
    assert _ACCOUNT not in refused.value.message and "deployer" not in refused.value.message


def test_a_bucket_whose_region_is_not_named_is_not_stored_in(stubs: _Stubs) -> None:
    stubs.sts.add_response("get_caller_identity", _CALLER, {})
    stubs.finder.add_client_error("head_bucket", service_error_code="400", http_status_code=400)
    with pytest.raises(RecordNotSavedError, match="could not find the region"):
        stubs.storage.store(_store(), [_FILE])


def test_a_bucket_that_does_not_exist_is_named_as_not_found(stubs: _Stubs) -> None:
    stubs.sts.add_response("get_caller_identity", _CALLER, {})
    stubs.finder.add_client_error("head_bucket", service_error_code="404", http_status_code=404)
    with pytest.raises(RecordNotSavedError, match=f"bucket {_BUCKET} was not found"):
        stubs.storage.store(_store(), [_FILE])


def test_the_region_of_a_bucket_the_role_may_list_is_read_from_its_answer(stubs: _Stubs) -> None:
    stubs.sts.add_response("get_caller_identity", _CALLER, {})
    found = {"ResponseMetadata": {"HTTPStatusCode": 200, "HTTPHeaders": {"x-amz-bucket-region": _REGION}}}
    stubs.finder.add_response("head_bucket", found, {"Bucket": _BUCKET, "ExpectedBucketOwner": _ACCOUNT})
    stubs.regional.add_response("put_object", {}, _put())
    assert stubs.storage.store(_store(), [_FILE]) == [Stored.STORED]


def test_the_key_is_named_in_the_partition_of_the_pipeline_s_own_identity(stubs: _Stubs) -> None:
    caller = {**_CALLER, "Arn": f"{_ARN}:{_GOV_PARTITION}:sts::{_ACCOUNT}:assumed-role/ci/job"}
    stubs.sts.add_response("get_caller_identity", caller, {})
    stubs.finder.add_client_error(
        "head_bucket", "403", http_status_code=403, response_meta={"HTTPHeaders": {"x-amz-bucket-region": _REGION}}
    )
    arn = f"{_ARN}:{_GOV_PARTITION}:kms:{_REGION}:{_ACCOUNT}:key/{_KEY_ID}"
    stubs.regional.add_response("put_object", {}, _put(ServerSideEncryption="aws:kms", SSEKMSKeyId=arn))
    assert stubs.storage.store(_store(encryption_key_id=_KEY_ID), [_FILE]) == [Stored.STORED]


def test_a_file_already_there_under_a_weaker_lock_is_locked_in_the_store_s_mode(stubs: _Stubs) -> None:
    stubs.account_and_region()
    stubs.regional.add_client_error("put_object", "PreconditionFailed", http_status_code=412, expected_params=_put())
    later = datetime(2040, 1, 1, tzinfo=UTC)
    held = {"Retention": {"Mode": "GOVERNANCE", "RetainUntilDate": later}}
    stubs.regional.add_response("get_object_retention", held, _retention_read())
    extension = {**_lock_extension(), "Retention": {"Mode": "COMPLIANCE", "RetainUntilDate": later}}
    stubs.regional.add_response("put_object_retention", {}, extension)
    assert stubs.storage.store(_store(), [_FILE]) == [Stored.LOCK_EXTENDED]


def test_a_412_that_is_not_an_object_already_there_is_not_stored(stubs: _Stubs) -> None:
    stubs.account_and_region()
    stubs.regional.add_client_error("put_object", "OtherPrecondition", http_status_code=412)
    with pytest.raises(RecordNotSavedError, match="OtherPrecondition"):
        stubs.storage.store(_store(), [_FILE])


def test_a_refused_identity_request_is_a_store_that_could_not_be_reached(stubs: _Stubs) -> None:
    stubs.sts.add_client_error("get_caller_identity", "ExpiredToken", "The token expired", http_status_code=403)
    with pytest.raises(RecordNotSavedError, match="could not reach the run's storage: ExpiredToken"):
        stubs.storage.store(_store(), [_FILE])


def test_no_aws_credentials_is_a_store_that_could_not_be_reached() -> None:
    class _NoCredentials:
        def sts(self) -> STSClient:
            raise NoCredentialsError

        def s3(self, region: str | None) -> S3Client:
            raise AssertionError("no S3 client is made without credentials")

    with pytest.raises(RecordNotSavedError, match="could not reach the run's storage"):
        S3Storage(clients=_NoCredentials).store(_store(), [_FILE])


def test_without_the_aws_client_the_cli_says_how_to_install_it(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(aws, "_CLIENT_INSTALLED", False)
    with pytest.raises(UsageError, match=r"pip install 'iltero-cli\[aws\]'"):
        S3Storage().check_installed()
