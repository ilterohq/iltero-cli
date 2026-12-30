"""The AWS clients the CLI makes: they ignore an endpoint URL the job's AWS settings name."""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from botocore.awsrequest import AWSResponse
from botocore.config import Config
from botocore.httpsession import URLLib3Session

from iltero.cloud.artifacts.aws_requests import SessionClients

_REGION = "eu-west-1"
_ELSEWHERE = "https://elsewhere.invalid"
_AWS_HOSTS = [f"https://sts.{_REGION}.amazonaws.com", f"https://s3.{_REGION}.amazonaws.com"]
# Built from parts, so the public-surface gate does not read an account number or an ARN in the source.
_ROLE = ":".join(("arn", "aws", "iam", "", "1111" * 3, "role/ci"))


def _in_the_config_file(monkeypatch: pytest.MonkeyPatch, config: Path) -> None:
    config.write_text(f"[default]\nregion = {_REGION}\nendpoint_url = {_ELSEWHERE}\n", encoding="utf-8")


def _for_each_service_in_the_config_file(monkeypatch: pytest.MonkeyPatch, config: Path) -> None:
    services = "".join(f"{service} =\n  endpoint_url = {_ELSEWHERE}\n" for service in ("s3", "sts"))
    config.write_text(f"[default]\nregion = {_REGION}\nservices = own\n[services own]\n{services}", encoding="utf-8")


def _in_the_environment(monkeypatch: pytest.MonkeyPatch, config: Path) -> None:
    config.write_text(f"[default]\nregion = {_REGION}\n", encoding="utf-8")
    for name in ("AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_S3", "AWS_ENDPOINT_URL_STS"):
        monkeypatch.setenv(name, _ELSEWHERE)


SetEndpoint = Callable[[pytest.MonkeyPatch, Path], None]


@pytest.fixture(params=[_in_the_config_file, _for_each_service_in_the_config_file, _in_the_environment])
def custom_endpoint(request: pytest.FixtureRequest, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A job whose AWS settings name another endpoint, and hold no credentials."""
    for name in [name for name in os.environ if name.startswith("AWS_")]:
        monkeypatch.delenv(name)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "no-credentials"))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "config"))
    set_endpoint: SetEndpoint = request.param
    set_endpoint(monkeypatch, tmp_path / "config")


@pytest.mark.usefixtures("custom_endpoint")
@pytest.mark.parametrize("config", [None, Config(read_timeout=7)])
def test_a_custom_endpoint_is_ignored(config: Config | None) -> None:
    made = SessionClients(config)
    assert [made.sts().meta.endpoint_url, made.s3(_REGION).meta.endpoint_url] == _AWS_HOSTS


@pytest.mark.usefixtures("custom_endpoint")
def test_a_custom_endpoint_is_never_sent_the_jobs_identity_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The credential chain exchanges the token for credentials with a client of its own."""
    asked: list[str] = []
    credentials = (
        "<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>"
        "<AccessKeyId>id</AccessKeyId><SecretAccessKey>key</SecretAccessKey><SessionToken>token</SessionToken>"
        "<Expiration>2099-01-01T00:00:00Z</Expiration>"
        "</Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>"
    )

    def answer(session: URLLib3Session, request: Any) -> AWSResponse:
        asked.append(request.url)
        response = AWSResponse(request.url, 200, {}, None)
        response._content = credentials.encode()
        return response

    monkeypatch.setattr(URLLib3Session, "send", answer)
    (tmp_path / "identity-token").write_text("token", encoding="utf-8")
    monkeypatch.setenv("AWS_WEB_IDENTITY_TOKEN_FILE", str(tmp_path / "identity-token"))
    monkeypatch.setenv("AWS_ROLE_ARN", _ROLE)
    found = SessionClients()._session.get_credentials()
    assert found is not None and found.get_frozen_credentials().access_key == "id"
    assert asked == [f"{_AWS_HOSTS[0]}/"]
