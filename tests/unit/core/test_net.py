"""URL rules: HTTPS only, presigned query strings never shown."""

from __future__ import annotations

import pytest

from iltero.core.exceptions import UsageError
from iltero.core.net import enforce_https_only, redact_presigned_url

_SIGNED_URL = (
    "https://bucket.s3.amazonaws.com/policy.tar.gz?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=abc123def456"
)


class TestHTTPSOnly:
    @pytest.mark.parametrize(
        "url",
        [
            "https://bucket.s3.amazonaws.com/key?X-Amz-Signature=abc",
            "https://storage.googleapis.com/bundle.tar.gz?X-Goog-Signature=xyz",
            "https://api.iltero.com/v1/runs",
        ],
    )
    def test_https_is_allowed(self, url: str) -> None:
        enforce_https_only(url)

    @pytest.mark.parametrize(
        "url",
        [
            "http://bucket.s3.amazonaws.com/key?X-Amz-Signature=abc",
            "http://localhost:8000/anything",  # no localhost exception
            "http://127.0.0.1/anything",
            "http://api.iltero.com/v1",
            "ftp://example.com",
            "file:///etc/passwd",
            "",
            "https:",
            "https:///path-without-host",
            "https://user:secret@api.iltero.com/v1",
        ],
    )
    def test_non_https_is_refused(self, url: str) -> None:
        with pytest.raises(UsageError):
            enforce_https_only(url)


class TestRedactPresignedUrl:
    def test_redacts_query_string(self) -> None:
        redacted = redact_presigned_url(_SIGNED_URL)
        assert "X-Amz-Signature" not in redacted
        assert "abc123def456" not in redacted
        assert redacted == "https://bucket.s3.amazonaws.com/policy.tar.gz?[REDACTED]"

    def test_passes_through_url_without_query(self) -> None:
        url = "https://api.iltero.com/v1/runs"
        assert redact_presigned_url(url) == url

    def test_credentials_and_fragment_are_dropped(self) -> None:
        redacted = redact_presigned_url("https://user:pw@host:8443/p?X-Amz-Signature=1#frag")
        assert redacted == "https://host:8443/p?[REDACTED]"
