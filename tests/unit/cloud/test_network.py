"""The network settings every connection shares: TLS, trusted certificates and the proxy."""

from __future__ import annotations

import os
import ssl
import sys
import traceback
from collections.abc import Callable, Mapping
from pathlib import Path

import httpx
import pytest
from iltero_schemas.scanners.image.runs import DOWNLOAD_OPTIONAL_ENVIRONMENT

from iltero.cloud.network import bypassed, proxy_for, scanner_network_settings, tls_context
from iltero.core.exceptions import UsageError
from iltero.core.logging import get_sensitive_filter


class TestNetworkSettings:
    def test_tls_1_2_is_the_minimum(self) -> None:
        assert tls_context({}).minimum_version == ssl.TLSVersion.TLSv1_2

    def test_certificates_and_host_names_are_always_checked(self) -> None:
        context = tls_context({})
        assert (context.verify_mode, context.check_hostname) == (ssl.CERT_REQUIRED, True)

    def test_tls_session_secrets_are_never_written_to_a_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("SSLKEYLOGFILE", str(tmp_path / "keys.log"))
        assert tls_context({}).keylog_filename is None

    def test_an_authority_file_that_cannot_be_read_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(UsageError, match="SSL_CERT_FILE"):
            tls_context({"SSL_CERT_FILE": str(tmp_path / "missing.pem")})

    def test_two_different_authority_files_are_refused(self, tmp_path: Path) -> None:
        with pytest.raises(UsageError):
            tls_context({"SSL_CERT_FILE": str(tmp_path / "a.pem"), "REQUESTS_CA_BUNDLE": str(tmp_path / "b.pem")})

    def test_a_folder_of_authorities_replaces_the_default_ones(self, tmp_path: Path) -> None:
        """The default authorities are not loaded. The folder's own are read when a connection is checked."""
        folder = tmp_path / "authorities"
        folder.mkdir(mode=0o700)
        context = tls_context({"SSL_CERT_DIR": str(folder)})
        assert context.cert_store_stats()["x509_ca"] == 0

    def test_a_folder_of_authorities_that_is_missing_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(UsageError, match="SSL_CERT_DIR"):
            tls_context({"SSL_CERT_DIR": str(tmp_path / "missing")})

    @pytest.mark.skipif(sys.platform == "win32", reason="folder modes are a POSIX control")
    def test_a_folder_of_authorities_another_user_can_change_is_refused(self, tmp_path: Path) -> None:
        """The folder is read for each connection, so another user could add an authority after the check."""
        folder = tmp_path / "authorities"
        folder.mkdir(mode=0o700)
        folder.chmod(0o777)
        with pytest.raises(UsageError, match="only root or this user can change"):
            tls_context({"SSL_CERT_DIR": str(folder)})

    @pytest.mark.skipif(sys.platform == "win32", reason="a symbolic link needs a privilege on Windows")
    def test_a_link_this_user_made_to_a_folder_of_authorities_is_followed(self, tmp_path: Path) -> None:
        """Some Linux systems make the system's folder of authorities a link, such as /etc/ssl/certs."""
        (tmp_path / "real").mkdir(mode=0o700)
        link = tmp_path / "authorities"
        link.symlink_to(tmp_path / "real", target_is_directory=True)
        if hasattr(os, "lchmod"):
            # Linux shows every link as writable by all users. Give the link that mode here too.
            os.lchmod(link, 0o777)
        assert tls_context({"SSL_CERT_DIR": str(link)}).cert_store_stats()["x509_ca"] == 0

    @pytest.mark.skipif(sys.platform == "win32", reason="a symbolic link needs a privilege on Windows")
    def test_a_link_to_a_folder_another_user_can_change_is_refused(self, tmp_path: Path) -> None:
        (tmp_path / "real").mkdir(mode=0o700)
        (tmp_path / "real").chmod(0o777)
        (tmp_path / "authorities").symlink_to(tmp_path / "real", target_is_directory=True)
        with pytest.raises(UsageError, match="only root or this user can change"):
            tls_context({"SSL_CERT_DIR": str(tmp_path / "authorities")})

    def test_the_proxy_comes_from_https_proxy(self) -> None:
        assert proxy_for("api.example.test", {"HTTPS_PROXY": "http://proxy.test:3128"}) == "http://proxy.test:3128"

    def test_a_socks_proxy_is_refused_naming_the_variable_read(self) -> None:
        with pytest.raises(UsageError, match="https_proxy"):
            proxy_for("api.example.test", {"https_proxy": "socks5://proxy.test:1080"})

    @pytest.mark.parametrize(
        ("no_proxy", "direct"),
        [
            ("example.test", True),
            (".example.test", True),
            ("api.example.test:443", True),
            ("example.test.", True),
            ("*", True),
            ("other.test", False),
            ("", False),
        ],
    )
    def test_no_proxy_lists_hosts_and_domains(self, no_proxy: str, direct: bool) -> None:
        assert bypassed("api.example.test", no_proxy) is direct

    def test_proxy_settings_outside_the_named_variables_are_ignored(self) -> None:
        assert proxy_for("api.example.test", {"ALL_PROXY": "http://proxy.test:3128"}) is None


class TestScannerNetworkSettings:
    def test_a_job_that_sets_nothing_passes_nothing_on(self) -> None:
        assert scanner_network_settings({"HTTPS_PROXY": "", "PATH": "/bin"}) == {}

    def test_every_setting_goes_by_the_name_the_contract_s_download_runs_give_it(self, tmp_path: Path) -> None:
        folder = tmp_path / "authorities"
        folder.mkdir(mode=0o700)
        settings = scanner_network_settings(
            {
                "HTTPS_PROXY": "http://proxy.example:3128",
                "HTTP_PROXY": "http://proxy.example:3129",
                "NO_PROXY": "internal.example",
                "SSL_CERT_FILE": str(tmp_path / "ca.pem"),
                "SSL_CERT_DIR": str(folder),
            }
        )
        named = {name.strip("{}") for name in DOWNLOAD_OPTIONAL_ENVIRONMENT.values()}
        assert set(settings) == named
        assert settings["https_proxy"] == "http://proxy.example:3128"
        assert settings["http_proxy"] == "http://proxy.example:3129"

    def test_lower_case_names_are_honoured_too(self) -> None:
        settings = scanner_network_settings(
            {"https_proxy": "http://proxy.example:3128", "no_proxy": "internal.example"}
        )
        assert settings == {"https_proxy": "http://proxy.example:3128", "no_proxy": "internal.example"}

    def test_a_relative_authority_file_is_made_absolute(self) -> None:
        settings = scanner_network_settings({"REQUESTS_CA_BUNDLE": "ca.pem"})
        assert settings == {"certificate_file": os.path.abspath("ca.pem")}

    def test_a_proxy_s_password_is_registered_as_a_secret(self) -> None:
        proxy = "http://user:not-a-real-password@proxy.example:3128"
        scanner_network_settings({"HTTP_PROXY": proxy})
        assert proxy not in get_sensitive_filter().redact(f"using {proxy}")

    def test_a_proxy_of_another_kind_is_refused(self) -> None:
        with pytest.raises(UsageError, match="HTTP_PROXY must be an http:// or https:// proxy"):
            scanner_network_settings({"HTTP_PROXY": "socks5://proxy.example"})


READERS = pytest.mark.parametrize(
    "read",
    [
        lambda environ: proxy_for("api.example.test", environ),
        lambda environ: scanner_network_settings(environ).get("https_proxy"),
    ],
    ids=["the CLI's own connections", "a scanner's"],
)


@READERS
@pytest.mark.parametrize(
    "proxy",
    [
        "http://user:not-a-real-password@pro\u2100xy.example:3128",
        "http://user:not-a-real-password@[proxy.example:3128",
        "http://user:not-a-real-password/more@proxy.example:3128",
        "http://user:12/not-a-real-password@proxy.example:3128",
        "http://user:12?not-a-real-password@proxy.example:3128",
        "http://user:12#not-a-real-password@proxy.example:3128",
        "http://user:not-a-real-password@proxy.example:port",
        "http://user:not-a-real-password@proxy.example:0",
        "http://user:not-a-real-password@:3128",
        "http://user:not-a-real-password\x7f@proxy.example:3128",
        "http://user:not-a-real-password\udcff@proxy.example:3128",
        "socks5://user:not-a-real-password@proxy.example:3128",
        "user:not-a-real-password@proxy.example:3128",
    ],
)
def test_a_refused_proxy_s_password_is_in_no_message_and_no_traceback(
    proxy: str, read: Callable[[Mapping[str, str]], str | None]
) -> None:
    with pytest.raises(UsageError, match="^HTTPS_PROXY ") as refused:
        read({"HTTPS_PROXY": proxy})
    assert "not-a-real" not in "".join(traceback.format_exception(refused.value))


@READERS
@pytest.mark.parametrize(
    "proxy",
    [
        "http://proxy.example",
        "http://proxy.example:",
        "https://proxy.example:3128/",
        "HTTP://proxy.example:3128",
        "http://[2001:db8::1]:3128",
        "http://user:p%2Fw@proxy.example:3128",
        "http://user@domain:pw@proxy.example:3128",
        " http://user:not-a-real-password@proxy.example:3128",
        "http://proxy.example:3128 \n",
    ],
)
def test_a_usable_proxy_is_passed_on_without_the_spaces_around_it(
    proxy: str, read: Callable[[Mapping[str, str]], str | None]
) -> None:
    given = read({"HTTPS_PROXY": proxy})
    assert given == proxy.strip()
    # The CLI's connections are opened with this library.
    httpx.Client(proxy=given).close()


@READERS
def test_a_proxy_of_only_spaces_is_no_proxy(read: Callable[[Mapping[str, str]], str | None]) -> None:
    assert read({"HTTPS_PROXY": "  "}) is None
