"""Installing a pinned signed program, such as Trivy, into the cache, and checking it before each run."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from iltero.assurance.scanners.pinned.grype import GRYPE
from iltero.assurance.scanners.pinned.host import Host
from iltero.assurance.scanners.pinned.scanner import DirectLink, NeededFile
from iltero.assurance.scanners.pinned.signed_program import PinnedSignedProgram
from iltero.assurance.scanners.pinned.trivy import TRIVY
from iltero.core.exceptions import EvaluatorError, IntegrityError
from tests.unit.assurance.scanners.pinned.fakes import (
    HOST,
    PROGRAM,
    sha,
    signed_program_archive,
    signed_program_release,
)


def _setup(tmp_path: Path) -> tuple[PinnedSignedProgram, Path, Path]:
    downloads = tmp_path / "downloads"
    downloads.mkdir()
    archive = signed_program_archive(downloads / "trivy_0.76.2_Linux-64bit.tar.gz")
    cache = tmp_path / "cache"
    cache.mkdir(mode=0o700)
    return PinnedSignedProgram("trivy", signed_program_release(archive), TRIVY), downloads, cache


def test_trivy_needs_the_pinned_archive_from_the_release_address(tmp_path: Path) -> None:
    trivy, downloads, cache = _setup(tmp_path)
    archive = downloads / "trivy_0.76.2_Linux-64bit.tar.gz"
    assert trivy.needed_files(HOST, cache) == (
        NeededFile(
            archive.name,
            sha(archive.read_bytes()),
            archive.stat().st_size,
            DirectLink(f"https://example.test/trivy/v0.76.2/{archive.name}"),
        ),
    )


def test_a_platform_the_pin_does_not_cover_stops_with_exit_4(tmp_path: Path) -> None:
    trivy, _, cache = _setup(tmp_path)
    with pytest.raises(EvaluatorError, match="no program for windows-aarch64"):
        trivy.needed_files(Host("windows-aarch64", "cp313", frozenset()), cache)


def test_an_installed_trivy_needs_no_download(tmp_path: Path) -> None:
    trivy, downloads, cache = _setup(tmp_path)
    trivy.install(HOST, downloads, cache)
    assert trivy.needed_files(HOST, cache) == ()


def test_the_installed_trivy_names_the_program_and_its_digest(tmp_path: Path) -> None:
    trivy, downloads, cache = _setup(tmp_path)
    installed = trivy.install(HOST, downloads, cache)
    assert installed.program.read_bytes() == PROGRAM
    assert (installed.digest, installed.program_sha256) == (sha(PROGRAM), sha(PROGRAM))
    assert (installed.version, installed.platform, installed.python_version) == ("0.76.2", HOST.platform, None)
    assert trivy.installed(HOST, cache) == installed


def test_trivy_s_configuration_file_ends_in_yaml_so_trivy_reads_it_as_yaml(tmp_path: Path) -> None:
    trivy, downloads, cache = _setup(tmp_path)
    installed = trivy.install(HOST, downloads, cache)
    assert installed.run_file_names == {"config_file": "trivy.yaml", "ignore_file": ".trivyignore"}
    assert installed.run_values == {} and installed.exit_codes_when_ran == {0}


def test_installing_again_keeps_the_installed_copy(tmp_path: Path) -> None:
    trivy, downloads, cache = _setup(tmp_path)
    first = trivy.install(HOST, downloads, cache)
    (downloads / "trivy_0.76.2_Linux-64bit.tar.gz").unlink()
    assert trivy.install(HOST, downloads, cache) == first


def test_a_trivy_not_installed_stops_the_stage_with_exit_4_naming_the_install_command(tmp_path: Path) -> None:
    trivy, _, cache = _setup(tmp_path)
    with pytest.raises(EvaluatorError, match=r"iltero scanners install --change-type <iac\|image> --stage plan"):
        trivy.installed(HOST, cache)


def test_a_changed_program_stops_the_stage_and_the_install_with_exit_9(tmp_path: Path) -> None:
    trivy, downloads, cache = _setup(tmp_path)
    program = trivy.install(HOST, downloads, cache).program
    program.write_bytes(b"#!/bin/sh\necho other\n")
    with pytest.raises(IntegrityError, match="changed since it was installed"):
        trivy.installed(HOST, cache)
    with pytest.raises(IntegrityError, match="does not repair a cache"):
        trivy.install(HOST, downloads, cache)
    assert program.read_bytes() == b"#!/bin/sh\necho other\n"


def test_a_file_beside_the_program_is_refused(tmp_path: Path) -> None:
    trivy, downloads, cache = _setup(tmp_path)
    program = trivy.install(HOST, downloads, cache).program
    (program.parent / "sitecustomize.py").write_bytes(b"")
    with pytest.raises(IntegrityError, match="sitecustomize.py is not part of the pinned release"):
        trivy.installed(HOST, cache)


@pytest.mark.skipif(sys.platform == "win32", reason="a symbolic link needs extra rights on Windows")
def test_a_link_in_place_of_the_installed_folder_is_refused(tmp_path: Path) -> None:
    trivy, downloads, cache = _setup(tmp_path)
    folder = trivy.install(HOST, downloads, cache).program.parent
    moved = tmp_path / "elsewhere"
    folder.rename(moved)
    os.symlink(moved, folder)
    with pytest.raises(IntegrityError, match="not a plain folder"):
        trivy.installed(HOST, cache)


def test_an_archive_of_another_digest_installs_nothing(tmp_path: Path) -> None:
    trivy, downloads, cache = _setup(tmp_path)
    signed_program_archive(downloads / "trivy_0.76.2_Linux-64bit.tar.gz.new", b"other")
    os.replace(downloads / "trivy_0.76.2_Linux-64bit.tar.gz.new", downloads / "trivy_0.76.2_Linux-64bit.tar.gz")
    with pytest.raises(IntegrityError, match="does not have the expected digest"):
        trivy.install(HOST, downloads, cache)
    assert [p.name for p in (cache / "scanners" / "trivy").iterdir()] == []


def test_an_archive_not_downloaded_stops_the_install_with_exit_4(tmp_path: Path) -> None:
    trivy, downloads, cache = _setup(tmp_path)
    (downloads / "trivy_0.76.2_Linux-64bit.tar.gz").unlink()
    with pytest.raises(EvaluatorError, match="was not downloaded"):
        trivy.install(HOST, downloads, cache)


@pytest.mark.skipif(sys.platform == "win32", reason="a symbolic link needs extra rights on Windows")
def test_a_download_that_is_a_link_stops_the_install_with_exit_9(tmp_path: Path) -> None:
    trivy, downloads, cache = _setup(tmp_path)
    archive = downloads / "trivy_0.76.2_Linux-64bit.tar.gz"
    moved = tmp_path / "archive.tar.gz"
    archive.rename(moved)
    os.symlink(moved, archive)
    with pytest.raises(IntegrityError, match="not a plain file"):
        trivy.install(HOST, downloads, cache)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_a_cache_folder_another_user_can_change_stops_the_install_and_the_stage_with_exit_9(tmp_path: Path) -> None:
    trivy, downloads, cache = _setup(tmp_path)
    folder = trivy.install(HOST, downloads, cache).program.parent
    folder.parent.chmod(0o777)
    with pytest.raises(IntegrityError, match="only its owner can change"):
        trivy.installed(HOST, cache)
    with pytest.raises(IntegrityError, match="only its owner can change"):
        trivy.install(HOST, downloads, cache)


@pytest.mark.skipif(sys.platform == "win32", reason="a symbolic link needs extra rights on Windows")
def test_a_link_in_place_of_a_cache_folder_stops_a_new_install_with_exit_9(tmp_path: Path) -> None:
    trivy, downloads, cache = _setup(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir(mode=0o700)
    os.symlink(elsewhere, cache / "scanners")
    with pytest.raises(IntegrityError, match="not a plain folder"):
        trivy.install(HOST, downloads, cache)
    assert list(elsewhere.iterdir()) == []


def test_grype_installs_from_its_pinned_archive_with_its_own_settings(tmp_path: Path) -> None:
    downloads = tmp_path / "downloads"
    downloads.mkdir()
    archive = signed_program_archive(downloads / "grype_0.122.1_linux_amd64.tar.gz", name="grype")
    cache = tmp_path / "cache"
    cache.mkdir(mode=0o700)
    grype = PinnedSignedProgram("grype", signed_program_release(archive, name="grype"), GRYPE)
    installed = grype.install(HOST, downloads, cache)
    assert (installed.tool, installed.program.read_bytes()) == ("grype", PROGRAM)
    assert installed.run_file_names == {"config_file": "grype.yaml"}
    assert installed.exit_codes_when_ran == frozenset({0})
    assert installed.program.name == "grype" and "/grype/" in installed.program.as_posix()
