"""What ``pdm.lock`` holds for each system the CLI supports."""

from __future__ import annotations

import ast
import tomllib
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from packaging.markers import Marker
from packaging.tags import Tag, compatible_tags, cpython_tags, mac_platforms
from packaging.utils import parse_wheel_filename

ROOT = Path(__file__).resolve().parent.parent
PYTHON_MINOR_VERSIONS = (11, 12, 13)
INTEL_MAC = "Intel Mac"


def _glibc(machine: str) -> list[str]:
    """The Linux platform tags that a system with glibc 2.17 accepts."""
    old_names = {5: "manylinux1", 12: "manylinux2010", 17: "manylinux2014"}
    tags = [f"manylinux_2_{minor}_{machine}" for minor in range(5, 18)]
    return tags + [f"{name}_{machine}" for minor, name in old_names.items() if minor == 17 or machine == "x86_64"]


def _musl(machine: str) -> list[str]:
    return [f"musllinux_1_{minor}_{machine}" for minor in range(3)]


# For each system: ``sys.platform``, ``platform.machine()``, and the platform tags of its oldest supported version.
SYSTEMS: dict[str, tuple[str, str, list[str]]] = {
    "Linux x86_64": ("linux", "x86_64", _glibc("x86_64")),
    "Linux aarch64": ("linux", "aarch64", _glibc("aarch64")),
    "Alpine x86_64": ("linux", "x86_64", _musl("x86_64")),
    "Alpine aarch64": ("linux", "aarch64", _musl("aarch64")),
    "Windows": ("win32", "AMD64", ["win_amd64"]),
    "Apple silicon Mac": ("darwin", "arm64", list(mac_platforms((13, 0), "arm64"))),
    INTEL_MAC: ("darwin", "x86_64", list(mac_platforms((13, 0), "x86_64"))),
}


def _lock() -> list[dict[str, Any]]:
    packages: list[dict[str, Any]] = tomllib.loads((ROOT / "pdm.lock").read_text(encoding="utf-8"))["package"]
    return packages


def _packages(system: str, minor: int) -> list[dict[str, Any]]:
    """The locked runtime packages that ``system`` installs with Python 3.``minor``."""
    platform, machine, _ = SYSTEMS[system]
    environment = {
        "sys_platform": platform,
        "platform_machine": machine,
        "platform_system": {"linux": "Linux", "win32": "Windows", "darwin": "Darwin"}[platform],
        "os_name": "nt" if platform == "win32" else "posix",
        "python_version": f"3.{minor}",
        "python_full_version": f"3.{minor}.0",
        "implementation_name": "cpython",
        "platform_python_implementation": "CPython",
    }
    return [
        package
        for package in _lock()
        if {"default", "aws"} & set(package["groups"])
        and ("marker" not in package or Marker(package["marker"]).evaluate(environment))
    ]


def _accepted_tags(system: str, minor: int) -> set[Tag]:
    platforms = SYSTEMS[system][2]
    version = (3, minor)
    return {*cpython_tags(version, platforms=platforms), *compatible_tags(version, f"cp3{minor}", platforms)}


@pytest.mark.parametrize("minor", PYTHON_MINOR_VERSIONS)
@pytest.mark.parametrize("system", SYSTEMS)
def test_every_runtime_package_is_locked_with_a_wheel_for_every_supported_system(system: str, minor: int) -> None:
    """Without one, pip builds the package from source, which needs a compiler and unchecked build tools."""
    accepted = _accepted_tags(system, minor)
    missing = [
        f"{package['name']} {package['version']}"
        for package in _packages(system, minor)
        if not any(
            accepted & parse_wheel_filename(file["file"])[3]
            for file in package["files"]
            if file["file"].endswith(".whl")
        )
    ]
    assert missing == []


@pytest.mark.parametrize("system", SYSTEMS)
def test_only_an_intel_mac_gets_the_older_cryptography(system: str) -> None:
    (version,) = [package["version"] for package in _packages(system, 11) if package["name"] == "cryptography"]
    if system == INTEL_MAC:
        assert version == "48.0.1"
    else:
        assert int(version.split(".")[0]) >= 50


def test_no_other_package_needs_cryptography_on_an_intel_mac() -> None:
    """So the accepted vulnerabilities are in reach of the CLI's own code alone."""
    needing = {
        package["name"]
        for package in _packages(INTEL_MAC, 11)
        if any(needed.startswith("cryptography") for needed in package.get("dependencies", []))
    }
    assert needing == set()


def _cryptography_imports(path: Path) -> Iterator[tuple[str, str]]:
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            yield from ((alias.name, "") for alias in node.names if alias.name.startswith("cryptography"))
        elif isinstance(node, ast.ImportFrom) and (node.module or "").startswith("cryptography"):
            yield from ((str(node.module), alias.name) for alias in node.names)


def test_the_cli_uses_cryptography_only_to_check_a_signature() -> None:
    """The accepted vulnerabilities of the Intel Mac version are elsewhere in ``cryptography``."""
    used = {
        path.relative_to(ROOT).as_posix(): found
        for path in (ROOT / "iltero").rglob("*.py")
        if (found := set(_cryptography_imports(path)))
    }
    primitives = "cryptography.hazmat.primitives"
    assert used == {
        "iltero/assurance/bundle/trust.py": {
            ("cryptography.exceptions", "InvalidSignature"),
            ("cryptography.exceptions", "UnsupportedAlgorithm"),
            (primitives, "hashes"),
            (f"{primitives}.asymmetric", "ec"),
            (f"{primitives}.asymmetric.utils", "encode_dss_signature"),
            (f"{primitives}.serialization", "load_der_public_key"),
        }
    }
