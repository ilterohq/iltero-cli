"""Assert what each built distribution carries.

A platform wheel holds exactly the vendored evaluator and its licence, both
with the pinned digest, and its WHEEL tags match its file name. The pure-Python
wheel and the sdist carry no vendored file. With ``--published`` the
distributions must also be fit to publish: the shared contract is an exact
published pin, never a local path, and the pinned evaluator has been public for
the contract's waiting period.

Usage: python scripts/check_wheels.py DIST_DIR [--published]
"""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
import tarfile
import zipfile
from datetime import UTC, datetime
from pathlib import Path

from iltero_schemas.opa import OPA_RELEASE_PIN
from iltero_schemas.pin_values import WAITING_PERIOD, pin_time
from packaging.tags import parse_tag

# Apache-2.0 text as published with the pinned OPA release.
OPA_LICENSE_SHA256 = "c6596eb7be8581c18be736c846fb9173b69eccf6ef94c5135893ec56bd92ba08"
VENDOR = "iltero/_vendor/"
# Wheel platform tag → pin key.
_PLATFORM_FOR_TAG = (
    (re.compile(r"win_amd64$"), "windows-x86_64"),
    (re.compile(r"macosx_\d+_\d+_arm64$"), "darwin-aarch64"),
    (re.compile(r"macosx_\d+_\d+_x86_64$"), "darwin-x86_64"),
    (re.compile(r"^py3-none-(many|musl)linux_\d+_\d+_x86_64"), "linux-x86_64"),
    (re.compile(r"^py3-none-(many|musl)linux_\d+_\d+_aarch64"), "linux-aarch64"),
)
_EXACT_PIN = re.compile(r"^Requires-Dist: iltero-schemas==[0-9][A-Za-z0-9.]*$", re.MULTILINE)


def _platform_key(tag: str) -> str:
    for pattern, key in _PLATFORM_FOR_TAG:
        if pattern.search(tag):
            return key
    raise ValueError(f"no pinned platform for wheel tag {tag}")


def _wheel_text(wheel: zipfile.ZipFile, suffix: str) -> str:
    return next(wheel.read(n).decode() for n in wheel.namelist() if n.endswith(suffix))


def _check_wheel(path: Path, published: bool) -> list[str]:
    problems: list[str] = []
    name = path.name
    with zipfile.ZipFile(path) as wheel:
        vendored = sorted(n for n in wheel.namelist() if n.startswith(VENDOR))
        wheel_meta = _wheel_text(wheel, ".dist-info/WHEEL")
        metadata = _wheel_text(wheel, ".dist-info/METADATA")
        if name.endswith("-py3-none-any.whl"):
            if vendored:
                problems.append(f"{name} carries vendored files: {vendored}")
            if "Root-Is-Purelib: true" not in wheel_meta:
                problems.append(f"{name} is not marked pure")
        else:
            tag = name.removesuffix(".whl").split("-", 2)[2]
            binary = f"{VENDOR}opa.exe" if tag.startswith("py3-none-win") else f"{VENDOR}opa"
            if vendored != sorted([f"{VENDOR}OPA-LICENSE", binary]):
                problems.append(f"{name} vendors unexpected files: {vendored}")
            else:
                expected = OPA_RELEASE_PIN.binaries[_platform_key(tag)].sha256
                actual = hashlib.sha256(wheel.read(binary)).hexdigest()
                if actual != expected:
                    problems.append(f"{name}: vendored binary digest {actual} does not match the pin")
                licence = hashlib.sha256(wheel.read(f"{VENDOR}OPA-LICENSE")).hexdigest()
                if licence != OPA_LICENSE_SHA256:
                    problems.append(f"{name}: vendored licence digest {licence} is not the pinned text")
            if "Root-Is-Purelib: false" not in wheel_meta:
                problems.append(f"{name} is not marked platform-specific")
            written = {line.removeprefix("Tag: ") for line in wheel_meta.splitlines() if line.startswith("Tag: ")}
            if written != {str(t) for t in parse_tag(tag)}:
                problems.append(f"{name}: WHEEL tags {sorted(written)} do not match the file name")
    if published:
        problems.extend(_published_problems(name, metadata))
    return problems


def _published_problems(name: str, metadata: str) -> list[str]:
    problems = []
    if "@ file://" in metadata:
        problems.append(f"{name} depends on a local path")
    if not _EXACT_PIN.search(metadata):
        problems.append(f"{name} does not pin iltero-schemas to one exact published version")
    return problems


def _evaluator_age_problems(now: datetime) -> list[str]:
    """Users get a new evaluator release only once it has been public for the contract's waiting period."""
    allowed_from = pin_time(OPA_RELEASE_PIN.published_at, "published_at") + WAITING_PERIOD
    if now >= allowed_from:
        return []
    return [
        f"opa {OPA_RELEASE_PIN.version} has been public for less than {WAITING_PERIOD.days} days; "
        f"a release may carry it from {allowed_from.isoformat()}"
    ]


def _check_sdist(path: Path, published: bool) -> list[str]:
    problems = []
    with tarfile.open(path) as sdist:
        names = sdist.getnames()
        if any(VENDOR in n for n in names):
            problems.append(f"{path.name} carries vendored files")
        if published:
            info = next(m for m in sdist if m.name.endswith("/PKG-INFO"))
            handle = sdist.extractfile(info)
            if handle is None:
                problems.append(f"{path.name} has no readable PKG-INFO")
            else:
                problems.extend(_published_problems(path.name, handle.read().decode()))
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dist", type=Path)
    parser.add_argument("--published", action="store_true", help="also require that they are fit to publish")
    args = parser.parse_args(argv)
    problems: list[str] = []
    wheels = sorted(args.dist.glob("iltero_cli-*.whl"))
    sdists = sorted(args.dist.glob("iltero_cli-*.tar.gz"))
    if not wheels:
        problems.append(f"no iltero-cli wheel under {args.dist}")
    for wheel in wheels:
        problems.extend(_check_wheel(wheel, args.published))
    for sdist in sdists:
        problems.extend(_check_sdist(sdist, args.published))
    if args.published:
        problems.extend(_evaluator_age_problems(datetime.now(UTC)))
    for problem in problems:
        sys.stderr.write(f"wheels: {problem}\n")
    if problems:
        sys.stderr.write(f"wheels: {len(problems)} problem(s)\n")
        return 1
    sys.stdout.write("wheels: ok\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
