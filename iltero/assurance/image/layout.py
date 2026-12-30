"""Reading the Open Container Initiative (OCI) image layout a pipeline gives, and staging one platform image of it for a
scan.

An OCI image layout is a folder that holds an image the way a registry does: an ``oci-layout`` file, an ``index.json``
and the image's files, each named by its digest under ``blobs/sha256/``. Tools such as ``crane pull --format=oci`` or
``skopeo copy`` write one. The CLI reads the build's image from it. That is the image's index (the list of its platform
images, as the build wrote it), or the single manifest of an image pushed as one. Then it reads the manifest and
configuration of each platform image. It checks each file it reads against the digest that names it, and reads every
file with a cap.

A scanner given a layout of several images reads the first one, or the one for the runner's platform, without saying
which. So the CLI stages each platform image on its own, in a new folder whose ``index.json`` lists exactly that image.
It copies the image's files into that folder and hashes each one while it copies it. The scanner then has nothing to
choose, and it reads the bytes the CLI checked.
"""

from __future__ import annotations

import json
import os
import re
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final

from iltero_schemas.canonical import digest
from iltero_schemas.models.common.fields import DIGEST_PATTERN
from iltero_schemas.models.image.naming import INDEX_MEDIA_TYPES, MAX_INDEX_BYTES, platform_digests_of
from iltero_schemas.models.image.platform_manifest import (
    PlatformManifest,
    PlatformManifestError,
    platform_manifest_of,
    staged_manifest_digest,
)
from iltero_schemas.models.image.sent_document_limits import PLATFORM_MANIFEST_LIMITS
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.core.checked_copy import copy_checked
from iltero.core.exceptions import EvaluatorError, IntegrityError, InvalidInputError
from iltero.core.fs import atomic_write_private, is_link, read_capped, secure_mkdir, sha256_of
from iltero.core.strict_json import DuplicateKeyError, strict_loads

# The file that names a folder as an OCI image layout, the one version of the layout the CLI reads, and the most that
# small file may hold.
LAYOUT_FILE: Final = "oci-layout"
LAYOUT_VERSION: Final = "1.0.0"
MAX_LAYOUT_FILE_BYTES: Final = 1024
# The layout's own index, which names the images the layout holds.
INDEX_FILE: Final = "index.json"
# The folders that hold the layout's files, each file named by its SHA-256 digest.
BLOBS_FOLDER: Final = ("blobs", "sha256")
# The largest manifest of one platform image: the most the shared contract reads of one.
MAX_MANIFEST_BYTES: Final = PLATFORM_MANIFEST_LIMITS.max_bytes
# The largest image configuration: far above the largest captured, which lists every command that built the image.
MAX_CONFIGURATION_BYTES: Final = 8 * 1024 * 1024
# The largest single layer: above the largest layer of the largest image the CLI was measured on (2.5 GB in all).
MAX_LAYER_BYTES: Final = 8 * 1024 * 1024 * 1024
# The most one staged platform image may hold: above four times that 2.5 GB image.
MAX_STAGED_BYTES: Final = 16 * 1024 * 1024 * 1024
# The name of the folder, inside a scan's working folder, where the CLI stages the layout. The pinned scanner runs read
# it under this name.
STAGED_LAYOUT_FOLDER: Final = "layout"
# The layer types whose files a registry does not hand out. A scanner would download such a layer from another address.
_FOREIGN_LAYER_TYPES: Final = frozenset(
    {
        "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip",
        "application/vnd.oci.image.layer.nondistributable.v1.tar",
        "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip",
        "application/vnd.oci.image.layer.nondistributable.v1.tar+zstd",
    }
)
_DIGEST: Final = re.compile(DIGEST_PATTERN)


@dataclass(frozen=True)
class ImageFile:
    """A file a manifest names. It has a digest, a size in bytes and a media type."""

    digest: str
    size: int
    media_type: str


@dataclass(frozen=True, repr=False)
class PlatformImage:
    """One platform image of the build. It holds the manifest's digest and bytes, what the manifest names, and the
    platform the index gives it. That platform is ``None`` for an image pushed as one manifest."""

    digest: str
    manifest_bytes: bytes
    manifest: PlatformManifest
    platform: Mapping[str, Any] | None
    configuration: ImageFile
    layers: tuple[ImageFile, ...]


@dataclass(frozen=True, repr=False)
class ImageLayout:
    """The build's image as a layout holds it. ``index_bytes`` is the image's index, or ``None`` for an image pushed
    as one manifest. ``platform_images`` holds each platform image, in order of digest."""

    folder: Path
    index_bytes: bytes | None
    platform_images: tuple[PlatformImage, ...]


@dataclass(frozen=True, repr=False)
class StagedLayout:
    """The copy of one platform image a scanner reads. ``files`` holds the SHA-256 digest (hexadecimal) of every file
    of the copy, by its path in ``folder`` separated by ``/``."""

    folder: Path
    image_digest: str
    files: Mapping[str, str]

    def require_unchanged(self) -> None:
        """Stop the stage (exit 9) unless the folder holds exactly the files the CLI staged, each with the same content.
        A scanner's report on a copy that changed could be about something else."""
        try:
            found = {
                path for path in self.folder.rglob("*") if is_link(st := os.lstat(path)) or not stat.S_ISDIR(st.st_mode)
            }
            names = {path.relative_to(self.folder).as_posix() for path in found}
            unlike = sorted(names ^ self.files.keys())
            unlike += [name for name, was in self.files.items() if not unlike and sha256_of(self.folder / name) != was]
        except (InvalidInputError, OSError):
            unlike = ["a file that cannot be read"]
        if unlike:
            raise IntegrityError(
                f"The staged copy of {self.image_digest} changed while the CLI scanned it: {unlike[0]}."
            )


def read_layout(folder: Path, image_digest: str, policy: RedactionPolicy) -> ImageLayout:
    """Read the image ``image_digest`` from the layout at ``folder``.

    A layer file may be missing: :func:`require_layers` refuses that before a scan. The CLI refuses each of these with
    exit 5:

    - a folder that is not a layout of the version it reads;
    - a layout whose ``index.json`` does not name the image;
    - a file that does not match the digest in its name, is over its cap, or is a link or not a plain file;
    - a manifest or configuration that does not describe one platform image;
    - a layer a scanner would download from another address.
    """
    _plain_folders(folder)
    _check_layout_file(folder / LAYOUT_FILE)
    _check_lists_image(read_capped(folder / INDEX_FILE, MAX_INDEX_BYTES), image_digest, folder)
    top = _blob(folder, image_digest, MAX_INDEX_BYTES)
    document = _json(top, f"{folder}: the image {image_digest}")
    if document.get("mediaType") in INDEX_MEDIA_TYPES:
        entries = _index_entries(document)
        images = tuple(
            _platform_image(folder, each, entries.get(each), policy) for each in _platform_digests(top, folder)
        )
        return ImageLayout(folder, top, images)
    return ImageLayout(folder, None, (_platform_image(folder, image_digest, None, policy),))


def require_layers(layout: ImageLayout) -> None:
    """Refuse (exit 5) a layout that lacks a layer file of a platform image. A scan reads them all."""
    for image in layout.platform_images:
        for layer in image.layers:
            _blob_present(layout.folder, layer)


def stage_platform(layout: ImageLayout, image: PlatformImage, work: Path) -> StagedLayout:
    """Stage ``image`` alone as a new layout in the scan's new working folder ``work``.

    The working folder must not hold a staged layout yet: each platform image gets a working folder of its own. Each
    file is copied once, and hashed while it is copied, so the staged bytes are the bytes that match the file's name. A
    file whose bytes changed since the CLI read it stops the stage (exit 9).
    """
    staged = work / STAGED_LAYOUT_FOLDER
    if os.path.lexists(staged):
        raise EvaluatorError(f"{staged} already exists. Each platform image is staged in a new working folder.")
    blobs = staged.joinpath(*BLOBS_FOLDER)
    secure_mkdir(blobs, base=work)
    first = (ImageFile(image.digest, len(image.manifest_bytes), image.manifest.media_type), image.configuration)
    total = 0
    copied: set[str] = set()
    for file in (*first, *image.layers):
        total += file.size
        if total > MAX_STAGED_BYTES:
            raise InvalidInputError(f"The platform image {image.digest} holds more than 16 GiB.")
        if file.digest in copied:
            continue
        hex_digest = _blob_path(layout.folder, file.digest).name
        source = layout.folder.joinpath(*BLOBS_FOLDER, hex_digest)
        copy_checked(source, blobs / hex_digest, expected_sha256=hex_digest, max_bytes=file.size)
        copied.add(file.digest)
    layout_file = json.dumps({"imageLayoutVersion": LAYOUT_VERSION}).encode()
    atomic_write_private(staged / LAYOUT_FILE, layout_file, durable=False)
    entry: dict[str, Any] = {"mediaType": image.manifest.media_type, "digest": image.digest, "size": first[0].size}
    if image.platform is not None:
        entry["platform"] = dict(image.platform)
    index = json.dumps({"schemaVersion": 2, "manifests": [entry]}).encode()
    atomic_write_private(staged / INDEX_FILE, index, durable=False)
    try:
        named = staged_manifest_digest(index)
    except PlatformManifestError as exc:
        raise EvaluatorError(f"The CLI staged a layout of {image.digest} that does not name one image: {exc}") from None
    if named != image.digest:
        raise EvaluatorError(f"The CLI staged a layout of {image.digest} that names a different image.")
    names = [name.removeprefix("sha256:") for name in copied]
    files = {"/".join((*BLOBS_FOLDER, name)): name for name in names}
    small = {LAYOUT_FILE: layout_file, INDEX_FILE: index}
    files |= {name: digest(data).removeprefix("sha256:") for name, data in small.items()}
    return StagedLayout(staged, image.digest, MappingProxyType(files))


def staged_size(image: PlatformImage) -> int:
    """How many bytes the staged copy of ``image`` takes, without its two small index files."""
    sizes = {file.digest: file.size for file in (image.configuration, *image.layers)}
    return len(image.manifest_bytes) + sum(sizes.values())


def _plain_folders(folder: Path) -> None:
    """Refuse a layout whose folder, or a folder of its files, is a link or not a folder."""
    for level in (folder, folder / BLOBS_FOLDER[0], folder.joinpath(*BLOBS_FOLDER)):
        try:
            st = os.lstat(level)
        except OSError as exc:
            raise InvalidInputError(
                f"{folder} is not an OCI image layout. The CLI cannot read {level} ({exc.strerror})."
            ) from None
        if is_link(st) or not stat.S_ISDIR(st.st_mode):
            raise InvalidInputError(f"{level} is a link or not a folder, so the CLI does not read it as a layout.")


def _check_layout_file(path: Path) -> None:
    found = _json(read_capped(path, MAX_LAYOUT_FILE_BYTES), str(path))
    if found.get("imageLayoutVersion") != LAYOUT_VERSION:
        raise InvalidInputError(
            f"{path} does not declare OCI image layout version {LAYOUT_VERSION}, the only version the CLI reads."
        )


def _check_lists_image(index: bytes, image_digest: str, folder: Path) -> None:
    """The layout's ``index.json`` must name the build's image. The layout may hold other images, which are ignored."""
    manifests = _json(index, f"{folder}/{INDEX_FILE}").get("manifests")
    entries = manifests if isinstance(manifests, list) else []
    if image_digest not in [each.get("digest") for each in entries if isinstance(each, dict)]:
        raise InvalidInputError(f"{folder}/{INDEX_FILE} does not name the image {image_digest}.")


def _platform_digests(index: bytes, folder: Path) -> list[str]:
    try:
        return platform_digests_of(index)
    except ValueError as exc:
        raise InvalidInputError(f"{folder}: The CLI cannot read the image's index ({exc}).") from None


def _index_entries(document: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    """Each manifest entry of the image's index, by its digest."""
    manifests = document.get("manifests")
    entries = manifests if isinstance(manifests, list) else []
    return {each["digest"]: each for each in entries if isinstance(each, dict) and isinstance(each.get("digest"), str)}


def _platform_image(
    folder: Path,
    image_digest: str,
    entry: Mapping[str, Any] | None,
    policy: RedactionPolicy,
) -> PlatformImage:
    data = _blob(folder, image_digest, MAX_MANIFEST_BYTES)
    what = f"{folder}: the manifest {image_digest}"
    try:
        manifest = platform_manifest_of(data, policy, what)
    except PlatformManifestError as exc:
        raise InvalidInputError(str(exc)) from None
    document = _json(data, what)
    configuration = _image_file(document["config"], what)
    layers = tuple(_image_file(each, what) for each in document["layers"])
    configuration_bytes = _blob(folder, configuration.digest, MAX_CONFIGURATION_BYTES)
    if len(configuration_bytes) != configuration.size:
        raise InvalidInputError(f"{what}: Its configuration is not the size the manifest gives.")
    found = _json(configuration_bytes, what)
    platform = entry.get("platform") if entry is not None else None
    if isinstance(platform, dict) and (found.get("os"), found.get("architecture")) != (
        platform.get("os"),
        platform.get("architecture"),
    ):
        raise InvalidInputError(f"{what}: Its configuration names a different platform from the one the index gives.")
    return PlatformImage(
        image_digest, data, manifest, platform if isinstance(platform, dict) else None, configuration, layers
    )


def _image_file(descriptor: Mapping[str, Any], what: str) -> ImageFile:
    """A file a manifest names. The CLI refuses a layer a scanner would download from another address instead of
    reading it from the layout, and a file larger than a layer may be."""
    if "urls" in descriptor or descriptor.get("mediaType") in _FOREIGN_LAYER_TYPES:
        raise InvalidInputError(f"{what} names a layer that a scanner would download from another address.")
    size = descriptor["size"]
    if size > MAX_LAYER_BYTES:
        raise InvalidInputError(f"{what} names a file larger than 8 GiB.")
    return ImageFile(descriptor["digest"], size, descriptor["mediaType"])


def _blob_path(folder: Path, name: str) -> Path:
    if not _DIGEST.fullmatch(name):
        raise InvalidInputError(f"{folder}: {name!r} is not a SHA-256 digest.")
    return folder.joinpath(*BLOBS_FOLDER, name.removeprefix("sha256:"))


def _blob(folder: Path, name: str, cap: int) -> bytes:
    """The bytes of the file ``name``, read with ``cap``. The CLI refuses them unless they match the digest ``name``."""
    data = read_capped(_blob_path(folder, name), cap)
    if digest(data) != name:
        raise InvalidInputError(f"{folder}: The file {name} does not match the digest in its name.")
    return data


def _blob_present(folder: Path, layer: ImageFile) -> None:
    """Refuse a layer file that is missing, a link, not a plain file, or of another size than its manifest gives."""
    path = _blob_path(folder, layer.digest)
    try:
        st = os.lstat(path)
    except OSError:
        raise InvalidInputError(f"{folder}: The layer {layer.digest} is not in the layout.") from None
    if is_link(st) or not stat.S_ISREG(st.st_mode) or st.st_size != layer.size:
        raise InvalidInputError(f"{folder}: The layer {layer.digest} is not a plain file of {layer.size} bytes.")


def _json(data: bytes, what: str) -> dict[str, Any]:
    """``data`` read as one JSON object. A repeated key is refused, so the CLI reads what every reader reads."""
    try:
        document = strict_loads(data)
    except (ValueError, DuplicateKeyError, RecursionError):
        raise InvalidInputError(f"{what} is not valid JSON, or repeats a key.") from None
    if not isinstance(document, dict):
        raise InvalidInputError(f"{what} is not a JSON object.")
    return document
