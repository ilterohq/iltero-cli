"""Reading the Open Container Initiative (OCI) image layout a pipeline gives, and staging one platform image of it
for a scan.

Each test writes a small layout in a temporary folder: an image of two platforms with an attestation manifest, the way
Docker Buildx pushes one, or an image pushed as one manifest.
"""

from __future__ import annotations

import json
import os
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import digest

from iltero.assurance.image import layout as layout_module
from iltero.assurance.image.layout import (
    BLOBS_FOLDER,
    INDEX_FILE,
    LAYOUT_FILE,
    MAX_MANIFEST_BYTES,
    ImageLayout,
    StagedLayout,
    read_layout,
    stage_platform,
    staged_size,
)
from iltero.assurance.redaction.policy import policy_from_config
from iltero.core.exceptions import EvaluatorError, IntegrityError, InvalidInputError
from tests.image_layouts import INDEX_TYPE, LAYER_TYPE, MANIFEST_TYPE, Layout, read_with_layers, two_platforms

POLICY = policy_from_config(None)


def test_the_image_of_the_build_and_each_platform_image_are_read_without_attestation_manifests(tmp_path: Path) -> None:
    layout, image, platforms = two_platforms(tmp_path)
    read = read_with_layers(layout.folder, image, POLICY)
    assert read.index_bytes is not None and digest(read.index_bytes) == image
    assert [each.digest for each in read.platform_images] == platforms
    assert {each.platform["architecture"] for each in read.platform_images if each.platform} == {"amd64", "arm64"}


def test_an_image_pushed_as_one_manifest_is_its_own_platform_image(tmp_path: Path) -> None:
    layout = Layout(tmp_path / "layout")
    manifest = layout.image("amd64")
    layout.name_image(manifest["digest"], MANIFEST_TYPE)
    read = read_with_layers(layout.folder, manifest["digest"], POLICY)
    assert read.index_bytes is None and [each.digest for each in read.platform_images] == [manifest["digest"]]


def test_the_layout_must_name_the_image_of_the_build(tmp_path: Path) -> None:
    layout, _, _ = two_platforms(tmp_path)
    with pytest.raises(InvalidInputError, match="does not name the image"):
        read_with_layers(layout.folder, "sha256:" + "0" * 64, POLICY)


def test_a_file_unlike_its_name_is_refused(tmp_path: Path) -> None:
    layout, image, platforms = two_platforms(tmp_path)
    layout.folder.joinpath(*BLOBS_FOLDER, platforms[0].removeprefix("sha256:")).write_bytes(b"{}")
    with pytest.raises(InvalidInputError, match="does not match the digest in its name"):
        read_with_layers(layout.folder, image, POLICY)


@pytest.mark.skipif(os.name == "nt", reason="links need privileges on Windows")
@pytest.mark.parametrize("which", ["file", "blobs folder", "layout folder"])
def test_a_link_in_the_layout_is_refused(tmp_path: Path, which: str) -> None:
    layout, image, platforms = two_platforms(tmp_path)
    if which == "file":
        path = layout.folder.joinpath(*BLOBS_FOLDER, platforms[0].removeprefix("sha256:"))
        moved = tmp_path / "elsewhere"
        path.rename(moved)
        path.symlink_to(moved)
        folder = layout.folder
    elif which == "blobs folder":
        sha = layout.folder.joinpath(*BLOBS_FOLDER)
        sha.rename(tmp_path / "sha256")
        sha.symlink_to(tmp_path / "sha256")
        folder = layout.folder
    else:
        folder = tmp_path / "linked"
        folder.symlink_to(layout.folder)
    with pytest.raises(InvalidInputError, match="link"):
        read_with_layers(folder, image, POLICY)


def test_a_platform_image_that_is_an_index_is_refused(tmp_path: Path) -> None:
    layout = Layout(tmp_path / "layout")
    inner, _ = layout.json_blob({"schemaVersion": 2, "mediaType": INDEX_TYPE, "manifests": []})
    outer, _ = layout.json_blob(
        {
            "schemaVersion": 2,
            "mediaType": INDEX_TYPE,
            "manifests": [{"mediaType": INDEX_TYPE, "digest": inner, "size": 1}],
        }
    )
    layout.name_image(outer, INDEX_TYPE)
    with pytest.raises(InvalidInputError, match="is an image index"):
        read_with_layers(layout.folder, outer, POLICY)


def test_a_configuration_of_another_platform_than_the_index_gives_is_refused(tmp_path: Path) -> None:
    layout = Layout(tmp_path / "layout")
    amd = layout.image("amd64")
    index, _ = layout.json_blob(
        {
            "schemaVersion": 2,
            "mediaType": INDEX_TYPE,
            "manifests": [amd | {"platform": {"os": "linux", "architecture": "arm64"}}],
        }
    )
    layout.name_image(index, INDEX_TYPE)
    with pytest.raises(InvalidInputError, match="different platform from the one the index gives"):
        read_with_layers(layout.folder, index, POLICY)


def test_a_missing_layer_is_refused_only_when_the_layers_are_needed(tmp_path: Path) -> None:
    layout = Layout(tmp_path / "layout")
    manifest = layout.image("amd64", b"the layer")
    layout.name_image(manifest["digest"], MANIFEST_TYPE)
    layout.folder.joinpath(*BLOBS_FOLDER, digest(b"the layer").removeprefix("sha256:")).unlink()
    assert read_layout(layout.folder, manifest["digest"], POLICY).platform_images
    with pytest.raises(InvalidInputError, match="is not in the layout"):
        read_with_layers(layout.folder, manifest["digest"], POLICY)


@pytest.mark.parametrize(
    "change",
    [
        pytest.param({"urls": ["https://example.test/layer"]}, id="a layer a scanner would fetch from an address"),
        pytest.param({"mediaType": "application/vnd.oci.image.layer.nondistributable.v1.tar"}, id="a foreign layer"),
    ],
)
def test_a_layer_a_scanner_would_fetch_from_elsewhere_is_refused(tmp_path: Path, change: dict[str, Any]) -> None:
    layout = Layout(tmp_path / "layout")
    config, size = layout.json_blob({"os": "linux", "architecture": "amd64"})
    layer = {"mediaType": LAYER_TYPE, "digest": layout.blob(b"x"), "size": 1} | change
    manifest, _ = layout.json_blob(
        {
            "schemaVersion": 2,
            "mediaType": MANIFEST_TYPE,
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": config, "size": size},
            "layers": [layer],
        }
    )
    layout.name_image(manifest, MANIFEST_TYPE)
    with pytest.raises(InvalidInputError, match="would download from another address"):
        read_with_layers(layout.folder, manifest, POLICY)


def test_a_manifest_the_redaction_policy_would_change_is_refused(tmp_path: Path) -> None:
    layout = Layout(tmp_path / "layout")
    config, size = layout.json_blob({"os": "linux", "architecture": "amd64"})
    manifest, _ = layout.json_blob(
        {
            "schemaVersion": 2,
            "mediaType": MANIFEST_TYPE,
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": config, "size": size},
            "layers": [],
            "annotations": {"password": "not-a-real-password"},
        }
    )
    layout.name_image(manifest, MANIFEST_TYPE)
    with pytest.raises(InvalidInputError, match="redaction policy would hide"):
        read_with_layers(layout.folder, manifest, POLICY)


def test_a_layout_of_another_version_is_refused(tmp_path: Path) -> None:
    layout, image, _ = two_platforms(tmp_path)
    (layout.folder / LAYOUT_FILE).write_text(json.dumps({"imageLayoutVersion": "2.0.0"}))
    with pytest.raises(InvalidInputError, match="version 1.0.0"):
        read_with_layers(layout.folder, image, POLICY)


def test_a_repeated_key_in_a_file_is_refused(tmp_path: Path) -> None:
    layout, image, _ = two_platforms(tmp_path)
    (layout.folder / INDEX_FILE).write_text('{"manifests": [], "manifests": []}')
    with pytest.raises(InvalidInputError, match="repeats a key"):
        read_with_layers(layout.folder, image, POLICY)


def _staged(tmp_path: Path) -> tuple[ImageLayout, Path, StagedLayout]:
    layout, image, platforms = two_platforms(tmp_path)
    read = read_with_layers(layout.folder, image, POLICY)
    work = tmp_path / "work"
    work.mkdir(mode=0o700)
    (arm,) = [each for each in read.platform_images if each.platform and each.platform["architecture"] == "arm64"]
    return read, work, stage_platform(read, arm, work)


def test_the_staged_layout_lists_exactly_the_one_platform_image(tmp_path: Path) -> None:
    read, _, copy = _staged(tmp_path)
    staged = copy.folder
    (arm,) = [each for each in read.platform_images if each.platform and each.platform["architecture"] == "arm64"]
    index = json.loads((staged / INDEX_FILE).read_bytes())
    assert [entry["digest"] for entry in index["manifests"]] == [arm.digest]
    assert index["manifests"][0]["platform"] == {"os": "linux", "architecture": "arm64"}
    staged_files = {path.name for path in staged.joinpath(*BLOBS_FOLDER).iterdir()}
    assert staged_files == {
        name.removeprefix("sha256:")
        for name in (arm.digest, *(each.digest for each in (arm.configuration, *arm.layers)))
    }


def test_staged_files_are_copies_not_links_to_the_files_the_pipeline_gave(tmp_path: Path) -> None:
    read, _, copy = _staged(tmp_path)
    staged = copy.folder
    for path in staged.joinpath(*BLOBS_FOLDER).iterdir():
        original = read.folder.joinpath(*BLOBS_FOLDER, path.name)
        assert not path.is_symlink() and os.stat(path).st_ino != os.stat(original).st_ino
        assert digest(path.read_bytes()) == "sha256:" + path.name


def test_a_file_whose_bytes_changed_after_it_was_read_stops_the_staging_with_exit_9(tmp_path: Path) -> None:
    layout, image, platforms = two_platforms(tmp_path)
    read = read_with_layers(layout.folder, image, POLICY)
    layer = read.platform_images[0].layers[0].digest
    layout.folder.joinpath(*BLOBS_FOLDER, layer.removeprefix("sha256:")).write_bytes(b"changed")
    work = tmp_path / "work"
    work.mkdir(mode=0o700)
    with pytest.raises(IntegrityError):
        stage_platform(read, read.platform_images[0], work)


def _single(tmp_path: Path, layer: bytes = b"layer") -> tuple[Layout, str]:
    layout = Layout(tmp_path / "layout")
    manifest = layout.image("amd64", layer)
    layout.name_image(manifest["digest"], MANIFEST_TYPE)
    return layout, manifest["digest"]


def _manifest(layout: Layout, config: dict[str, Any], layers: list[dict[str, Any]], **extra: Any) -> str:
    """A manifest naming ``config`` and ``layers``, written as the image of the layout."""
    document = {"schemaVersion": 2, "mediaType": MANIFEST_TYPE, "config": config, "layers": layers, **extra}
    name, _ = layout.json_blob(document)
    layout.name_image(name, MANIFEST_TYPE)
    return name


def _config(layout: Layout, size_change: int = 0) -> dict[str, Any]:
    name, size = layout.json_blob({"os": "linux", "architecture": "amd64"})
    return {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": name, "size": size + size_change}


def test_the_attestation_manifest_is_never_a_platform_image_to_stage(tmp_path: Path) -> None:
    layout, image, platforms = two_platforms(tmp_path)
    read = read_with_layers(layout.folder, image, POLICY)
    assert len(read.platform_images) == 2 and {each.digest for each in read.platform_images} == set(platforms)


def test_a_file_named_larger_than_a_layer_may_be_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    layout, image = _single(tmp_path, b"twelve bytes")
    monkeypatch.setattr(layout_module, "MAX_LAYER_BYTES", 11)
    with pytest.raises(InvalidInputError, match="larger than 8 GiB"):
        read_with_layers(layout.folder, image, POLICY)


def test_a_platform_image_larger_than_a_stage_may_hold_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    layout, image = _single(tmp_path)
    read = read_with_layers(layout.folder, image, POLICY)
    monkeypatch.setattr(layout_module, "MAX_STAGED_BYTES", 10)
    work = tmp_path / "work"
    work.mkdir(mode=0o700)
    with pytest.raises(InvalidInputError, match="holds more than 16 GiB"):
        stage_platform(read, read.platform_images[0], work)


def test_a_manifest_over_the_contract_s_cap_is_refused(tmp_path: Path) -> None:
    layout = Layout(tmp_path / "layout")
    image = _manifest(layout, _config(layout), [], annotations={"padding": "x" * (MAX_MANIFEST_BYTES + 1)})
    with pytest.raises(InvalidInputError, match="larger than"):
        read_with_layers(layout.folder, image, POLICY)


def test_a_configuration_of_another_size_than_the_manifest_gives_is_refused(tmp_path: Path) -> None:
    layout = Layout(tmp_path / "layout")
    image = _manifest(layout, _config(layout, size_change=-1), [])
    with pytest.raises(InvalidInputError, match="not the size the manifest gives"):
        read_with_layers(layout.folder, image, POLICY)


def test_a_layer_of_another_size_than_the_manifest_gives_is_refused(tmp_path: Path) -> None:
    layout, image = _single(tmp_path, b"the layer")
    layout.folder.joinpath(*BLOBS_FOLDER, digest(b"the layer").removeprefix("sha256:")).write_bytes(b"other size!")
    with pytest.raises(InvalidInputError, match="is not a plain file of 9 bytes"):
        read_with_layers(layout.folder, image, POLICY)


def test_an_image_digest_that_is_not_a_sha256_digest_is_refused(tmp_path: Path) -> None:
    layout, _ = _single(tmp_path)
    (layout.folder / INDEX_FILE).write_text(json.dumps({"manifests": [{"digest": "../../escape"}]}))
    with pytest.raises(InvalidInputError, match="is not a SHA-256 digest"):
        read_with_layers(layout.folder, "../../escape", POLICY)


def test_a_file_where_the_blobs_folder_belongs_is_refused(tmp_path: Path) -> None:
    layout, image = _single(tmp_path)
    sha = layout.folder.joinpath(*BLOBS_FOLDER)
    sha.rename(tmp_path / "moved")
    sha.write_text("not a folder")
    with pytest.raises(InvalidInputError, match="is a link or not a folder"):
        read_with_layers(layout.folder, image, POLICY)


def test_an_index_whose_attestation_names_an_image_it_does_not_list_is_refused(tmp_path: Path) -> None:
    layout = Layout(tmp_path / "layout")
    amd = layout.image("amd64")
    attestation = {
        "mediaType": MANIFEST_TYPE,
        "digest": layout.blob(b"{}"),
        "size": 2,
        "platform": {"os": "unknown", "architecture": "unknown"},
        "annotations": {
            "vnd.docker.reference.type": "attestation-manifest",
            "vnd.docker.reference.digest": "sha256:" + "0" * 64,
        },
    }
    entries = [amd | {"platform": {"os": "linux", "architecture": "amd64"}}, attestation]
    index, _ = layout.json_blob({"schemaVersion": 2, "mediaType": INDEX_TYPE, "manifests": entries})
    layout.name_image(index, INDEX_TYPE)
    with pytest.raises(InvalidInputError, match="cannot read the image's index"):
        read_with_layers(layout.folder, index, POLICY)


def test_a_layer_shared_with_the_configuration_or_named_twice_is_staged_once(tmp_path: Path) -> None:
    layout = Layout(tmp_path / "layout")
    config = _config(layout)
    shared = {"mediaType": LAYER_TYPE, "digest": config["digest"], "size": config["size"]}
    image = _manifest(layout, config, [shared, shared])
    read = read_with_layers(layout.folder, image, POLICY)
    work = tmp_path / "work"
    work.mkdir(mode=0o700)
    staged = stage_platform(read, read.platform_images[0], work)
    assert len(list(staged.folder.joinpath(*BLOBS_FOLDER).iterdir())) == 2


def test_a_working_folder_that_already_holds_a_staged_layout_is_refused(tmp_path: Path) -> None:
    read, work, _ = _staged(tmp_path)
    with pytest.raises(EvaluatorError, match="staged in a new working folder"):
        stage_platform(read, read.platform_images[0], work)


@pytest.mark.parametrize("which", ["index.json", "oci-layout", "manifest", "configuration", "layer"])
@pytest.mark.parametrize("change", ["changed", "removed", "replaced by a link"])
def test_a_staged_copy_in_which_any_file_changed_is_refused(tmp_path: Path, which: str, change: str) -> None:
    read, _, staged = _staged(tmp_path)
    (image,) = [each for each in read.platform_images if each.digest == staged.image_digest]
    blobs = {"manifest": image.digest, "configuration": image.configuration.digest, "layer": image.layers[0].digest}
    names = {which: "/".join((*BLOBS_FOLDER, digest.removeprefix("sha256:"))) for which, digest in blobs.items()}
    file = staged.folder / names.get(which, which)
    staged.require_unchanged()
    data = file.read_bytes()
    file.unlink()
    if change == "changed":
        file.write_bytes(data + b" ")
    elif change == "replaced by a link":
        (tmp_path / "same").write_bytes(data)
        file.symlink_to(tmp_path / "same")
    with pytest.raises(IntegrityError, match="changed while the CLI scanned it"):
        staged.require_unchanged()


def test_a_staged_copy_with_a_file_added_is_refused(tmp_path: Path) -> None:
    _, _, staged = _staged(tmp_path)
    (staged.folder / "blobs" / "added").write_text("")
    with pytest.raises(IntegrityError, match="blobs/added"):
        staged.require_unchanged()


def test_the_size_of_a_staged_copy_counts_a_layer_named_twice_once(tmp_path: Path) -> None:
    read, _, staged = _staged(tmp_path)
    (image,) = [each for each in read.platform_images if each.digest == staged.image_digest]
    on_disk = sum(path.stat().st_size for path in staged.folder.joinpath(*BLOBS_FOLDER).iterdir())
    assert staged_size(image) == on_disk
    assert staged_size(replace(image, layers=(*image.layers, *image.layers))) == on_disk
