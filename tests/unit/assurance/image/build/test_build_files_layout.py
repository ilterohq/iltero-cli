"""An image layout gives a build's index, and it is checked as a given index is."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any

import pytest

from iltero.assurance.image.build.build_files import BuildFiles, read_build_files
from iltero.assurance.image.index import index_of
from iltero.assurance.redaction.policy import policy_from_config
from iltero.core.exceptions import InvalidInputError, UsageError
from tests.conftest import IMAGE_FIXTURES
from tests.image_build_paths import build_file_paths, image_of, written_json
from tests.image_layouts import Layout, two_platforms


class TestLayout:
    """The image layout gives the index, and is checked as a given index is."""

    def _read(self, tmp_path: Path, **changes: Any) -> BuildFiles:
        layout, image, _ = two_platforms(tmp_path)
        paths = build_file_paths(
            image=image_of("127.0.0.1:5000/acme/api", image),
            build_metadata=None,
            image_index=None,
            attestation=None,
            test_reports=(),
            image_layout=layout.folder,
        )
        return read_build_files(dataclasses.replace(paths, **changes), policy_from_config(None))

    def test_index_of_a_layout_is_checked_as_a_given_index(self, tmp_path: Path) -> None:
        files = self._read(tmp_path)
        assert files.index is not None and files.layout is not None
        assert files.index.file.data == files.layout.index_bytes
        assert files.platform_digests == [image.digest for image in files.platform_images]
        # The bytes of an index are the image's index or they are refused, whether a file or a layout gave them.
        other = b"{}"
        with pytest.raises(InvalidInputError, match="not an image index"):
            index_of(Path("layout"), other, json.loads(other), files.image)
        with pytest.raises(InvalidInputError, match="The digest of this index is"):
            index_of(Path("layout"), files.index.file.data, json.loads(files.index.file.data), image_of())

    def test_layout_and_metadata_disagreeing_on_an_index_is_refused(self, tmp_path: Path) -> None:
        layout, image, _ = two_platforms(tmp_path)
        document = json.loads((IMAGE_FIXTURES / "buildx-metadata-index.json").read_bytes())
        document["containerimage.digest"] = image
        document["containerimage.descriptor"] |= {
            "digest": image,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
        }
        metadata = written_json(tmp_path, "metadata.json", document)
        paths = build_file_paths(
            image=image_of(digest_value=image),
            build_metadata=metadata,
            image_index=None,
            attestation=None,
            test_reports=(),
            image_layout=layout.folder,
        )
        with pytest.raises(InvalidInputError, match="holds the image as an index, but the build metadata says"):
            read_build_files(paths, policy_from_config(None))

    def test_a_layout_of_one_manifest_and_metadata_that_says_index_is_refused(self, tmp_path: Path) -> None:
        layout = Layout(tmp_path / "layout")
        manifest = layout.image("amd64")
        layout.name_image(manifest["digest"], "application/vnd.oci.image.manifest.v1+json")
        document = json.loads((IMAGE_FIXTURES / "buildx-metadata-index.json").read_bytes())
        document["containerimage.digest"] = manifest["digest"]
        document["containerimage.descriptor"] |= {"digest": manifest["digest"]}
        paths = build_file_paths(
            image=image_of(digest_value=manifest["digest"]),
            build_metadata=written_json(tmp_path, "metadata.json", document),
            image_index=None,
            attestation=None,
            test_reports=(),
            image_layout=layout.folder,
        )
        with pytest.raises(InvalidInputError, match="holds the image as one manifest, but the build metadata says"):
            read_build_files(paths, policy_from_config(None))

    def test_a_layout_of_one_manifest_still_needs_metadata_that_says_so(self, tmp_path: Path) -> None:
        layout = Layout(tmp_path / "layout")
        manifest = layout.image("amd64")
        layout.name_image(manifest["digest"], "application/vnd.oci.image.manifest.v1+json")
        paths = build_file_paths(
            image=image_of("127.0.0.1:5000/acme/api", manifest["digest"]),
            build_metadata=None,
            image_index=None,
            attestation=None,
            test_reports=(),
            image_layout=layout.folder,
        )
        with pytest.raises(UsageError, match="Nothing given says whether the image was built for one platform"):
            read_build_files(paths, policy_from_config(None))
