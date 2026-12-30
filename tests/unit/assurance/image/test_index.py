"""The raw index of an image, as the pipeline gave it."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from iltero_schemas.canonical import digest

from iltero.assurance.image.index import read_index
from iltero.core.exceptions import InvalidInputError
from tests.conftest import IMAGE_FIXTURES
from tests.image_build_paths import INDEX_IMAGE, image_of, written_json
from tests.unit.assurance.image.build.test_build_files import PLATFORMS, SINGLE_IMAGE


def _nested(levels: int) -> object:
    """A value that nests ``levels`` lists deep."""
    value: object = []
    for _ in range(levels - 1):
        value = [value]
    return value


class TestIndex:
    def test_the_platforms_are_read_from_the_image_s_index_without_its_attestations(self) -> None:
        index = read_index(IMAGE_FIXTURES / "image-index.json", image_of())
        assert index.platform_digests == PLATFORMS
        assert index.file.digest == INDEX_IMAGE
        assert index.file.media_type == "application/vnd.oci.image.index.v1+json"

    def test_an_index_of_another_image_is_refused(self) -> None:
        with pytest.raises(InvalidInputError, match="not the image's digest"):
            read_index(IMAGE_FIXTURES / "image-index.json", image_of(digest_value=SINGLE_IMAGE))

    def test_a_file_that_is_not_an_index_is_refused(self, tmp_path: Path) -> None:
        path = written_json(tmp_path, "index.json", {"mediaType": "application/vnd.oci.image.manifest.v1+json"})
        with pytest.raises(InvalidInputError, match="not an image index"):
            read_index(path, image_of(digest_value=digest(path.read_bytes())))

    @pytest.mark.parametrize("extra", [list(range(16_384)), _nested(64)], ids=["values", "depth"])
    def test_an_index_with_more_values_or_depth_than_a_record_keeps_is_refused(
        self, extra: object, tmp_path: Path
    ) -> None:
        document = json.loads((IMAGE_FIXTURES / "image-index.json").read_bytes())
        document["annotations"] = {"extra": extra}
        path = written_json(tmp_path, "index.json", document)
        with pytest.raises(InvalidInputError, match=r"index.json: The index holds more than 16384 values, or nests"):
            read_index(path, image_of(digest_value=digest(path.read_bytes())))

    def test_an_index_that_lists_only_attestations_is_refused(self, tmp_path: Path) -> None:
        document = json.loads((IMAGE_FIXTURES / "image-index.json").read_bytes())
        document["manifests"] = [entry for entry in document["manifests"] if "annotations" in entry]
        path = written_json(tmp_path, "index.json", document)
        # The contract refuses it first: each attestation names a platform image the index no longer lists.
        with pytest.raises(InvalidInputError, match="names a platform image the index lists"):
            read_index(path, image_of(digest_value=digest(path.read_bytes())))

    def test_an_index_that_lists_no_image_at_all_is_refused(self, tmp_path: Path) -> None:
        document = json.loads((IMAGE_FIXTURES / "image-index.json").read_bytes())
        document["manifests"] = []
        path = written_json(tmp_path, "index.json", document)
        with pytest.raises(InvalidInputError, match="lists no platform image"):
            read_index(path, image_of(digest_value=digest(path.read_bytes())))
