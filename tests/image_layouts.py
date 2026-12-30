"""A small OCI image layout, written in a temporary folder."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from iltero_schemas.canonical import digest
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.image.layout import (
    BLOBS_FOLDER,
    INDEX_FILE,
    LAYOUT_FILE,
    ImageLayout,
    read_layout,
    require_layers,
)

MANIFEST_TYPE = "application/vnd.oci.image.manifest.v1+json"
INDEX_TYPE = "application/vnd.oci.image.index.v1+json"
LAYER_TYPE = "application/vnd.oci.image.layer.v1.tar+gzip"


class Layout:
    """A layout being written: each blob by its digest."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder
        folder.joinpath(*BLOBS_FOLDER).mkdir(parents=True)
        (folder / LAYOUT_FILE).write_text(json.dumps({"imageLayoutVersion": "1.0.0"}))

    def blob(self, data: bytes) -> str:
        name = digest(data)
        self.folder.joinpath(*BLOBS_FOLDER, name.removeprefix("sha256:")).write_bytes(data)
        return name

    def json_blob(self, document: dict[str, Any]) -> tuple[str, int]:
        data = json.dumps(document).encode()
        return self.blob(data), len(data)

    def image(
        self,
        architecture: str,
        layer: bytes = b"layer",
        config_extra: dict[str, Any] | None = None,
        annotations: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """A platform image's manifest descriptor, with its configuration and one layer written."""
        config, config_size = self.json_blob({"os": "linux", "architecture": architecture, **(config_extra or {})})
        layer_digest = self.blob(layer)
        manifest = {
            "schemaVersion": 2,
            "mediaType": MANIFEST_TYPE,
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": config, "size": config_size},
            "layers": [{"mediaType": LAYER_TYPE, "digest": layer_digest, "size": len(layer)}],
            **({} if annotations is None else {"annotations": annotations}),
        }
        name, size = self.json_blob(manifest)
        return {"mediaType": MANIFEST_TYPE, "digest": name, "size": size}

    def name_image(self, name: str, media_type: str) -> None:
        index = {"schemaVersion": 2, "manifests": [{"mediaType": media_type, "digest": name, "size": 1}]}
        (self.folder / INDEX_FILE).write_text(json.dumps(index))


def read_with_layers(folder: Path, image_digest: str, policy: RedactionPolicy) -> ImageLayout:
    """The layout at ``folder``, read and checked as for a scan, which needs every layer."""
    layout = read_layout(folder, image_digest, policy)
    require_layers(layout)
    return layout


def two_platforms(tmp_path: Path) -> tuple[Layout, str, list[str]]:
    """An image of two platforms with one attestation manifest, and the layout's index naming it."""
    layout = Layout(tmp_path / "layout")
    amd, arm = (
        layout.image(name, layer, {"rootfs": {"type": "layers", "diff_ids": [digest(layer)]}})
        for name, layer in (("amd64", b"amd64 layer"), ("arm64", b"arm64 layer"))
    )
    attestation = {
        "mediaType": MANIFEST_TYPE,
        "digest": layout.blob(b'{"attestation": true}'),
        "size": 21,
        "platform": {"os": "unknown", "architecture": "unknown"},
        "annotations": {
            "vnd.docker.reference.type": "attestation-manifest",
            "vnd.docker.reference.digest": amd["digest"],
        },
    }
    index = {
        "schemaVersion": 2,
        "mediaType": INDEX_TYPE,
        "manifests": [
            amd | {"platform": {"os": "linux", "architecture": "amd64"}},
            arm | {"platform": {"os": "linux", "architecture": "arm64"}},
            attestation,
        ],
    }
    image, _ = layout.json_blob(index)
    layout.name_image(image, INDEX_TYPE)
    return layout, image, sorted([amd["digest"], arm["digest"]])
