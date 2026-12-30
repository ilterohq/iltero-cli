"""The image build tools whose metadata file the CLI can read, and how the file ties a tag to the image.

Each tool is a ``BuildTool`` in ``BUILD_TOOLS``. Adding one means writing its
adapter and adding it to the source tuple below.

A tag is only a name a registry points at an image. The record keeps a tag
only when the build tool's metadata file says it pushed the image, by its
digest, under that repository and tag. The same file may name the commit the
build tool built the image from.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Final

from iltero_schemas.models.image.buildx import MAX_METADATA_BYTES

from iltero.assurance.given import GivenJson, given_file, read_given_json
from iltero.assurance.image.build.adapters.buildx.metadata import Buildx
from iltero.assurance.image.build.build_tool import BuildTool, PushedImage
from iltero.assurance.image.build.registry import by_name
from iltero.assurance.image.reference import ImageReference, one_spelling, split_name
from iltero.core.exceptions import InvalidInputError

# Every build tool whose metadata file the CLI can read.
_TOOLS: tuple[BuildTool, ...] = (Buildx(),)
# What a metadata file is kept as.
METADATA_MEDIA_TYPE: Final = "application/json"


BUILD_TOOLS: dict[str, BuildTool] = by_name(_TOOLS, "build tools")

# The tool whose metadata file the CLI reads. Buildx is the only tool today. A later option will choose the tool,
# and this stays its default. Only the commands read it.
DEFAULT_BUILD_TOOL: Final = Buildx.name


@dataclass(frozen=True, repr=False)
class BuildMetadata:
    """The build tool's metadata file, which ties the image's tag to its digest, and what it says was pushed."""

    given: GivenJson
    pushed: PushedImage


def read_build_metadata(path: Path, image: ImageReference, tool: BuildTool) -> BuildMetadata:
    """Read ``path`` as ``tool``'s metadata file about ``image``. Refuse it unless it is about the image.

    The file must name the image's digest. When ``image`` names a tag, the file must also list the image's
    repository and tag among the names it pushed. Each name is compared in its one spelling, so ``nginx:1.25`` and
    ``docker.io/library/nginx:1.25`` are one name.
    """
    data, document = read_given_json(path, max_bytes=MAX_METADATA_BYTES)
    pushed = tool.read_metadata(data, path)
    if pushed.digest != image.digest:
        raise InvalidInputError(f"{path}: {tool.display_name} says it pushed a different image from {image.digest}.")
    if image.tag is not None and not names_image(pushed, image):
        raise InvalidInputError(f"{path}: {tool.display_name} does not say it pushed the image as {image.name()}.")
    return BuildMetadata(GivenJson(given_file(path, data, METADATA_MEDIA_TYPE), document), pushed)


def names_image(pushed: PushedImage, image: ImageReference) -> bool:
    """Whether a metadata file lists ``image``'s repository and tag among the names it pushed, each in its one
    spelling."""
    return image.name() in {_spelled(name) for name in pushed.names}


def _spelled(name: str) -> str | None:
    """A name a metadata file lists, as ``repository[:tag]`` with the repository in its one spelling; ``None`` for a
    name that is not a repository with an optional tag, which can never be the image's name."""
    repository, tag = split_name(name)
    try:
        spelled = one_spelling(repository)
    except ValueError:
        return None
    return spelled if tag is None else f"{spelled}:{tag}"
