"""The image a build pushed, as ``--image`` names it: repository, an optional tag, and the digest.

A tag is only a name a registry points at an image, and can be moved, so the
CLI requires the digest, which names the content itself. The repository is
written in its one spelling, as the contract keeps it: with its registry host,
lower case, Docker Hub as ``docker.io`` with its namespace (``nginx`` is
``docker.io/library/nginx``), and without the default HTTPS port.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from iltero_schemas.models.common.fields import Digest
from iltero_schemas.models.image.naming import ImageTag, in_one_spelling
from pydantic import TypeAdapter, ValidationError

from iltero.core.exceptions import UsageError

# The one host name without a dot that names a registry rather than a namespace.
LOCAL_HOST: Final = "localhost"

_TAG: Final = TypeAdapter(ImageTag)
_DIGEST: Final = TypeAdapter(Digest)


@dataclass(frozen=True)
class ImageReference:
    """An image by its repository in its one spelling, the tag the pipeline gave if any, and its digest."""

    repository: str
    tag: str | None
    digest: str

    def name(self) -> str:
        """The repository and tag, as a build tool lists the names it pushed; the repository alone without a tag."""
        return self.repository if self.tag is None else f"{self.repository}:{self.tag}"


def _is_host(part: str) -> bool:
    """Whether the first part of a name is a registry host rather than a namespace, as Docker reads it."""
    return "." in part or ":" in part or part == LOCAL_HOST


def one_spelling(name: str) -> str:
    """``name``, a repository without a tag or digest, in its one spelling. Raise ``ValueError`` when it has none.

    The contract writes the rule. The CLI first writes a registry host in lower case, as registries read host names
    without regard to case.
    """
    first, slash, rest = name.partition("/")
    lowered = f"{first.lower()}/{rest}" if slash and _is_host(first) else name
    try:
        return in_one_spelling(lowered)
    except ValueError as exc:
        raise ValueError(str(exc).removeprefix("Value error, ")) from None


def split_name(name: str) -> tuple[str, str | None]:
    """A ``repository[:tag]`` name split into the repository and its tag. A colon before the last ``/`` is a port."""
    head, slash, last = name.rpartition("/")
    repository_end, colon, tag = last.partition(":")
    if not colon:
        return name, None
    return f"{head}{slash}{repository_end}", tag


def image_reference(text: str) -> ImageReference:
    """``--image``: ``repository[:tag]@sha256:<digest>``. Raise a usage error for anything else."""
    name, at, digest = text.rpartition("@")
    if not at:
        raise UsageError(f"--image {text!r}: Name the image by its digest, as repository[:tag]@sha256:<digest>.")
    if not _accepts(_DIGEST, digest):
        raise UsageError(f"--image {text!r}: The digest must be sha256: followed by 64 lowercase hexadecimal digits.")
    repository, tag = split_name(name)
    if tag is not None and not _accepts(_TAG, tag):
        raise UsageError(
            f"--image {text!r}: A tag is up to 128 letters, digits, underscores, dots and hyphens, "
            "and starts with a letter, a digit or an underscore."
        )
    try:
        return ImageReference(repository=one_spelling(repository), tag=tag, digest=digest)
    except ValueError as exc:
        raise UsageError(f"--image {text!r}: {exc}") from None


def _accepts(adapter: TypeAdapter[str], value: str) -> bool:
    """Whether the contract accepts ``value`` as the type ``adapter`` checks."""
    try:
        adapter.validate_python(value)
    except ValidationError:
        return False
    return True


def _first_problem(exc: ValidationError) -> str:
    """The first thing the contract found wrong, without the value that was given."""
    return str(exc.errors(include_input=False)[0]["msg"]).removeprefix("Value error, ")
