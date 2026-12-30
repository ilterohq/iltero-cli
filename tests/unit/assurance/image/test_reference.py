"""``--image``: an image by its digest, with its repository written in its one spelling."""

from __future__ import annotations

import pytest

from iltero.assurance.image.reference import ImageReference, image_reference, split_name
from iltero.core.exceptions import UsageError

DIGEST = "sha256:" + "a" * 64


@pytest.mark.parametrize(
    ("given", "repository", "tag"),
    [
        ("nginx", "docker.io/library/nginx", None),
        ("nginx:1.25", "docker.io/library/nginx", "1.25"),
        ("acme/api:1.4.2", "docker.io/acme/api", "1.4.2"),
        ("index.docker.io/library/nginx", "docker.io/library/nginx", None),
        ("registry-1.docker.io/acme/api", "docker.io/acme/api", None),
        ("registry.hub.docker.com/acme/api", "docker.io/acme/api", None),
        ("docker.io:443/acme/api", "docker.io/acme/api", None),
        ("ghcr.io:443/acme/api", "ghcr.io/acme/api", None),
        ("GHCR.io/acme/api:v2", "ghcr.io/acme/api", "v2"),
        ("ghcr.io/acme/api:1.4.2", "ghcr.io/acme/api", "1.4.2"),
        ("127.0.0.1:5000/acme/api:1.4.2", "127.0.0.1:5000/acme/api", "1.4.2"),
        ("localhost/api", "localhost/api", None),
    ],
    ids=[
        "an official image",
        "an official image with a tag",
        "a Docker Hub namespace",
        "Docker Hub's index host",
        "Docker Hub's registry host",
        "Docker Hub's web host",
        "Docker Hub with the default port",
        "another registry with the default port",
        "an upper-case host",
        "another registry",
        "a registry port before a tag",
        "the local host",
    ],
)
def test_a_repository_is_written_in_its_one_spelling(given: str, repository: str, tag: str | None) -> None:
    assert image_reference(f"{given}@{DIGEST}") == ImageReference(repository, tag, DIGEST)


@pytest.mark.parametrize(
    ("given", "match"),
    [
        ("ghcr.io/acme/api:1.4.2", "Name the image by its digest"),
        ("ghcr.io/acme/api@sha256:abc", "64 lowercase hexadecimal digits"),
        (f"ghcr.io/acme/api:-bad@{DIGEST}", "A tag is up to 128"),
        (f"ghcr.io/Acme/api@{DIGEST}", "lower case"),
        (f"docker.io:5000/acme/api@{DIGEST}", "written with the host docker.io"),
    ],
    ids=["no digest", "a short digest", "a tag starting with a hyphen", "an upper-case path", "Docker Hub on a port"],
)
def test_an_image_the_contract_cannot_name_is_a_usage_error(given: str, match: str) -> None:
    with pytest.raises(UsageError, match=match):
        image_reference(given)


def test_a_colon_before_the_last_slash_is_a_port_not_a_tag() -> None:
    assert split_name("127.0.0.1:5000/acme/api") == ("127.0.0.1:5000/acme/api", None)


def test_the_name_a_build_tool_lists_is_the_repository_and_its_tag() -> None:
    assert image_reference(f"nginx:1.25@{DIGEST}").name() == "docker.io/library/nginx:1.25"
    assert image_reference(f"nginx@{DIGEST}").name() == "docker.io/library/nginx"
