"""The values a route's path may hold."""

from __future__ import annotations

import pytest

from iltero.cloud.route_url import route_url
from iltero.core.exceptions import UsageError

DIGEST = "sha256:" + "a" * 64


def test_a_digest_goes_into_the_path_as_it_is() -> None:
    assert route_url("downloading a file", "get_file", "files/{digest}", {"digest": DIGEST}) == f"files/{DIGEST}"


@pytest.mark.parametrize("character", ["/", "?", "#", "%", "@", "\\", " ", "\n"])
def test_a_character_that_could_change_the_url_is_refused(character: str) -> None:
    with pytest.raises(UsageError, match="digest is not a plain identifier"):
        route_url("downloading a file", "get_file", "files/{digest}", {"digest": f"{DIGEST}{character}x"})
