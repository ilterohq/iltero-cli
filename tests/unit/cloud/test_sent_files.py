"""What one request with files may hold, for each change type."""

from __future__ import annotations

import pytest
from iltero_schemas.models.common.change_type import ActivityName

from iltero.cloud.multipart import MultipartLimits
from iltero.cloud.sent_files import LARGEST_REQUEST, sent_files


@pytest.mark.parametrize(
    ("activity", "parts", "body_bytes"),
    [("iac_change", 34, 17_891_328), ("image_build", 258, 18_123_008)],
)
def test_a_request_of_each_change_type_has_the_limits_the_server_holds_it_to(
    activity: ActivityName, parts: int, body_bytes: int
) -> None:
    assert sent_files(activity).request == MultipartLimits(max_parts=parts, max_body_bytes=body_bytes)


def test_the_largest_request_is_an_image_s() -> None:
    assert sent_files("image_build").request == LARGEST_REQUEST
