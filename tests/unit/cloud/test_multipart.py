"""The multipart body the CLI writes: every byte of it is fixed, so the CLI can digest exactly what it sends."""

from __future__ import annotations

import re

import pytest

from iltero.cloud import multipart
from iltero.cloud.multipart import BOUNDARY_RANDOM_BYTES, MultipartLimits, build_multipart
from iltero.core.exceptions import InvalidInputError

B = "b0b0"
LIMITS = MultipartLimits(max_parts=34, max_body_bytes=1024 * 1024)


def test_the_body_is_exactly_these_bytes() -> None:
    body = build_multipart([("record", b'{"a":1}'), ("plan.json", b"[]")], LIMITS, boundary=B)
    assert body.content == (
        b"--b0b0\r\n"
        b'Content-Disposition: form-data; name="record"\r\n'
        b"Content-Type: application/json\r\n"
        b"\r\n"
        b'{"a":1}\r\n'
        b"--b0b0\r\n"
        b'Content-Disposition: form-data; name="plan.json"\r\n'
        b"Content-Type: application/json\r\n"
        b"\r\n"
        b"[]\r\n"
        b"--b0b0--\r\n"
    )


def test_the_boundary_is_in_the_header_and_never_quoted() -> None:
    assert build_multipart([("record", b"{}")], LIMITS, boundary=B).content_type == "multipart/form-data; boundary=b0b0"


def test_a_boundary_is_random_hexadecimal_and_differs_each_time() -> None:
    first, second = build_multipart([("record", b"{}")], LIMITS), build_multipart([("record", b"{}")], LIMITS)
    found = re.fullmatch(r"multipart/form-data; boundary=([0-9a-f]+)", first.content_type)
    assert found is not None and len(found.group(1)) == 2 * BOUNDARY_RANDOM_BYTES
    assert first.content_type != second.content_type


def test_a_boundary_that_a_part_holds_is_not_used(monkeypatch: pytest.MonkeyPatch) -> None:
    chosen = iter(["aa", "bb"])
    monkeypatch.setattr(multipart.secrets, "token_hex", lambda size: next(chosen))
    body = build_multipart([("record", b'{"x":"aa"}')], LIMITS)
    assert body.content_type.endswith("boundary=bb") and body.content.startswith(b"--bb\r\n")


def test_nothing_comes_before_the_first_delimiter_and_the_delimiter_is_followed_by_one_line_break() -> None:
    content = build_multipart([("record", b"{}")], LIMITS, boundary=B).content
    assert content.startswith(b"--b0b0\r\nContent-Disposition:")


def test_the_body_ends_with_the_closing_delimiter_and_one_line_break_and_nothing_after() -> None:
    content = build_multipart([("record", b"{}"), ("f", b"[]")], LIMITS, boundary=B).content
    assert content.endswith(b"\r\n--b0b0--\r\n") and content.count(b"--b0b0--") == 1


def test_a_part_has_two_header_lines_and_no_file_name_or_parameter() -> None:
    content = build_multipart([("record", b"{}")], LIMITS, boundary=B).content
    headers = content.split(b"\r\n\r\n", 1)[0].split(b"\r\n")
    assert headers == [b"--b0b0", b'Content-Disposition: form-data; name="record"', b"Content-Type: application/json"]
    assert b"filename" not in content and b"charset" not in content


def test_parts_come_in_the_order_given() -> None:
    content = build_multipart([("record", b"{}"), ("z", b"1"), ("a", b"2")], LIMITS, boundary=B).content
    positions = [content.index(f'name="{name}"'.encode()) for name in ("record", "z", "a")]
    assert positions == sorted(positions)


def test_a_body_holds_at_most_the_parts_its_limits_allow() -> None:
    limits = MultipartLimits(max_parts=3, max_body_bytes=LIMITS.max_body_bytes)
    build_multipart([(f"p{n}", b"{}") for n in range(3)], limits)
    with pytest.raises(InvalidInputError, match="4 parts, and the server accepts 1 to 3"):
        build_multipart([(f"p{n}", b"{}") for n in range(4)], limits)


def test_a_body_holds_at_least_the_record() -> None:
    with pytest.raises(InvalidInputError, match="0 parts"):
        build_multipart([], LIMITS)


def test_a_body_is_at_most_the_bytes_its_limits_allow() -> None:
    size = len(build_multipart([("record", b"{}")], LIMITS, boundary=B).content)
    build_multipart([("record", b"{}")], MultipartLimits(max_parts=1, max_body_bytes=size), boundary=B)
    with pytest.raises(InvalidInputError, match=f"{size} bytes, and the server accepts at most {size - 1} bytes"):
        build_multipart([("record", b"{}")], MultipartLimits(max_parts=1, max_body_bytes=size - 1), boundary=B)


@pytest.mark.parametrize("name", ["", 'a"b', "a\\b", "a\r\nb", "é"])
def test_a_part_name_that_needs_quoting_is_refused(name: str) -> None:
    with pytest.raises(InvalidInputError, match="not plain text"):
        build_multipart([(name, b"{}")], LIMITS, boundary=B)
