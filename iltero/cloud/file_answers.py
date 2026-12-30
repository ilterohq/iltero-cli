"""The answer models of routes whose answer is a file's exact bytes, returned as they came."""

from __future__ import annotations

from typing import ClassVar, Final

from pydantic import BaseModel

JSON_ANSWER: Final = "application/json"


class FileAnswer(BaseModel):
    """The answer model of a route whose answer is a JSON file's exact bytes. It has no fields."""

    # The media type the server serves the file as. The CLI refuses an answer of another type.
    media_type: ClassVar[str] = JSON_ANSWER


class RawFileAnswer(FileAnswer):
    """The answer model of a route whose answer is the exact bytes of a file of any type."""

    media_type: ClassVar[str] = "application/octet-stream"
