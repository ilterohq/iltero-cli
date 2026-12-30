"""Reading a server's answer: its bytes within a size limit, then strict JSON checked by a model."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from typing import Any, Final, TypeVar

from pydantic import BaseModel, ValidationError

from iltero.cloud.file_answers import JSON_ANSWER
from iltero.cloud.transport_errors import ServerDefectError
from iltero.core.exceptions import contract_problems
from iltero.core.strict_json import DuplicateKeyError, strict_loads

# The only content coding the CLI accepts: none.
IDENTITY: Final = "identity"

AnswerT = TypeVar("AnswerT", bound=BaseModel)


def read_answer_bytes(
    purpose: str, peer: str, headers: Mapping[str, str], body: Iterator[bytes], cap: int, *, media_type: str
) -> bytes:
    """The answer's bytes within ``cap``, after its content type, which must be ``media_type``, and its coding are
    checked. ``headers`` are the answer's, and ``body`` yields its bytes as they came."""
    if headers.get("Content-Type", "").split(";")[0].strip() != media_type:
        kind = "JSON" if media_type == JSON_ANSWER else f"of type {media_type}"
        raise ServerDefectError(f"While {purpose}, {peer}'s answer is not {kind}.")
    if headers.get("Content-Encoding", IDENTITY).strip().lower() != IDENTITY:
        raise ServerDefectError(f"While {purpose}, {peer} compressed its answer, which the CLI did not ask for.")
    return b"".join(_capped(purpose, peer, body, cap))


def read_answer(
    purpose: str, peer: str, headers: Mapping[str, str], body: Iterator[bytes], model: type[AnswerT], cap: int
) -> tuple[AnswerT, Any]:
    """The answer read within ``cap`` as strict JSON, checked by ``model``; and the parsed document."""
    data = read_answer_bytes(purpose, peer, headers, body, cap, media_type=JSON_ANSWER)
    try:
        document = strict_loads(data)
    except (DuplicateKeyError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ServerDefectError(f"While {purpose}, {peer}'s answer is not strict JSON ({type(exc).__name__}).") from exc
    try:
        return model.model_validate(document), document
    except ValidationError as exc:
        raise ServerDefectError(
            f"While {purpose}, {peer}'s answer does not have the expected format: {contract_problems(exc)}"
        ) from None  # the validation error would quote the answer's values, secrets included


def _capped(purpose: str, peer: str, chunks: Iterator[bytes], cap: int) -> Iterator[bytes]:
    total = 0
    for chunk in chunks:
        total += len(chunk)
        if total > cap:
            raise ServerDefectError(f"While {purpose}, {peer}'s answer is larger than {cap} bytes.")
        yield chunk
