"""What one server operation is: its method, path and credential, what it answers, and the statuses it handles.

The transport applies the rules of a connection to every route described this way.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Final, Generic, Literal, TypeVar

from pydantic import BaseModel

from iltero.cloud.credentials import Credential, NoCredential, RunToken
from iltero.cloud.file_answers import FileAnswer

REFUSED: Final = 401
TOO_LARGE: Final = 413
TOO_MANY: Final = 429
# The statuses that mean the CLI sent something the server could not read: a defect in the CLI. A request that is
# too large is not among them, because the CLI's input made it too large.
CLIENT_DEFECTS: Final = frozenset({400, 403, 411, 422})

# The statuses that keep their own meaning, so no route may use one as an other answer: "no content", a refusal, a
# limit, a request that is too large, and a defect of the CLI.
_RESERVED_STATUSES = frozenset({204, REFUSED, TOO_MANY, TOO_LARGE}) | CLIENT_DEFECTS
# The statuses of a whole class that keep their own meaning: interim answers, redirects and server faults.
_RESERVED_CLASSES = (range(100, 200), range(300, 400), range(500, 600))

RequestT = TypeVar("RequestT", bound=BaseModel)
AnswerT = TypeVar("AnswerT", bound=BaseModel)
CredentialT = TypeVar("CredentialT", bound=Credential)
# The model of an other answer, or the union of the models when a route has several.
OtherT = TypeVar("OtherT", bound=BaseModel)


@dataclass(frozen=True)
class FilesForm(Generic[AnswerT]):
    """The second body form of a route that may send files beside its document, as one multipart body.

    ``answer`` is the model of the success answer to that form, and ``max_body_bytes`` the largest body the server
    accepts in it.
    """

    answer: type[AnswerT]
    max_parts: int
    max_body_bytes: int


@dataclass(frozen=True)
class Route(Generic[RequestT, AnswerT, CredentialT, OtherT]):
    """One server operation: how to call it, with which credential, and what it answers.

    ``request`` is ``None`` for an operation that takes no JSON body. ``body_is_file`` says the operation takes a
    file's exact bytes as its body instead. ``query`` is the model of the values the request names in its URL's
    query, or ``None`` for an operation that takes none. ``statuses`` lists every status the CLI handles for it.
    ``success`` is the one that carries the answer.
    ``answer`` is ``FileAnswer``, or a kind of it, when the answer is a file's exact bytes (``answer_is_file``).
    ``other_answers`` names a model for each further status whose answer is data rather than an error. It is read
    only, and every route gives it, empty when it has none.
    ``headers`` holds the headers this route sends besides the ones every request has. ``status_errors`` gives, for a
    status in ``statuses`` that ends the request, the sentence said of it.
    """

    name: str
    # What the CLI is doing when it calls the route, as a message says it, such as "asking for the run's token".
    purpose: str
    # Who answers the route, as a message names it: the server, or a CI system's token service.
    peer: str
    method: Literal["GET", "POST"]
    path: str
    credential: type[CredentialT]
    query: type[BaseModel] | None
    request: type[RequestT] | None
    answer: type[AnswerT]
    success: int
    statuses: frozenset[int]
    # The largest answer the CLI reads, in bytes.
    answer_cap: int
    # Whether the request is safe to send twice: a read, or an upload of the same bytes.
    idempotent: bool
    # Whether the body is a file's exact bytes, sent as they are, rather than a JSON document.
    body_is_file: bool
    # The statuses, besides success, whose answer is a typed document and not an error. Never sent again.
    other_answers: Mapping[int, type[OtherT]]
    # The largest body the server accepts, JSON or file, in bytes, or ``None`` when the CLI knows no limit.
    request_cap: int | None
    # The multipart form of the request, for a route that may send files beside its document. ``None`` for the others.
    with_files: FilesForm[AnswerT] | None = None
    # What a user can do about a refusal of this route, as whole sentences. ``None`` when there is nothing to add.
    refusal_advice: str | None = None
    # Headers only this route sends, besides the ones every request has.
    headers: Mapping[str, str] = field(default_factory=dict)
    # For a status that ends the request: the sentence said of it in place of the transport's own words. It follows
    # the name of who answers, so it starts with a verb.
    status_errors: Mapping[int, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.success not in self.statuses:
            raise ValueError(f"{self.name}: the success status is one of the statuses it handles")
        if self.body_is_file and self.request is not None:
            raise ValueError(f"{self.name}: a route whose body is a file has no request model")
        for name in ("other_answers", "headers", "status_errors"):
            object.__setattr__(self, name, MappingProxyType(dict(getattr(self, name))))
        for status in self.status_errors:
            if status not in self.statuses:
                raise ValueError(f"{self.name}: status {status} of status_errors is one of the statuses it handles")
        for status in self.other_answers:
            if status not in self.statuses:
                raise ValueError(f"{self.name}: other answer {status} is one of the statuses it handles")
            if status == self.success:
                raise ValueError(f"{self.name}: other answer {status} is the success status")
            if status in _RESERVED_STATUSES or any(status in reserved for reserved in _RESERVED_CLASSES):
                raise ValueError(f"{self.name}: status {status} cannot be an other answer")

    @property
    def answer_is_file(self) -> bool:
        """Whether the success answer is a file's exact bytes, returned as they came."""
        return issubclass(self.answer, FileAnswer)

    @property
    def repeatable(self) -> bool:
        """Whether a request may be sent again: an idempotent one with a run token, or with no credential.

        A request made with an identity token is never sent again.
        """
        return self.credential in (RunToken, NoCredential) and self.idempotent
