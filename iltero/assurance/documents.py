"""Parse a YAML document once and reuse the result.

Reading YAML in pure Python is slow, and one run reads the same assertion documents several times. The contract's
reader always gives the same result for the same text. So the CLI keeps each result it parsed, found by the digest of
the text. Every caller gets its own copy, so no caller can change what another one reads. The CLI does not keep a
document the reader refuses, so reading it again raises the same error.
"""

from __future__ import annotations

import copy
import hashlib
import threading
from collections import OrderedDict
from typing import Any, Final

from iltero_schemas.ast.document import load_document

# The most text, in bytes, whose parsed results the CLI keeps at once. A project's assertions fit many times over. A
# record package from another party can name far more documents, and this limit keeps their memory use small. When it
# is passed, the CLI drops the results it read least recently.
MAX_KEPT_TEXT_BYTES: Final = 4 * 1024 * 1024


class _KeptDocuments:
    """The parsed documents the CLI keeps, found by the digest of their text, with the read least recently first."""

    def __init__(self) -> None:
        self._documents: OrderedDict[str, tuple[int, dict[str, Any]]] = OrderedDict()
        self._text_bytes = 0
        self._lock = threading.Lock()

    def find(self, key: str) -> dict[str, Any] | None:
        """The document kept under ``key``, now marked as read most recently; None when none is kept."""
        with self._lock:
            kept = self._documents.get(key)
            if kept is None:
                return None
            self._documents.move_to_end(key)
            return kept[1]

    def keep(self, key: str, size: int, document: dict[str, Any]) -> None:
        """Keep ``document`` under ``key``, then drop the documents read least recently until the kept text fits."""
        with self._lock:
            if key in self._documents:
                return
            self._documents[key] = (size, document)
            self._text_bytes += size
            while self._text_bytes > MAX_KEPT_TEXT_BYTES:
                _, (dropped_size, _) = self._documents.popitem(last=False)
                self._text_bytes -= dropped_size

    def keys(self) -> list[str]:
        """The digests of the kept documents, the read least recently first."""
        with self._lock:
            return list(self._documents)

    def clear(self) -> None:
        """Drop every kept document."""
        with self._lock:
            self._documents.clear()
            self._text_bytes = 0


KEPT_DOCUMENTS: Final = _KeptDocuments()


def parsed_document(text: str) -> dict[str, Any]:
    """The YAML mapping ``text`` holds, read by the contract's reader, as a copy the caller may change.

    Raises the reader's ``DocumentError`` when it refuses the text.
    """
    data = text.encode("utf-8", errors="surrogatepass")
    key = hashlib.sha256(data).hexdigest()
    document = KEPT_DOCUMENTS.find(key)
    if document is None:
        document = load_document(text)
        KEPT_DOCUMENTS.keep(key, len(data), document)
    return copy.deepcopy(document)
