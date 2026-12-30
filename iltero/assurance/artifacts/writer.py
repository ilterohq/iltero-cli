"""Store a tool's raw output as an evidence artifact: redacted, then kept by digest.

An artifact is the redacted, canonical form of what a tool produced, written
under ``<out>/artifacts/sha256-<hex>`` where ``<hex>`` is the digest of those
bytes. A stage may name another directory of ``<out>``. Everything that leaves the runner as an artifact passes through
redaction here; the reference a record keeps names the digest, the media
type, the tool it came from, the file it was read from (by name and digest,
never by content) and the redaction that was applied.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from iltero_schemas.canonical import CANONICALIZATION, DIGEST_PREFIX, CanonicalizationError, canonical_bytes, digest
from iltero_schemas.redaction.common.apply import Redacted
from iltero_schemas.redaction.common.marks import Mark
from iltero_schemas.redaction.common.paths import TreePath, dotted
from iltero_schemas.redaction.common.policy import RedactionPolicy

from iltero.assurance.redaction.refusing import redact_or_refuse
from iltero.core.exceptions import InvalidInputError
from iltero.core.fs import atomic_write_private, ensure_output_dir
from iltero.version import __version__

ARTIFACTS_DIR = "artifacts"
JSON_MEDIA_TYPE = "application/json"
ARTIFACT_SUBJECT = "artifact"


@dataclass(frozen=True)
class EvidenceRef:
    """How a record refers to a stored artifact."""

    ref_id: str
    digest: str
    media_type: str
    canonicalization: str
    collector: str
    collector_version: str
    # The given file: its name, and its digest in the form the run names it by, or ``None`` when it names none. Also
    # ``None`` for a document the CLI made itself and no file of the pipeline stands behind.
    source: dict[str, str | None] | None
    size: int
    path: Path
    redaction: dict[str, Any]

    def as_dict(self) -> dict[str, Any]:
        return {
            "ref_id": self.ref_id,
            "digest": self.digest,
            "media_type": self.media_type,
            "canonicalization": self.canonicalization,
            "collector": self.collector,
            "collector_version": self.collector_version,
            "source": self.source,
            "size": self.size,
            "redaction": self.redaction,
        }


def artifact_name(artifact_digest: str) -> str:
    """``sha256-<hex>``: the file name an artifact is kept under."""
    return artifact_digest.replace(DIGEST_PREFIX, "sha256-", 1)


def redact_document(
    document: Any,
    *,
    marks: Sequence[Mark],
    anchors: Sequence[TreePath],
    known_sensitive: Sequence[str],
    names: Sequence[TreePath],
    policy: RedactionPolicy,
    subject: str,
    what: str,
) -> Redacted:
    """Redact ``document`` as ``write_artifact`` does, without writing anything. A value with no canonical form, such as
    a string with a lone surrogate, is an input error. A caller that must check the redacted
    copy before it keeps it redacts here, then keeps the result with ``keep_redacted``. ``what`` names the document in a
    refusal."""
    try:
        return redact_or_refuse(
            document,
            marks,
            policy,
            subject=subject,
            what=what,
            anchors=anchors,
            known_sensitive=known_sensitive,
            names=names,
        )
    except CanonicalizationError as exc:
        raise InvalidInputError(f"{what}: A value has no canonical form ({type(exc).__name__}).") from exc


def write_artifact(
    document: Any,
    *,
    source: Path,
    source_digest: str | None,
    marks: Sequence[Mark],
    anchors: Sequence[TreePath],
    known_sensitive: Sequence[str] = (),
    names: Sequence[TreePath],
    policy: RedactionPolicy,
    collector: str,
    out_dir: Path,
    directory: str = ARTIFACTS_DIR,
    subject: str = ARTIFACT_SUBJECT,
) -> EvidenceRef:
    """Redact ``document``, read from ``source``, and keep it by digest. ``source_digest`` is how the run names the
    given file: keyed in a run the server opened, ``None`` in a local run. The file goes under ``directory`` of
    ``out_dir``, and ``subject`` names what the document is in the redaction report."""
    redacted = redact_document(
        document,
        marks=marks,
        anchors=anchors,
        known_sensitive=known_sensitive,
        names=names,
        policy=policy,
        subject=subject,
        what=str(source),
    )
    return keep_redacted(
        redacted,
        source=source,
        source_digest=source_digest,
        collector=collector,
        out_dir=out_dir,
        directory=directory,
    )


def keep_redacted(
    redacted: Redacted,
    *,
    source: Path,
    source_digest: str | None,
    collector: str,
    out_dir: Path,
    directory: str = ARTIFACTS_DIR,
) -> EvidenceRef:
    """Keep ``redacted``, the redacted copy of the file ``source``, by digest, under ``directory`` of ``out_dir``.
    Return its register line."""
    return _keep(
        redacted,
        what=str(source),
        source={"name": source.name, "digest": source_digest},
        collector=collector,
        out_dir=out_dir,
        directory=directory,
    )


def keep_redacted_without_source(
    redacted: Redacted, *, what: str, collector: str, out_dir: Path, directory: str = ARTIFACTS_DIR
) -> EvidenceRef:
    """Keep ``redacted``, a document the CLI made itself and no file of the pipeline stands behind, by digest, under
    ``directory`` of ``out_dir``. Its register line names no source. ``what`` names the document in a refusal."""
    return _keep(redacted, what=what, source=None, collector=collector, out_dir=out_dir, directory=directory)


def _keep(
    redacted: Redacted,
    *,
    what: str,
    source: dict[str, str | None] | None,
    collector: str,
    out_dir: Path,
    directory: str,
) -> EvidenceRef:
    try:
        data = canonical_bytes(redacted.tree)
    except CanonicalizationError as exc:
        raise InvalidInputError(f"{what}: A value has no canonical form ({type(exc).__name__}).") from exc
    artifact_digest = digest(data)
    kept_in = ensure_output_dir(out_dir / directory)
    name = artifact_name(artifact_digest)
    path = kept_in / name
    atomic_write_private(path, data, durable=True)
    return EvidenceRef(
        ref_id=name,
        digest=artifact_digest,
        media_type=JSON_MEDIA_TYPE,
        canonicalization=CANONICALIZATION,
        collector=collector,
        collector_version=__version__,
        source=source,
        size=len(data),
        path=path,
        redaction=redacted.report.as_dict(),
    )


def redacted_given(
    document: Any, marks: Sequence[Mark], policy: RedactionPolicy, *, known_sensitive: Sequence[str], path: Path
) -> Any:
    """``document``, a JSON file the pipeline gave at ``path`` that the record keeps redacted, as ``policy`` and
    ``marks`` leave it. The policy's paths are read from the file's root, and every copy of a ``known_sensitive``
    string is hidden too. A key shaped like a credential, which redaction never hides, is refused."""
    return redact_or_refuse(
        document,
        marks,
        policy,
        subject=ARTIFACT_SUBJECT,
        what=str(path),
        anchors=((),),
        known_sensitive=known_sensitive,
        names=(),
    ).tree


def refuse_hidden_in_kept_file(document: Any, policy: RedactionPolicy, path: Path) -> None:
    """Refuse a file the record keeps as it was given, when ``policy`` would hide a value or a key in what it holds.

    ``document`` is what the file holds: a tool's JSON, a test report's text, or the statement an attestation signs.
    Some files are kept byte for byte, such as an image build's metadata file, its attestation and its reports: a
    redacted copy would not be what the tool produced. The policy is run over what the file holds as a check, and
    nothing it finds is kept. Its paths are read from the file's root, so a path the project allows in its policy,
    such as a scanner's own block of findings, lets the file through. In a build tool's metadata file and an
    attestation's statement, a list that holds only the ids of the build's secrets passes too. The caller adds it to
    ``policy``.
    """
    hidden = redact_or_refuse(
        document, (), policy, subject=ARTIFACT_SUBJECT, what=str(path), anchors=((),), known_sensitive=(), names=()
    ).report.redacted
    where = sorted({dotted(tuple(item["path"])) for item in hidden})
    if where:
        raise InvalidInputError(
            f"{path}: The redaction policy would hide a value at {', '.join(where[:3])}. The record keeps this file as "
            "the pipeline gave it. Remove the value from the file, or allow its path in the redaction policy."
        )
