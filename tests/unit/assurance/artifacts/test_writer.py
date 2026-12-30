from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.redaction.common.marks import Mark

from iltero.assurance.artifacts.writer import (
    ARTIFACTS_DIR,
    artifact_name,
    keep_redacted_without_source,
    redact_document,
    write_artifact,
)
from iltero.assurance.redaction.policy import policy_from_config
from iltero.core.exceptions import InvalidInputError, RecordNotSavedError
from iltero.version import __version__

PLAIN = policy_from_config(None)


def _source(tmp_path: Path, document: Any) -> Path:
    path = tmp_path / "raw.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _write(tmp_path: Path, document: Any, marks: tuple[Mark, ...] = (), anchors: tuple[Any, ...] = ()) -> Any:
    source = _source(tmp_path, document)
    return write_artifact(
        document,
        source=source,
        source_digest="sha256:" + hashlib.sha256(source.read_bytes()).hexdigest(),
        marks=marks,
        anchors=anchors,
        names=(),
        policy=PLAIN,
        collector="test",
        out_dir=tmp_path,
    )


def test_the_artifact_is_the_redacted_canonical_document_kept_by_digest(tmp_path: Path) -> None:
    document = {"b": 1, "a": {"password": "p", "x": [3, 2]}}
    ref = _write(tmp_path, document, marks=(Mark(("a", "x", 0), "known_after_deploy", declared_sensitive=False),))
    data = ref.path.read_bytes()
    assert ref.path == tmp_path / ARTIFACTS_DIR / artifact_name(ref.digest)
    assert ref.digest == digest(data) and ref.ref_id == ref.path.name and ref.size == len(data)
    stored = json.loads(data)
    assert stored["a"]["password"]["__redacted"] is True and stored["a"]["x"][0]["__unknown"] is True
    assert data == canonical_bytes(stored)
    assert ref.media_type == "application/json" and ref.canonicalization == "RFC8785"
    assert ref.collector == "test" and ref.collector_version == __version__
    raw = (tmp_path / "raw.json").read_bytes()
    assert ref.source == {"name": "raw.json", "digest": "sha256:" + hashlib.sha256(raw).hexdigest()}
    assert ref.redaction["redacted"] == [{"path": ["a", "password"], "reason": "deny_key", "value_change": None}]
    assert ref.redaction["input"]["kind"] == "artifact"
    assert set(ref.as_dict()) == {
        "ref_id",
        "digest",
        "media_type",
        "canonicalization",
        "collector",
        "collector_version",
        "source",
        "size",
        "redaction",
    }
    if os.name != "nt":
        assert ref.path.stat().st_mode & 0o077 == 0
        assert (tmp_path / ARTIFACTS_DIR).stat().st_mode & 0o077 == 0


def test_a_value_known_sensitive_elsewhere_is_hidden_in_the_artifact(tmp_path: Path) -> None:
    document = {"note": "copied-elsewhere-value", "plain": "kept"}
    source = _source(tmp_path, document)
    ref = write_artifact(
        document,
        source=source,
        source_digest="sha256:0",
        marks=(),
        anchors=(),
        names=(),
        known_sensitive=("copied-elsewhere-value",),
        policy=PLAIN,
        collector="t",
        out_dir=tmp_path,
    )
    assert json.loads(ref.path.read_bytes())["note"]["reason"] == "sensitive_value_reuse"


def test_writing_the_same_document_twice_yields_the_same_artifact(tmp_path: Path) -> None:
    first = _write(tmp_path, {"k": "v"})
    second = _write(tmp_path, {"k": "v"})
    assert first.digest == second.digest and len(list((tmp_path / ARTIFACTS_DIR).iterdir())) == 1


def test_a_document_without_a_canonical_form_is_an_input_error(tmp_path: Path) -> None:
    source = _source(tmp_path, {})
    with pytest.raises(InvalidInputError, match="no canonical form"):
        write_artifact(
            {"n": float("nan")},
            source=source,
            source_digest="sha256:0",
            marks=(),
            anchors=(),
            names=(),
            policy=PLAIN,
            collector="t",
            out_dir=tmp_path,
        )


@pytest.mark.skipif(os.name == "nt", reason="symlinks need a privilege on Windows")
def test_a_linked_artifacts_directory_is_refused(tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (tmp_path / ARTIFACTS_DIR).symlink_to(elsewhere)
    with pytest.raises(RecordNotSavedError, match="is a link"):
        _write(tmp_path, {"k": "v"})
    assert list(elsewhere.iterdir()) == []


def test_an_artifact_is_kept_under_the_directory_given(tmp_path: Path) -> None:
    source = _source(tmp_path, {"a": 1})
    ref = write_artifact(
        {"a": 1},
        source=source,
        source_digest=None,
        marks=(),
        anchors=((),),
        names=(),
        policy=PLAIN,
        collector="test",
        out_dir=tmp_path,
        directory="runtime",
    )
    assert ref.path == tmp_path / "runtime" / artifact_name(ref.digest)
    assert ref.path.is_file() and not (tmp_path / ARTIFACTS_DIR).exists()


def test_the_subject_given_is_the_kind_the_redaction_report_names(tmp_path: Path) -> None:
    source = _source(tmp_path, {"a": 1})
    ref = write_artifact(
        {"a": 1},
        source=source,
        source_digest=None,
        marks=(),
        anchors=((),),
        names=(),
        policy=PLAIN,
        collector="test",
        out_dir=tmp_path,
        subject="deployed_resources",
    )
    assert ref.redaction["input"]["kind"] == "deployed_resources"


def test_a_document_the_cli_made_is_kept_with_no_source_and_a_file_given_still_names_its_own(tmp_path: Path) -> None:
    redacted = redact_document(
        [], marks=(), anchors=((),), known_sensitive=(), names=(), policy=PLAIN, subject="made", what="a made document"
    )
    made = keep_redacted_without_source(
        redacted, what="a made document", collector="t", out_dir=tmp_path, directory="stage"
    )
    assert made.source is None and made.path == tmp_path / "stage" / artifact_name(made.digest)
    assert made.path.read_bytes() == b"[]" and made.redaction["input"]["kind"] == "made"
    given = _write(tmp_path, {"k": "v"})
    assert given.source is not None and given.source["name"] == "raw.json"
