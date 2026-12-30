"""The contract's run list vectors, written to files and checked with the CLI in this process."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

import pytest
from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.trust import SigningKey
from iltero_schemas.vectors import kept_files_of
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.vector_trust_sets import (
    RUN_LIST_TRUST_SETS,
    RUN_STATEMENT_TRUST_SETS,
    vector_trust_sets,
)

from tests.unit.assurance.car.audit_package.packages import run_cli, trust_these_keys

__all__ = [
    "CHAIN_CASES",
    "RUN_LISTS_VECTORS",
    "case_file",
    "cases_of",
    "ORGANIZATION",
    "run_audit",
    "run_runs",
    "run_list_trust",
    "statement_trust",
    "trust_for",
    "record_folder",
    "write_envelope",
]

RUN_LISTS_VECTORS: Final = Path(str(VECTORS))


def cases_of(folder: str, name: str = "cases.json") -> list[dict[str, Any]]:
    """The cases of a vector folder."""
    return list(json.loads((RUN_LISTS_VECTORS / folder / name).read_text(encoding="utf-8")))


CHAIN_CASES: Final = cases_of("run_list_chains")
# The organization the sample run lists are of.
ORGANIZATION: Final = "c4b2a9e1-3f58-4d6a-b7c0-1e8d5a2f9c46"


def run_list_trust(name: str) -> Mapping[str, SigningKey]:
    """The trust set the run list vectors name ``name``."""
    return vector_trust_sets(RUN_LIST_TRUST_SETS)[name]


def statement_trust(name: str) -> Mapping[str, SigningKey]:
    """The trust set the run statement vectors name ``name``."""
    return vector_trust_sets(RUN_STATEMENT_TRUST_SETS)[name]


def trust_for(monkeypatch: pytest.MonkeyPatch, run_lists: str, statements: list[str] | None = None) -> None:
    """Make every check of the test trust the keys of the run list trust set ``run_lists``, and of the run statement
    trust sets ``statements`` where they add a key."""
    keys: dict[str, SigningKey] = {}
    for name in statements or []:
        keys |= statement_trust(name)
    keys |= run_list_trust(run_lists)
    trust_these_keys(monkeypatch, keys)


def write_envelope(folder: Path, name: str, envelope: Mapping[str, Any]) -> Path:
    """The envelope written as the compact JSON the server signs, to ``folder/name``."""
    path = folder / name
    path.write_bytes(json.dumps(envelope, separators=(",", ":")).encode())
    return path


def case_file(path: str) -> Path:
    """The vector file at ``path`` under the vectors folder."""
    return RUN_LISTS_VECTORS / path


def run_audit(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str, str]:
    """Run ``iltero audit`` with ``argv``: its exit code, stdout and stderr."""
    return run_cli(monkeypatch, capsys, "audit", *argv)


def record_folder(folder: Path, name: str) -> Path:
    """The vector record ``name`` written as the unit folder of a run, with every file it cites beside it, so that the
    record's own checks hold. Returns the unit folder."""
    document = json.loads((RUN_LISTS_VECTORS / "records" / name).read_text(encoding="utf-8"))
    run = folder / "run"
    unit = run / "units" / document["unit"]
    unit.mkdir(parents=True)
    (unit / "car.json").write_bytes(canonical_bytes(document))
    # The run folder holds the run statement the server signed, as an audit package's run folder does.
    (run / "run-statement.json").write_bytes((RUN_LISTS_VECTORS / "run_statements" / name).read_bytes())
    for path, data in kept_files_of(name).items():
        target = run / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    return unit


def run_runs(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    *argv: str,
    organization: str = ORGANIZATION,
) -> tuple[int, str, str]:
    """Run ``iltero audit runs`` with ``argv``, checked for ``organization``."""
    return run_audit(monkeypatch, capsys, "runs", *argv, "--organization", organization)
