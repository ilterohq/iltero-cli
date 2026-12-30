"""What the tests that reproduce the contract's sample records share: reading a sample, and comparing a written one.

A sample record names the evaluator for one platform and the contract it was written under. The writer is given
that contract identity, and a sample is reproduced only on the platform it names. A sample written with no evaluator
names the platform only in what each stage says, so its test gives the writer that platform. The records a run writes
after each of its stages are also compared with one another, as the contract compares the records of one unit.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import digest_of
from iltero_schemas.distribution import ContractIdentity
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.vectors import kept_files_of
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.run_digest_key import vector_run_digest_key
from iltero_schemas.verifier.unit_records import record_digest_of, unit_records_problems

from iltero.assurance.evaluation import compile as compile_module
from iltero.assurance.evaluation.opa_binary import host_platform
from iltero.cloud import digest_rule

_RECORDS = Path(str(VECTORS)) / "records"
_DIGESTS: dict[str, str] = json.loads((_RECORDS / "digests.json").read_text(encoding="utf-8"))


def sample_record(name: str) -> dict[str, Any]:
    document: dict[str, Any] = json.loads((_RECORDS / name).read_text(encoding="utf-8"))
    return document


def on_its_platform(vector: dict[str, Any]) -> None:
    """Skip, saying why, unless this machine is the platform whose evaluator the vector names."""
    platforms = {
        event["provenance"]["evaluator"]["limits"]["platform"]
        for event in vector["events"]
        if (event["provenance"].get("evaluator") or {}).get("limits")
    }
    (platform,) = platforms
    if host_platform() != platform:
        pytest.skip(f"the record names the evaluator for {platform}, and this machine is {host_platform()}")


def named_contract(monkeypatch: pytest.MonkeyPatch, vector: dict[str, Any]) -> None:
    """Give the writer the contract identity the vector names. The installed contract is still checked as it is."""
    # Every stage names the same compiler; the first one is read.
    compiler = next(iter(vector["stages"].values()))["compiler"]
    identity = ContractIdentity(compiler["contract_version"], compiler["install"], compiler["contract_digest"])
    monkeypatch.setattr(compile_module, "contract_identity", lambda: identity)
    if vector["run"]["opened_by"] == "server":
        keyed_with_the_vector_key(monkeypatch)


def keyed_with_the_vector_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """Key the run's plans with the contract's published vector key, as its sample records of server runs are keyed.

    The test server sends its own key, which is not the vector key: the CLI refuses the vector key as a run's key. The
    CLI reads a run's key in one function, so this is the one place a test swaps it.
    """
    monkeypatch.setattr(digest_rule, "run_digest_key", lambda text: vector_run_digest_key())


def first_difference(written: Any, expected: Any, where: str = "") -> str | None:
    """The path of the first field in which ``written`` differs from ``expected``, with both values; None if equal."""
    if isinstance(written, dict) and isinstance(expected, dict):
        for key in sorted(set(written) | set(expected)):
            if key not in written or key not in expected:
                return f"{where}/{key}: {'missing' if key not in written else 'extra'} in the written record"
            found = first_difference(written[key], expected[key], f"{where}/{key}")
            if found:
                return found
        return None
    if isinstance(written, list) and isinstance(expected, list) and len(written) == len(expected):
        for index, (one, other) in enumerate(zip(written, expected, strict=True)):
            found = first_difference(one, other, f"{where}[{index}]")
            if found:
                return found
        return None
    return None if written == expected else f"{where}: written {str(written)[:150]!r}, expected {str(expected)[:150]!r}"


def assert_reproduced(unit: Path, name: str, vector: dict[str, Any]) -> None:
    """The record is the vector, field by field, and so has the digest the contract lists for it."""
    written = json.loads((unit / "car.json").read_bytes())
    assert first_difference(written, vector) is None, f"{name}: {first_difference(written, vector)}"
    assert digest_of(written) == _DIGESTS[name]


def assert_reproduced_with_its_files(unit: Path, name: str) -> None:
    """The record is the vector's, byte for byte, and so is every file it names, and the vectors keep exactly the files
    it names. The unit's folder also holds the stage's own bookkeeping files, which no record cites, so they are not
    compared."""
    expected = (_RECORDS / name).read_bytes()
    assert (unit / "car.json").read_bytes() == expected, name
    root = unit.parent.parent
    kept = kept_files_of(name)
    assert set(kept) == {ref["path"] for ref in json.loads(expected)["evidence_refs"]}, name
    for path, data in kept.items():
        assert (root / path).read_bytes() == data, path


def assert_stage_records_agree(stage_records: Sequence[bytes]) -> None:
    """The records a run wrote, one after each stage, agree when the contract compares the records of one unit. Each
    record counts at the stage it added."""
    cars = [CAR.model_validate(json.loads(each)) for each in stage_records]
    digests = [record_digest_of(car) for car in cars]
    counting: dict[Stage, str] = {}
    seen: set[Stage] = set()
    for car, digest in zip(cars, digests, strict=True):
        # A record keeps every stage of the record before it and adds one.
        assert seen < set(car.stages)
        (added,) = set(car.stages) - seen
        counting[added] = digest
        seen.add(added)
    assert unit_records_problems(cars, counting, digests) == []
