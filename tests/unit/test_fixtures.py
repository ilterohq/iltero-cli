"""Every fixture is real tool output that the manifest lists with its digest."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

FIXTURES = Path(__file__).resolve().parents[2] / "tests" / "fixtures"


def test_every_fixture_is_listed_in_the_manifest_with_its_digest() -> None:
    manifest = json.loads((FIXTURES / "MANIFEST.json").read_text(encoding="utf-8"))["files"]
    on_disk = {
        p.relative_to(FIXTURES).as_posix() for p in FIXTURES.rglob("*") if p.is_file() and p.name != "MANIFEST.json"
    }
    assert set(manifest) == on_disk
    for name, entry in manifest.items():
        assert entry["sha256"] == hashlib.sha256((FIXTURES / name).read_bytes()).hexdigest(), name
        assert {"sha256", "tool", "source", "captured"} <= set(entry), name
