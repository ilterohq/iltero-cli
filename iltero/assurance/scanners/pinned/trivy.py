"""What Trivy states of itself as a pinned scanner: its name, the files of its pinned runs, and its exit codes."""

from __future__ import annotations

from types import MappingProxyType
from typing import Final

from iltero.assurance.scanners.pinned.signed_program import ProgramSettings

# Trivy exits 0 when it ran, whatever it found; its report says what it found. It reads a file whose name ends in
# .yaml as YAML, and an ignore file by the name its run gives.
TRIVY: Final = ProgramSettings(
    display_name="Trivy",
    run_file_names=MappingProxyType({"config_file": "trivy.yaml", "ignore_file": ".trivyignore"}),
    exit_codes_when_ran=frozenset({0}),
)
