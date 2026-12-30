"""What Grype states of itself as a pinned scanner: its name, the files of its pinned runs, and its exit codes."""

from __future__ import annotations

from types import MappingProxyType
from typing import Final

from iltero.assurance.scanners.pinned.signed_program import ProgramSettings

# Grype exits 0 when it ran, whatever it found, because its pinned runs never ask it to fail on a severity. It reads
# its configuration file as YAML.
GRYPE: Final = ProgramSettings(
    display_name="Grype",
    run_file_names=MappingProxyType({"config_file": "grype.yaml"}),
    exit_codes_when_ran=frozenset({0}),
)
