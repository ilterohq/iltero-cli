"""The CLI's writer reproduces, byte for byte, the contract's sample record of a tracked run that runs a scanner.

The run is one the server opened, against the CLI's own stand-in for the server. Its run settings require Checkov,
and pin the sample mapping the server serves (the contract's ``scanner_check_mappings/iac/served_catalog.json``),
signed by the development key that signs the bundle. The plan stage runs the pinned Checkov, which a stand-in plays:
it writes the report the pinned release wrote for the same plan. The record applies the served mapping to that report.

The stage writes its record, then stops before the upload, because this CLI does not yet send the kept files with the
record. The record is complete when it is written.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.scanners import SCANNER_PIN
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.evaluation.opa_binary import host_platform
from iltero.assurance.iac.run import plan_inputs
from iltero.assurance.scanners.pinned import InstalledScanner
from iltero.core.fs import sha256_of
from iltero.core.subprocess import THIS_INTERPRETER
from tests.conftest import FIXTURES, TERRAFORM_FIXTURES
from tests.smoke.conftest import requires_opa
from tests.smoke.iac.test_written_tracked_vectors import write_tracked_plan
from tests.smoke.tracked_vectors import VECTOR_KEY, VECTOR_KEY_ID, vector_keys
from tests.unit.assurance.scanners.pinned.fakes import checkov_packages
from tests.unit.cloud.signing import pinned_mapping, signed_mapping
from tests.unit.commands.iac.test_iac_check_tracked_scanners import _Cache
from tests.written_vectors import assert_reproduced, named_contract, on_its_platform, sample_record

pytestmark = [requires_opa, pytest.mark.usefixtures("written_as_the_samples")]
NAME = "iac/tracked_run_scanned_with_the_served_mapping.json"
# The report the pinned Checkov wrote for plan-create.json, captured once.
PINNED_CHECKOV_REPORT = FIXTURES / "iac" / "scanners" / "checkov-pinned-terraform-plan.json"
# The Python tag of the interpreter that ran the capture. The stand-in names the pinned lock for it.
CAPTURED_WITH = "cp313"
SERVED_CATALOG = Path(str(VECTORS)) / "scanner_check_mappings" / "iac" / "served_catalog.json"


def _pinned_checkov(tmp_path: Path) -> InstalledScanner:
    """This interpreter, started by the pinned Checkov run, writing the captured report, as the pinned Checkov."""
    locks = [
        lock
        for lock in SCANNER_PIN.python_packages["checkov"].locks
        if (lock.platform, lock.python_version) == (host_platform(), CAPTURED_WITH)
    ]
    if not locks:
        pytest.skip(f"the pin has no Checkov lock for {host_platform()} and {CAPTURED_WITH}")
    lock = locks[0]
    main = f"import sys; sys.stdout.write(open({str(PINNED_CHECKOV_REPORT)!r}).read())"
    return InstalledScanner(
        tool="checkov",
        version=SCANNER_PIN.python_packages["checkov"].version,
        digest=lock.sha256,
        platform=lock.platform,
        python_version=lock.python_version,
        program=THIS_INTERPRETER,
        program_sha256=sha256_of(THIS_INTERPRETER),
        run_values={"packages_folder": str(checkov_packages(tmp_path / "stand-in-packages", main))},
        run_file_names={},
        exit_codes_when_ran=frozenset({0, 1}),
    )


def test_the_writer_reproduces_the_record_of_a_tracked_run_that_applies_the_served_mapping(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    vector = sample_record(NAME)
    on_its_platform(vector)
    named_contract(monkeypatch, vector)
    mapping: dict[str, Any] = json.loads(SERVED_CATALOG.read_text(encoding="utf-8"))
    served = signed_mapping(key=VECTOR_KEY, key_id=VECTOR_KEY_ID, mapping=mapping, deterministic=True)
    cache = _Cache(_pinned_checkov(tmp_path))
    monkeypatch.setattr(plan_inputs, "pinned_scanner", lambda tool: cache)
    unit = write_tracked_plan(
        tmp_path,
        monkeypatch,
        capsys,
        plan=TERRAFORM_FIXTURES / "plan-create.json",
        production=True,
        excepted=None,
        scanners={
            "descriptor": served.model_dump(mode="json", by_alias=True),
            "settings": {
                "scanner_check_mapping": pinned_mapping(served, vector_keys()),
                "scanner_requirements": [{"any_of": ["checkov"]}],
            },
        },
    )
    assert_reproduced(unit, NAME, vector)
