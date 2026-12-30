"""The plans a replan comparison case names, built as the case describes.

A case names a plan as one written in the case (``{"plan": ...}``), or as a captured plan edited by JSON Pointer
(RFC 6901): ``{"raw": <file>, "set": {pointer: value}, "remove": [pointer, ...]}``. The values are set first, in order,
then the pointers are removed. A captured plan is a test fixture, or a file of the contract's own
``raw_plans/iac`` folder.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.plans import remove_pointer, set_pointer

HERE = Path(__file__).parent
FIXTURES = HERE.parent.parent / "fixtures" / "iac" / "terraform"
# The captured plans the cases name, by the name the cases give them.
_CAPTURED = {
    "plan_move.json": FIXTURES / "plan-move.json",
    "apply_change.json": FIXTURES / "apply" / "change.plan.json",
    "apply_deposed_lone.json": FIXTURES / "apply" / "deposed-lone.plan.json",
}
CASES_FILE = HERE / "cases.json"


def _raw_plan(name: str) -> Any:
    path = _CAPTURED.get(name) or Path(str(VECTORS)) / "raw_plans" / "iac" / name
    return json.loads(path.read_text(encoding="utf-8"))


def plan_of(named: Mapping[str, Any]) -> Any:
    """Return the plan ``named`` gives: the one it writes, or its captured plan with the edits made."""
    if "plan" in named:
        return copy.deepcopy(named["plan"])
    plan = _raw_plan(named["raw"])
    for pointer, value in named["set"].items():
        set_pointer(plan, pointer, copy.deepcopy(value))
    for pointer in named["remove"]:
        remove_pointer(plan, pointer)
    return plan
