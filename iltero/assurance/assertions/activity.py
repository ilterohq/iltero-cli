"""Which hand-written policies an activity evaluates.

An activity, such as an infrastructure-as-code (IaC) change or an image build, evaluates a policy when the policy is
about the activity's change type, or about any change, and the activity evaluates rules about that kind of target at
the policy's stage. A hand-written policy names its change type in its id. The contract decides the same for a policy
entry (``iltero_schemas.change_types.common.applicability.evaluates_policy_entry_at``).
"""

from __future__ import annotations

from iltero_schemas.change_types.common.activity import Activity
from iltero_schemas.models.common.assertion import Stage, TargetKind
from iltero_schemas.models.common.change_type import ChangeTypeName
from iltero_schemas.profiles import evaluated_profile


def evaluates(activity: Activity, change_type: ChangeTypeName | None, stage: Stage, target_kind: TargetKind) -> bool:
    """Whether ``activity`` evaluates a rule about ``change_type`` at ``stage`` about a ``target_kind`` subject."""
    about_this_change = change_type in (None, activity.change_type)
    return about_this_change and evaluated_profile(activity.name, stage, target_kind) is not None
