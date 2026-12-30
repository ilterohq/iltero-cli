"""The assertions a stage loaded that its activity does not evaluate, as a stage record lists them."""

from __future__ import annotations

from collections.abc import Iterable

from iltero_schemas.change_types import assertions_outside_the_activity
from iltero_schemas.change_types.common.activity import Activity
from iltero_schemas.models.common.excluded_from_stage import ExcludedFromStage
from iltero_schemas.models.common.fields import OUTSIDE_THE_ACTIVITY

from iltero.assurance.assertions.loader import LoadedAssertion


def excluded_assertions(activity: Activity, loaded: Iterable[LoadedAssertion]) -> list[ExcludedFromStage]:
    """The entries of ``loaded`` that ``activity`` does not evaluate, sorted by id, each with its version and the
    digest of its document. Only what the stage loaded is listed, never what the server's statement says."""
    by_id = {item.assertion.id: item for item in loaded}
    outside = assertions_outside_the_activity(activity.name, (item.assertion for item in by_id.values()))
    return [
        ExcludedFromStage(
            id=each.id,
            version=by_id[each.id].assertion.version,
            digest=by_id[each.id].document_digest,
            reason=OUTSIDE_THE_ACTIVITY,
        )
        for each in outside
    ]
