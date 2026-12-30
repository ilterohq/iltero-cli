"""The bundles a record names: what ``record verify`` says of a served bundle the record keeps, and the bundle each
evaluation names.

The shared contract checks every served bundle a stage kept (``served_bundle_results``): the stage kept its tarball,
a key the signing keys file lists signed it and was not revoked, the signature verifies here, the digests the stage
names are the signed manifest's, and each evaluation ran a module the bundle holds. This module says so in a note for
each stage whose bundle passed every check. It also checks that every evaluation that ran a bundle this CLI packed
names the bundle its stage ran.
"""

from __future__ import annotations

from collections.abc import Mapping

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, ExecutionBundle
from iltero_schemas.models.common.event import Bundle
from iltero_schemas.models.common.kept_bundles import SERVED_BUNDLE_REF_ID, ServedBundleResults
from iltero_schemas.trust import SigningKey

from iltero.assurance.bundle.build import SERVED_KIND
from iltero.assurance.car.loaded_record import Problem, Record
from iltero.assurance.run.explain import stage_word


def served_bundle_ref(stage: Stage) -> str:
    """The name the record gives the bundle a server served ``stage``."""
    return SERVED_BUNDLE_REF_ID.format(stage=stage.value)


def served_bundle_notes(car: CAR, results: ServedBundleResults, keys: Mapping[str, SigningKey]) -> list[str]:
    """A note for each stage whose served bundle passed every check. ``keys`` names each key's server."""
    served = {stage: bundle for stage, entry in car.stages.items() if _ran_served(bundle := entry.execution.bundle)}
    return [
        f"{served_bundle_ref(stage)}: the assertions in the {stage_word(stage.value)} stage's bundle, "
        f"which the server sent, are signed "
        f"with key {bundle.key_id}, which the signing keys file given lists for {keys[bundle.key_id].server}. The "
        "`iltero record verify` command checked the signature, the files it covers and the program each evaluation "
        "names. This does not sign the record."
        for stage, bundle in served.items()
        if bundle is not None and bundle.key_id is not None and stage.value in results.verified_stages
    ]


def _ran_served(bundle: ExecutionBundle | None) -> bool:
    return bundle is not None and bundle.kind == SERVED_KIND


def _bundle_identity(bundle: Bundle) -> tuple[str, str, str | None, str | None]:
    return bundle.kind, bundle.tarball_digest, bundle.content_digest, bundle.key_id


def event_bundle_problems(record: Record) -> list[Problem]:
    """Every evaluation that names a bundle this CLI packed names the bundle its stage ran: the same tarball digest,
    content digest and signing key. The contract checks each evaluation that names a served bundle."""
    problems: list[Problem] = []
    for index, event in enumerate(record.car.events_if_listed):
        named = event.provenance.bundle
        if named is None or named.kind == SERVED_KIND:
            continue
        entry = record.car.stages.get(event.evaluation.stage)
        ran = None if entry is None else entry.execution.bundle
        same = ran is not None and _bundle_identity(named) == _bundle_identity(ran)
        if not same:
            stage = event.evaluation.stage.value
            problems.append(
                Problem(f"events.{index}.provenance.bundle", f"is not the bundle the {stage_word(stage)} stage ran")
            )
    return problems
