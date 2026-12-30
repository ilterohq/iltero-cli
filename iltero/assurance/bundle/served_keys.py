"""The key each stage's served bundle names, and the entry the record keeps that bundle's tarball as."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, ExecutionBundle
from iltero_schemas.models.common.kept_bundles import SERVED_BUNDLE_REF_ID, key_id_of
from iltero_schemas.trust import SigningKey

from iltero.assurance.bundle.build import SERVED_KIND


@dataclass(frozen=True)
class ServedStageBundle:
    """One stage that ran a bundle a server served."""

    stage: Stage
    bundle: ExecutionBundle
    key_id: str
    # The position of the tarball's entry in the record's evidence register, or ``None`` when the register holds none.
    entry: int | None


def tarball_entry(car: CAR, stage: Stage, tarball_digest: str | None) -> int | None:
    """The position of the entry that keeps the tarball of ``stage``, or ``None``.

    It is the stage's own entry, or else the first entry with the tarball's digest, as the contract finds it. A reader
    cannot go by the name alone, because a record may name the entry otherwise."""
    own = SERVED_BUNDLE_REF_ID.format(stage=stage.value)
    named = next((index for index, ref in enumerate(car.evidence_refs) if ref.ref_id == own), None)
    if named is not None:
        return named if car.evidence_refs[named].digest == tarball_digest else None
    return next((index for index, ref in enumerate(car.evidence_refs) if ref.digest == tarball_digest), None)


def served_stage_bundles(car: CAR) -> list[ServedStageBundle]:
    """Each stage of ``car`` that ran a bundle a server served, in the record's order."""
    return [
        ServedStageBundle(stage, bundle, key_id_of(bundle), tarball_entry(car, stage, bundle.tarball_digest))
        for stage, stage_entry in car.stages.items()
        if (bundle := stage_entry.execution.bundle) is not None and bundle.kind == SERVED_KIND
    ]


def revoked_bundle_keys(car: CAR, keys: Mapping[str, SigningKey]) -> list[str]:
    """The keys the served bundles of ``car`` name and ``keys`` lists as revoked, each once."""
    return list(
        dict.fromkeys(
            served.key_id
            for served in served_stage_bundles(car)
            if served.key_id in keys and not keys[served.key_id].can_verify
        )
    )


def unlisted_bundle_keys(car: CAR, keys: Mapping[str, SigningKey]) -> list[str]:
    """The keys the served bundles of ``car`` name and ``keys`` does not list, each once."""
    return list(dict.fromkeys(served.key_id for served in served_stage_bundles(car) if served.key_id not in keys))
