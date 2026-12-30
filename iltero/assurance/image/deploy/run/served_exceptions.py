"""The exceptions the server served the pre-deploy stage of an image deploy run, and the failed checks they cover.

An exception about findings names an assertion, the repository the image was
built from, and the vulnerabilities it accepts in which packages. A failed
check of the deployed build's findings is covered only when an exception in
force at the stage's reference time covers every finding the check fails on.
The contract decides this (``excepted_findings_failure``). The stage keeps an
exact copy of what it was served (``run.served_exceptions``).
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.fields import AssertionRef
from iltero_schemas.models.image.images_an_exception_covers import ImagesAnExceptionCovers
from iltero_schemas.models.image.vulnerability_exception_coverage import RelatedIds, excepted_findings_failure
from iltero_schemas.models.image.vulnerability_exceptions import ExceptedFindingsFailure
from iltero_schemas.models.image.vulnerability_findings_input import FindingsMarker, PlatformImageFindings

from iltero.assurance.evaluation.provenance import EVALUATOR_ENGINE
from iltero.assurance.run.origin import ServedRun
from iltero.assurance.run.served_exceptions import (
    AppliedServedExceptions,
    keep_served_exceptions,
    served_environment_of,
    served_exceptions_of,
)
from iltero.assurance.run.stage import StageFiles


def failed_assertions(events: Iterable[dict[str, Any]]) -> list[AssertionRef]:
    """The assertion of each failed result of ``events`` that OPA evaluated, each once. An exception about findings
    covers only a check OPA evaluated, and names each failed check once."""
    failed: dict[str, AssertionRef] = {}
    for raw in events:
        event = AssuranceEvent.model_validate(raw)
        # The engine is ``none`` when no evaluator ran, so such a result is never taken for one OPA decided.
        if event.evaluation.status == "fail" and event.engine == EVALUATOR_ENGINE:
            failed.setdefault(event.assertion.id, event.assertion)
    return list(failed.values())


def applied_findings_exceptions(
    files: StageFiles,
    served: ServedRun | None,
    failed: Iterable[AssertionRef],
    *,
    findings: list[PlatformImageFindings] | FindingsMarker,
    related_ids: RelatedIds,
    images: ImagesAnExceptionCovers | None,
    at: str,
) -> AppliedServedExceptions | None:
    """The served exceptions the pre-deploy stage applies to its failed results, one for each assertion of
    ``failed``; ``None`` in a local run, which no server serves exceptions to.

    ``findings`` is the input's ``vulnerability_findings`` part, and ``related_ids`` the ids the kept scan reports
    name beside each finding. ``repository`` is the repository the accepted build was verified from, and ``None`` when
    the server accepted no build. With no accepted build there are no findings to except, so the stage keeps its copy
    and names no covered failure. ``at`` is the stage's reference time, which the server gave.
    """
    if served is None:
        return None
    exceptions = served_exceptions_of(served)
    failures: list[ExceptedFindingsFailure] = []
    if images is not None:
        environment = served_environment_of(served)
        for assertion in failed:
            failure = excepted_findings_failure(
                assertion,
                findings,
                exceptions.spec.exceptions,
                related_ids,
                images=images,
                environment=environment,
                at=at,
            )
            if failure is not None:
                failures.append(failure)
    return keep_served_exceptions(files, exceptions, failures)
