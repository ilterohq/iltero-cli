"""The exceptions the server served the plan stage of a run it opened, and the failed results about resources they
cover.

The plan stage keeps an exact copy of what it was served (``run.served_exceptions``). A failed result is covered when
a served exception names its assertion and its resource, and is in force at the stage's reference time.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any, Final

from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.served_exceptions import (
    NoServedExceptionReason,
    ServedException,
    ServedExceptions,
    served_exception_for,
)
from iltero_schemas.models.iac.resource_exceptions import (
    NO_EXCEPTION_FOR_THE_ASSERTION_AND_RESOURCE,
    RESOURCES_KIND,
    ExceptedResourceFailure,
    named_by_its_address,
    resource_scope_key,
)

from iltero.assurance.run.origin import ServedRun
from iltero.assurance.run.served_exceptions import (
    AppliedServedExceptions,
    keep_served_exceptions,
    served_environment_of,
    served_exceptions_of,
)
from iltero.assurance.run.stage import StageFiles
from iltero.core.console import print_warning

# Why an exception about a failed result's assertion and resource does not cover it in this run, in words. A result
# no exception is about needs no words. Every served exception is for the run's environment, which the CLI checks when
# the server serves them, so that reason never arises here.
WHY_NOT_COVERED: Final[dict[NoServedExceptionReason, str]] = {
    "not_yet_in_force": "it is not in force yet",
    "expired": "it has expired",
    "approved_for_another_document_of_the_assertion": "it was approved for another version of the assertion",
    "approved_after_the_reference_time": "it was approved after this stage started",
}


def applied_served_exceptions(
    files: StageFiles, served: ServedRun | None, events: Iterable[dict[str, Any]], *, at: str
) -> AppliedServedExceptions | None:
    """The served exceptions the plan stage applies to ``events``, at its reference time ``at``; ``None`` in a local
    run, which no server serves exceptions to."""
    if served is None:
        return None
    return apply_served_exceptions(
        files, served_exceptions_of(served), events, environment=served_environment_of(served), at=at
    )


def apply_served_exceptions(
    files: StageFiles, served: ServedExceptions, events: Iterable[dict[str, Any]], *, environment: str, at: str
) -> AppliedServedExceptions:
    """Keep a copy of ``served`` and find each failed result of ``events`` an exception in it covers.

    ``environment`` is the run's environment, and ``at`` the stage's reference time, which the server gave.
    """
    failures = [
        failure
        for event in events
        if event["evaluation"]["status"] == "fail"
        and (failure := _excepted(served.spec.exceptions, AssuranceEvent.model_validate(event), environment, at))
        is not None
    ]
    return keep_served_exceptions(files, served, failures)


def _excepted(
    exceptions: list[ServedException], event: AssuranceEvent, environment: str, at: str
) -> ExceptedResourceFailure | None:
    """The excepted failure ``event`` is, when a served exception covers it.

    When none covers it but an exception is about its assertion and resource, the CLI says why not, so the project
    can see why the failure still fails the step.
    """
    resource = next((identity for identity in event.subject.identities if named_by_its_address(identity)), None)
    if resource is None:
        return None
    found = served_exception_for(
        exceptions,
        event.assertion,
        [resource_scope_key(resource)],
        environment,
        at,
        NO_EXCEPTION_FOR_THE_ASSERTION_AND_RESOURCE,
    )
    if isinstance(found, str):
        if found in WHY_NOT_COVERED:
            print_warning(
                f"An exception the server sent is about {event.assertion.id} for {resource.value}, but it does not "
                f"apply in this run: {WHY_NOT_COVERED[found]}. The failure stands."
            )
        return None
    return ExceptedResourceFailure.model_validate(
        {
            "kind": RESOURCES_KIND,
            "assertion": event.assertion.model_dump(mode="json"),
            "resource": resource.model_dump(mode="json"),
            "engine": event.engine,
            "exception_id": found.id,
        }
    )
