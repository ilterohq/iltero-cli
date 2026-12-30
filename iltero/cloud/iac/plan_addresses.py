"""The resource addresses of the plan a pre-deploy job was given, as the keyed digests the server compares."""

from __future__ import annotations

from iltero.assurance.iac.run.apply_job import ApplyJobFiles
from iltero.cloud.digest_rule import KeyedDigests
from iltero.core.exceptions import InvalidInputError


def keyed_addresses_of_rendered_plan(files: ApplyJobFiles, digests: KeyedDigests) -> list[str]:
    """The keyed digests of the resource addresses the rendered plan names, from the plan as the tool wrote it.

    Raise ``InvalidInputError`` when the contract cannot list the plan, including when it names more distinct
    addresses than the contract allows, current and previous together. The message shows the contract's reason, which
    never holds an address.
    """
    plan = files.rendered_plan
    try:
        addresses = digests.plan_addresses(plan.tool, plan.document)
    except ValueError as exc:
        raise InvalidInputError(f"--plan: The CLI cannot list the resources this plan names, because {exc}.") from None
    return addresses
