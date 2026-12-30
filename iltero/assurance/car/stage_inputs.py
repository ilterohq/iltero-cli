"""Each evaluation input carries what the record says the stage was about.

A record keeps every evaluation input, and replay evaluates each one again. A
verdict that replays the same only shows that it follows from its input. So
replay also compares the parts of each input that the record holds with the
record: the change, the deployment the pipeline reported, the reading of what
the deployment left, a build's test and scan reports, and the approvals and
commit review a pre-deploy stage's checks read. Otherwise an input about
another image, another deployment, another reading, other reports or other
server-held parts would replay as reproduced.

Replay also checks each input whole against the contract, as the CLI did when
it wrote the input. Some rules span several parts. For example, a commit review
must be about the input's source commit or the accepted build. An input that
breaks such a rule is a difference, even when each part on its own looks
right. An input written for another evaluation than the one that cites it is
refused before, when the record is verified (``kept_inputs.py``). A verdict a scanner's result stands behind
cites the scanner's report, not an evaluation input, so this check skips it.
The contract refuses such a verdict unless its stage kept that report.

Each activity names the parts its stages' inputs carry. A record of an
activity this build does not know is a difference.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from types import MappingProxyType
from typing import Any, Final, TypeAlias

from iltero_schemas.canonical import digest_of
from iltero_schemas.change_types import (
    EXTERNAL_IMAGE_SCAN,
    IAC_CHANGE,
    IAC_RUNTIME_CHECK,
    IMAGE_BUILD,
    IMAGE_DEPLOY,
    ExternalImageScan,
    ImageBuild,
    ImageDeploy,
)
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, StageRecord
from iltero_schemas.models.common.context import AssuranceContext
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.iac.postponed_checks import settles_a_postponed_check
from iltero_schemas.models.image.naming import ImageArtifact
from iltero_schemas.profiles import reads_part
from pydantic import BaseModel, ValidationError

from iltero.assurance.car.change import iac_change
from iltero.assurance.car.difference import Difference
from iltero.assurance.car.kept_files import decided_by_scanner
from iltero.assurance.car.loaded_record import Record
from iltero.assurance.car.scope import NOT_RETAINED, cited_inputs
from iltero.assurance.context.not_reported import NOT_REPORTED
from iltero.assurance.context.subjects import recorded_name
from iltero.assurance.image.deploy.context import image_change
from iltero.assurance.run.explain import change_words, stage_word
from iltero.core.exceptions import InvalidInputError, contract_problems

# Where a part sits in an input, key by key, and the value the record says it holds there.
# ``None`` says the record holds no such part, though the stage's input must carry one.
Parts: TypeAlias = dict[tuple[str, ...], Any]


def _dump(part: BaseModel | None) -> Any:
    return None if part is None else part.model_dump(mode="json", by_alias=True)


def _settling_parts(record: Record) -> Parts:
    """The input of a post-verify check that settles a postponed plan check carries the deployment and the plan."""
    change = iac_change(record.car)
    return {("deployment",): _dump(change.deployment), ("plan", "digest"): change.plan.digest}


def _iac_parts(record: Record, stage: Stage) -> Parts:
    """An IaC change's inputs after the plan carry the deployment, and each is cut from the checked plan."""
    change = iac_change(record.car)
    if stage is Stage.POST_DEPLOY:
        return {("deployment",): _dump(change.deployment), ("plan", "digest"): change.plan.digest}
    if stage is Stage.POST_VERIFY:
        return {("deployment",): _dump(change.deployment), ("drift_check",): _dump(change.drift_check)}
    return {}


def _runtime_parts(record: Record, stage: Stage) -> Parts:
    """No evaluation of a runtime check reads an evaluation input, so none has a part to compare."""
    return {}


def _image_deploy_parts(record: Record, stage: Stage) -> Parts:
    """An image deployment's inputs carry the change, then the deployment, then the reading of the workload."""
    change = record.car.change
    if not isinstance(change, ImageDeploy):
        raise InvalidInputError(f"the record is of the {change.activity} activity, not of an image deployment")
    # The change as the CLI writes it into an input.
    written = image_change(
        change.digest,
        change.image.repository,
        change.image.digest,
        change.build,
        opened_by_server=record.car.run.opened_by == "server",
    )
    parts: Parts = {("change",): written}
    if stage in (Stage.POST_DEPLOY, Stage.POST_VERIFY):
        parts[("deployment",)] = _dump(change.deployment)
    if stage is Stage.POST_VERIFY:
        parts[("drift_check",)] = _dump(change.drift_check)
    return parts


def _image_build_parts(record: Record, stage: Stage) -> Parts:
    """An image build's input carries the image the build pushed, with its platform images and its commit, and the
    test reports and vulnerability findings of the redacted parts the record keeps, which every input was cut from."""
    car = record.car
    change = car.change
    if not isinstance(change, ImageBuild):
        raise InvalidInputError(f"the record is of the {change.activity} activity, not of an image build")
    artifact = ImageArtifact(
        repository=change.image.repository,
        digest=change.image.digest,
        platform_digests=change.platform_digests,
        # A build of a local folder names no commit; the input says so as the writer does.
        build_commit=NOT_REPORTED if change.build_commit is None else change.build_commit.commit,
    )
    observed = car.stages[stage].redaction.input.digest
    kept = cited_inputs(record, {observed}).get(observed)
    parts: Parts = {("artifact",): artifact.model_dump(mode="json")}
    for name in ("tests", "vulnerability_findings"):
        # A kept file that is missing, or is not the parts the record names, gives no part to compare against.
        parts[(name,)] = kept.get(name) if isinstance(kept, dict) else None
    return parts


def _external_image_scan_parts(record: Record, stage: Stage) -> Parts:
    """An external image scan's input carries the image the run scanned, with its platform images and no commit, and
    the vulnerability findings of the redacted parts the record keeps. A scan has no test report."""
    car = record.car
    change = car.change
    if not isinstance(change, ExternalImageScan):
        raise InvalidInputError(f"the record is of the {change.activity} activity, not of an external image scan")
    artifact = ImageArtifact(
        repository=change.image.repository,
        digest=change.image.digest,
        platform_digests=change.platform_digests,
        # Nobody reports the commit of an image another party built.
        build_commit=NOT_REPORTED,
    )
    observed = car.stages[stage].redaction.input.digest
    kept = cited_inputs(record, {observed}).get(observed)
    return {
        ("artifact",): artifact.model_dump(mode="json"),
        ("vulnerability_findings",): kept.get("vulnerability_findings") if isinstance(kept, dict) else None,
    }


_PARTS_OF: Final[Mapping[str, Callable[[Record, Stage], Parts]]] = MappingProxyType(
    {
        IAC_CHANGE.name: _iac_parts,
        IAC_RUNTIME_CHECK.name: _runtime_parts,
        IMAGE_BUILD.name: _image_build_parts,
        IMAGE_DEPLOY.name: _image_deploy_parts,
        EXTERNAL_IMAGE_SCAN.name: _external_image_scan_parts,
    }
)


def _at(document: Any, keys: tuple[str, ...]) -> Any:
    for key in keys:
        document = document.get(key) if isinstance(document, dict) else None
    return document


def _mismatches(document: Any, parts: Parts) -> list[tuple[str, Any, str]]:
    """Each part one input does not carry as the record holds it: the part, the record's digest of it, and what the
    input holds instead. An input the record does not keep is one mismatch, whatever its parts."""
    if parts and not isinstance(document, dict):
        return [("input", None, NOT_RETAINED)]
    found: list[tuple[str, Any, str]] = []
    for keys, recorded in parts.items():
        field = ".".join(keys)
        held = _at(document, keys)
        if recorded is None:
            found.append((field, None, f"no {field} in the record to compare with"))
        elif held is None:
            found.append((field, digest_of(recorded), f"no {field} in the input"))
        elif held != recorded:
            found.append((field, digest_of(recorded), digest_of(held)))
    return found


def _dump_listed(part: Sequence[BaseModel] | BaseModel | None) -> Any:
    """A list of the reply's items, or the unknown marker in its place, as an input holds it."""
    return _dump(part) if part is None or isinstance(part, BaseModel) else [_dump(item) for item in part]


# The parts of the server's reply a stage record keeps of what its checks read, by the input part they come from,
# as an input holds them.
_REPLY_KEPT: Final[Mapping[str, Callable[[StageRecord], Any]]] = MappingProxyType(
    {
        "approvals": lambda stage: _dump_listed(stage.approvals),
        "commit_review": lambda stage: _dump(stage.commit_review),
        "apply_job_details": lambda stage: _dump(stage.apply_job_details),
    }
)


def contract_check(document: Any) -> AssuranceContext | str:
    """One kept input as the contract reads it, or why the contract refuses it.

    The check is the one the CLI ran when it wrote the input, rules that span several parts included.
    """
    try:
        return AssuranceContext.model_validate(document)
    except ValidationError as exc:
        return f"an input the contract does not allow: {contract_problems(exc)}"


def input_refusal(checked: AssuranceContext | str, activity: str, stage: Stage) -> str | None:
    """Why one checked input is not an input of ``stage`` of ``activity``, or ``None`` when it is.

    An input names the activity and the stage it was written for. They must be those of the evaluation that cites it.
    """
    if isinstance(checked, str):
        return checked
    written_for = (checked.evaluation.activity, checked.evaluation.stage)
    if written_for != (activity, stage):
        return f"an input of the {stage_word(written_for[1].value)} stage of {change_words(written_for[0])}"
    return None


def _reply_mismatches(document: Any, stage: StageRecord, parts: tuple[str, ...]) -> list[tuple[str, Any, str]]:
    """Each of the reply's ``parts`` that one input the contract allows does not carry as the stage record keeps it.

    The record keeps the approvals, the commit review and, for an infrastructure change, the details of the job that
    applies the change, that its checks read. An input that read other parts is a mismatch.
    """
    # An input the record does not keep is a mismatch of the stage's other parts, or replay cannot evaluate it.
    if not parts or not isinstance(document, dict):
        return []
    found: list[tuple[str, Any, str]] = []
    for part in parts:
        kept = _REPLY_KEPT[part](stage)
        held = document.get(part)
        if held != kept:
            found.append((part, digest_of(kept), digest_of(held)))
    return found


def _input_digest(event: AssuranceEvent) -> str:
    """The digest of the input an evaluation cites, or an empty string when it cites none."""
    return event.provenance.input_digest or ""


def stage_inputs(record: Record) -> list[Difference]:
    """Every difference between what an evaluation input carries and what the record says the stage was about."""
    car = record.car
    parts_of = _PARTS_OF.get(car.change.activity)
    if parts_of is None:
        # This build cannot say what the inputs of this activity carry, so it does not take them as the record's.
        return [
            Difference(
                "record", "change", None, "activity", car.change.activity, "not known to this version of the CLI"
            )
        ]
    # A verdict a scanner's results stand behind cites the scanner's report, not an evaluation input.
    events = [event for event in car.events_if_listed if not decided_by_scanner(event)]
    inputs = cited_inputs(record, {_input_digest(event) for event in events})
    parts = {stage: parts_of(record, stage) for stage in car.stages}
    activity = car.change.activity
    kept = {stage: tuple(part for part in _REPLY_KEPT if reads_part(activity, stage, part)) for stage in car.stages}
    # Each evaluation input is checked once, however many evaluations cite it.
    checked = {digest: contract_check(document) for digest, document in inputs.items()}
    differences: list[Difference] = []
    # Only an IaC record settles a postponed check, so the IaC parts are read only when one does.
    settling = _settling_parts(record) if any(map(settles_a_postponed_check, events)) else {}
    for event in events:
        digest = _input_digest(event)
        document = inputs.get(digest)
        stage = event.evaluation.stage
        found = _mismatches(document, settling if settles_a_postponed_check(event) else parts[stage])
        reason = None if digest not in checked else input_refusal(checked[digest], activity, stage)
        if reason is not None and ("input", None, NOT_RETAINED) not in found:
            found.append(("input", digest, reason))
        if reason is None:
            # The reply's parts are read only from an input of this stage that the contract allows, as the stage read
            # them.
            found.extend(_reply_mismatches(document, car.stages[stage], kept[stage]))
        differences.extend(
            Difference(stage.value, event.assertion.id, recorded_name(event.subject), field, recorded, held)
            for field, recorded, held in found
        )
    differences.extend(_settled_values_differences(car, events, inputs))
    return differences


def _settled_values_differences(car: CAR, events: list[AssuranceEvent], inputs: dict[str, Any]) -> list[Difference]:
    """The values the settling inputs read are the values the stage's report says it redacted.

    The report names the digest of the redacted values after the apply, by resource address. The inputs of the
    checks post-verify settled must put those same values back together.
    """
    stage = car.stages.get(Stage.POST_VERIFY)
    if stage is None or stage.resource_redaction is None:
        return []
    read: dict[str, Any] = {}
    differences: list[Difference] = []
    for event in events:
        document = inputs.get(_input_digest(event))
        name = recorded_name(event.subject)
        if not settles_a_postponed_check(event) or not isinstance(document, dict) or name is None:
            continue
        resource = document.get("resource")
        after = resource.get("after") if isinstance(resource, dict) else None
        # Every settling input about one resource read the same values, so none can differ from the rest unseen.
        if name in read and read[name] != after:
            differences.append(
                Difference(
                    Stage.POST_VERIFY.value,
                    event.assertion.id,
                    name,
                    "resource.after",
                    digest_of(read[name]),
                    digest_of(after),
                )
            )
        read.setdefault(name, after)
    if differences:
        return differences
    held = digest_of(read)
    recorded = stage.resource_redaction.input.digest
    if held == recorded:
        return []
    where = f"stages.{Stage.POST_VERIFY.value}.resource_redaction"
    return [Difference(Stage.POST_VERIFY.value, where, None, "input", recorded, held)]
