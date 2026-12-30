"""What ``record verify`` checks of an image deployment's record against the files the record keeps.

The record says what the reading of the workload found: the workload, the
state of its rollout, and what every container of its pods ran. The record
keeps the files the reading was taken from, as redacted. Anyone who edits the
record could change the reading and repair every digest in it, so the CLI
reads the kept files again and compares.
"""

from __future__ import annotations

from pathlib import Path
from typing import Final

from iltero_schemas.change_types import ImageDeploy
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, StageRecord

from iltero.assurance.adapters._io import parse_json
from iltero.assurance.car.change import not_shown
from iltero.assurance.car.clock import clock_words
from iltero.assurance.car.loaded_record import Problem, Record
from iltero.assurance.car.record_package import read_member
from iltero.assurance.car.report.words import verdict_words
from iltero.assurance.image.deploy.workload_reader import WorkloadFile, WorkloadFiles
from iltero.assurance.image.deploy.workload_readers import WORKLOAD_READERS
from iltero.assurance.run.explain import plural
from iltero.core.exceptions import IlteroError

_OTHER_READING: Final = Problem("change.drift_check", "is not the reading the kept files show")
# The parts of the reading the kept files show, as the record writes them.
_READ_PARTS: Final = (
    "workload",
    "rollout",
    "template_containers",
    "containers_read",
    "live_pods_read",
    "pods_resource_version",
)


def _kept(record: Record, ref_id: str | None) -> WorkloadFile | None:
    """A kept file, by its name in the register, as the reading read it; ``None`` when it cannot be read here.

    A file the record cites and that cannot be read is reported where every cited file is checked.
    """
    ref = next((ref for ref in record.car.evidence_refs if ref.ref_id == ref_id), None)
    if ref is None:
        return None
    try:
        data = read_member(record.root, ref.path)
        return WorkloadFile(Path(ref.path), parse_json(data, ref.path, markers_allowed=True))
    except IlteroError:
        return None


def image_deploy_problems(record: Record) -> list[Problem]:
    """What the record says the workload ran that the files it keeps do not show. Empty for any other record."""
    deploy = record.car.change
    if not isinstance(deploy, ImageDeploy) or deploy.drift_check is None:
        return []
    check = deploy.drift_check
    reader = WORKLOAD_READERS.get(check.workload.platform)
    before = _kept(record, check.workload_before_pods_listing_evidence_ref)
    after = _kept(record, check.workload_after_pods_listing_evidence_ref)
    pods = _kept(record, check.pods_evidence_ref)
    owners = _kept(record, check.pod_owners_evidence_ref)
    if reader is None or before is None or after is None or pods is None:
        return []
    if check.pod_owners_evidence_ref is not None and owners is None:
        return []
    try:
        reading = reader.read(
            WorkloadFiles(before, after, pods, owners),
            cluster_id=check.workload.cluster_id,
            repository=deploy.image.repository,
        )
    except IlteroError:
        return [_OTHER_READING]
    recorded = check.model_dump(mode="json", by_alias=True)
    found = {
        "workload": reading.workload,
        "rollout": reading.rollout,
        "template_containers": reading.template_containers,
        "containers_read": reading.containers_read,
        "live_pods_read": reading.live_pods_read,
        "pods_resource_version": reading.pods_resource_version,
    }
    return [] if all(recorded[part] == found[part] for part in _READ_PARTS) else [_OTHER_READING]


def image_deployment_line(car: CAR) -> str:
    """What the record says was checked and deployed, and the build the server accepted, if any. Whether the
    deployment was approved is the authorization line's to say."""
    deploy = car.change
    if not isinstance(deploy, ImageDeploy):
        return not_shown("an image deployment", deploy.activity)
    pre_deploy = car.stages.get(Stage.PRE_DEPLOY)
    verdict = "not recorded" if pre_deploy is None else verdict_words(pre_deploy.verdict)
    checked = (
        f"{deploy.image.repository}@{deploy.image.digest} checked at pre-deploy for environment "
        f"{car.subject.environment_name} (verdict {verdict})"
    )
    build = "no build accepted by a server" if deploy.build is None else f"the build of run {deploy.build.run_id}"
    post_deploy = car.stages.get(Stage.POST_DEPLOY)
    if deploy.deployment is None or post_deploy is None:
        return f"{checked}; {build}; NO DEPLOYMENT — the post-deploy stage has not reported"
    return (
        f"{checked}; {build}; by {_when(post_deploy)}, when the post-deploy stage ran, the pipeline reported "
        f"it deployed {deploy.deployment.repository}@{deploy.deployment.digest}. Nothing verified the deployment"
    )


def _when(stage: StageRecord) -> str:
    """When ``stage`` ran, and by which clock: the record does not show when the pipeline acted."""
    return f"{stage.observed_at} ({clock_words(stage.reference_time)})"


def image_reading_line(car: CAR) -> str:
    """What the reading of the workload found, as the pipeline gave it."""
    deploy = car.change
    if not isinstance(deploy, ImageDeploy):
        return not_shown("an image deployment", deploy.activity)
    check = deploy.drift_check
    post_verify = car.stages.get(Stage.POST_VERIFY)
    if check is None or post_verify is None:
        return "NOT READ BACK — the post-verify stage has not reported"
    workload = check.workload
    rollout = "finished" if check.rollout.complete else "NOT FINISHED"
    return (
        f"{workload.kind} {workload.namespace}/{workload.name} on cluster {workload.cluster_id}, as the pipeline named "
        f"them. The rollout was {rollout}, with {plural(check.live_pods_read, 'live pod', 'live pods')} read of "
        f"{check.rollout.expected_live_pods} expected. The CLI was given the files by {_when(post_verify)}, "
        "when the post-verify stage ran. The record does not show when the pipeline read the cluster"
    )
