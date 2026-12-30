"""The Kubernetes reader, over real captures from a cluster: what it hides, and the reading the files show."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.models.image.deploy import ImageDriftCheck
from iltero_schemas.redaction.common.apply import REDACTED_KEY

from iltero.assurance.image.deploy.adapters.kubernetes import KubernetesReader
from iltero.assurance.image.deploy.adapters.kubernetes.containers import image_reference, running_digest
from iltero.assurance.image.deploy.workload_files import FILE_NAMES, read_kept
from iltero.assurance.image.deploy.workload_reader import WorkloadFile, WorkloadFiles, WorkloadReading
from iltero.assurance.redaction.policy import policy_from_config
from iltero.core.exceptions import InvalidInputError
from tests.conftest import FIXTURES, KUBERNETES_FIXTURES

READER = KubernetesReader()
# The uid of the capture cluster's kube-system namespace.
CLUSTER_ID = "74f9f5a4-ed3f-45e5-9863-f25648606762"
REPOSITORY = "docker.io/library/nginx"
ROLLED_OUT_DIGEST = "sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10"


def files_of(capture: str) -> WorkloadFiles:
    """The redacted files of one capture, as the post-verify stage reads them."""
    policy = policy_from_config(None)
    folder = KUBERNETES_FIXTURES / capture
    paths = {field: folder / name for field, name in FILE_NAMES.items() if (folder / name).exists()}
    kept = {field: file.read for field, file in read_kept(paths, READER, policy).files.items()}
    return WorkloadFiles(
        kept["workload_before_pods_listing"], kept["workload_after_pods_listing"], kept["pods"], kept.get("pod_owners")
    )


def read(capture: str) -> WorkloadReading:
    return READER.read(files_of(capture), cluster_id=CLUSTER_ID, repository=REPOSITORY)


def as_drift_check(reading: WorkloadReading, *, owners: bool) -> ImageDriftCheck:
    """The reading in the contract's shape, with the parts the stage adds."""
    return ImageDriftCheck.model_validate(
        {
            **reading.__dict__,
            "run_id": "7a2d3c4b-5e6f-5071-8b9c-1d2e3f4a5b6c",
            "change_digest": "sha256:" + "a" * 64,
            "workload_before_pods_listing_evidence_ref": "post_verify/workload-before-pods-listing.json",
            "workload_after_pods_listing_evidence_ref": "post_verify/workload-after-pods-listing.json",
            "pods_evidence_ref": "post_verify/pods.json",
            "pod_owners_evidence_ref": "post_verify/pod-owners.json" if owners else None,
        }
    )


def _groups(reading: WorkloadReading) -> list[tuple[str, str, bool, Any, str, int]]:
    return [
        (entry["name"], entry["role"], entry["compared"], entry["digest"], entry["pod_state"], len(entry["pods"]))
        for entry in reading.containers_read
    ]


@pytest.mark.parametrize(
    ("capture", "kind", "owners"),
    [
        ("deployment-rolled-out", "deployment", True),
        ("deployment-paused", "deployment", True),
        ("deployment-rolling", "deployment", True),
        ("stateful-set-rolled-out", "stateful_set", False),
        ("daemon-set-rolled-out", "daemon_set", False),
    ],
)
def test_each_capture_reads_as_one_reading_the_contract_accepts(capture: str, kind: str, owners: bool) -> None:
    reading = read(capture)
    assert (reading.workload["kind"], reading.workload["cluster_id"]) == (kind, CLUSTER_ID)
    check = as_drift_check(reading, owners=owners)
    assert check.rollout.kind == kind


def test_a_rolled_out_deployment_lists_its_pods_and_every_container_role() -> None:
    reading = read("deployment-rolled-out")
    assert reading.rollout["complete"] is True and reading.rollout["expected_live_pods"] == 2
    assert reading.live_pods_read == 2
    roles = {(container["name"], container["role"], container["compared"]) for container in reading.template_containers}
    assert roles == {("api", "app", True), ("log-shipper", "sidecar", False), ("migrate", "init", False)}
    (api,) = [entry for entry in reading.containers_read if entry["name"] == "api"]
    assert (api["digest"], api["pod_state"], len(api["pods"])) == (ROLLED_OUT_DIGEST, "live", 2)
    assert api["revision"] is not None


def test_a_paused_rollout_is_not_finished_and_its_pods_run_the_old_image() -> None:
    reading = read("deployment-paused")
    assert reading.rollout["complete"] is False and reading.rollout["paused"] is True
    (api,) = [entry for entry in reading.containers_read if entry["name"] == "api"]
    template = next(container for container in reading.template_containers if container["name"] == "api")
    assert api["digest"] == ROLLED_OUT_DIGEST and ROLLED_OUT_DIGEST not in template["image_reference"]


def test_a_pod_whose_image_is_not_pulled_yet_runs_an_unknown_digest() -> None:
    reading = read("deployment-rolling")
    assert reading.live_pods_read == 3 and reading.rollout["complete"] is False
    unknown = [group for group in _groups(reading) if not isinstance(group[3], str)]
    assert ("api", "app", True, {"__unknown": True, "reason": "not_reported_by_tool"}, "live", 1) in unknown


def test_only_the_pods_the_workload_controls_are_listed() -> None:
    files = files_of("deployment-rolled-out")
    pods = copy.deepcopy(files.pods.tree)
    stranger = copy.deepcopy(pods["items"][0])
    stranger["metadata"]["name"] = "stranger"
    stranger["metadata"]["ownerReferences"][0]["uid"] = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
    pods["items"].append(stranger)
    reading = READER.read(
        WorkloadFiles(
            files.workload_before_pods_listing,
            files.workload_after_pods_listing,
            WorkloadFile(files.pods.path, pods),
            files.pod_owners,
        ),
        cluster_id=CLUSTER_ID,
        repository=REPOSITORY,
    )
    assert "stranger" not in {name for entry in reading.containers_read for name in entry["pods"]}


def test_only_the_fields_the_reading_uses_are_kept() -> None:
    files = files_of("deployment-rolled-out")
    workload = files.workload_after_pods_listing.tree
    assert workload["metadata"]["annotations"][REDACTED_KEY] is True
    assert workload["metadata"]["managedFields"][REDACTED_KEY] is True
    (container,) = workload["spec"]["template"]["spec"]["containers"]
    assert container["env"][REDACTED_KEY] is True and container["name"] == "api"
    pod = files.pods.tree["items"][0]
    assert pod["spec"]["containers"][0]["env"][REDACTED_KEY] is True
    assert pod["spec"]["initContainers"][1]["command"][REDACTED_KEY] is True
    assert pod["status"]["conditions"][REDACTED_KEY] is True
    assert isinstance(pod["status"]["containerStatuses"][0]["imageID"], str)


def test_a_copy_of_an_environment_value_is_hidden_in_every_file(tmp_path: Path) -> None:
    folder = KUBERNETES_FIXTURES / "stateful-set-rolled-out"
    secret = "not-a-real-but-long-value"
    workload = json.loads((folder / "workload-before-pods-listing.json").read_bytes())
    workload["spec"]["template"]["spec"]["containers"][0]["env"] = [{"name": "TOKEN", "value": secret}]
    pods = json.loads((folder / "pods.json").read_bytes())
    pods["items"][0]["metadata"]["labels"]["copied"] = secret
    (tmp_path / "workload.json").write_text(json.dumps(workload))
    (tmp_path / "pods.json").write_text(json.dumps(pods))
    paths = {"workload_before_pods_listing": tmp_path / "workload.json", "pods": tmp_path / "pods.json"}
    kept = read_kept(paths, READER, policy_from_config(None)).files
    assert kept["pods"].tree["items"][0]["metadata"]["labels"]["copied"][REDACTED_KEY] is True


def test_one_page_of_a_longer_pod_list_is_refused() -> None:
    files = files_of("stateful-set-rolled-out")
    paged = {**files.pods.tree, "metadata": {"resourceVersion": "1", "continue": "next-page"}}
    listed = WorkloadFiles(
        files.workload_before_pods_listing,
        files.workload_after_pods_listing,
        WorkloadFile(Path("pods.json"), paged),
        None,
    )
    with pytest.raises(InvalidInputError, match="one page of a longer list"):
        READER.read(listed, cluster_id=CLUSTER_ID, repository=REPOSITORY)


def test_a_pod_whose_controller_has_the_workload_s_uid_but_another_name_is_not_listed() -> None:
    files = files_of("stateful-set-rolled-out")
    pods = copy.deepcopy(files.pods.tree)
    pods["items"][0]["metadata"]["ownerReferences"][0]["name"] = "another"
    renamed = WorkloadFiles(
        files.workload_before_pods_listing, files.workload_after_pods_listing, WorkloadFile(Path("p.json"), pods), None
    )
    assert READER.read(renamed, cluster_id=CLUSTER_ID, repository=REPOSITORY).containers_read == []


def test_a_workload_that_changed_while_its_pods_were_listed_is_refused() -> None:
    files = files_of("deployment-rolled-out")
    after = copy.deepcopy(files.workload_after_pods_listing.tree)
    after["metadata"]["resourceVersion"] = "999999"
    changed = WorkloadFiles(
        files.workload_before_pods_listing, WorkloadFile(Path("after.json"), after), files.pods, files.pod_owners
    )
    with pytest.raises(InvalidInputError, match="changed while its pods were listed"):
        READER.read(changed, cluster_id=CLUSTER_ID, repository=REPOSITORY)


def test_two_reads_of_different_workloads_are_refused() -> None:
    files = files_of("deployment-rolled-out")
    other = files_of("stateful-set-rolled-out").workload_after_pods_listing
    mixed = WorkloadFiles(files.workload_before_pods_listing, other, files.pods, files.pod_owners)
    with pytest.raises(InvalidInputError, match="is a different workload"):
        READER.read(mixed, cluster_id=CLUSTER_ID, repository=REPOSITORY)


def test_a_pod_list_that_kubectl_made_is_refused_because_it_names_no_version() -> None:
    files = files_of("stateful-set-rolled-out")
    built = {**files.pods.tree, "kind": "List", "metadata": {"resourceVersion": ""}}
    listed = WorkloadFiles(
        files.workload_before_pods_listing,
        files.workload_after_pods_listing,
        WorkloadFile(Path("pods.json"), built),
        None,
    )
    with pytest.raises(InvalidInputError, match="kubectl get --raw"):
        READER.read(listed, cluster_id=CLUSTER_ID, repository=REPOSITORY)


def test_a_deployment_read_without_its_replica_sets_is_refused() -> None:
    files = files_of("deployment-rolled-out")
    without = WorkloadFiles(files.workload_before_pods_listing, files.workload_after_pods_listing, files.pods, None)
    with pytest.raises(InvalidInputError, match="ReplicaSets"):
        READER.read(without, cluster_id=CLUSTER_ID, repository=REPOSITORY)


def test_only_a_deployment_needs_the_owners_of_its_pods() -> None:
    assert READER.needs_pod_owners(files_of("deployment-rolled-out").workload_before_pods_listing)
    assert not READER.needs_pod_owners(files_of("stateful-set-rolled-out").workload_before_pods_listing)


def test_an_object_of_another_kind_is_refused() -> None:
    pods = files_of("stateful-set-rolled-out").pods
    with pytest.raises(InvalidInputError, match="not one of these kinds of apps/v1: Deployment"):
        READER.needs_pod_owners(pods)


def test_a_field_the_reading_needs_that_redaction_hid_is_refused() -> None:
    files = files_of("stateful-set-rolled-out")
    hidden = copy.deepcopy(files.workload_after_pods_listing.tree)
    hidden["spec"]["template"]["spec"]["containers"][0]["image"] = {REDACTED_KEY: True, "reason": "value_shape"}
    refused = WorkloadFiles(
        files.workload_before_pods_listing, WorkloadFile(Path("after.json"), hidden), files.pods, None
    )
    with pytest.raises(InvalidInputError, match="Allow its path in the redaction policy"):
        READER.read(refused, cluster_id=CLUSTER_ID, repository=REPOSITORY)


@pytest.mark.parametrize(
    ("given", "spelled"),
    [
        ("nginx:1.27", "docker.io/library/nginx:1.27"),
        ("acme/api@sha256:" + "b" * 64, "docker.io/acme/api@sha256:" + "b" * 64),
        ("ghcr.io/acme/api:1.0", "ghcr.io/acme/api:1.0"),
    ],
)
def test_an_image_reference_is_written_with_its_repository_in_its_one_spelling(given: str, spelled: str) -> None:
    assert image_reference(given, Path("pods.json")) == spelled


@pytest.mark.parametrize("image_id", ["", None, "sha256:" + "c" * 64, "docker.io/library/nginx@sha256:short"])
def test_a_status_that_names_no_registry_digest_names_no_image(image_id: str | None) -> None:
    assert running_digest(image_id) is None


def test_the_fixtures_are_the_captures_listed_in_the_manifest() -> None:
    manifest = json.loads((FIXTURES / "MANIFEST.json").read_text(encoding="utf-8"))["files"]
    captured = {path.relative_to(FIXTURES).as_posix() for path in KUBERNETES_FIXTURES.rglob("*.json")}
    assert captured <= set(manifest)


def _with_pods(capture: str, edit: Any) -> WorkloadReading:
    """The reading of ``capture`` after ``edit`` changed its pod list."""
    files = files_of(capture)
    pods = copy.deepcopy(files.pods.tree)
    edit(pods["items"])
    edited = WorkloadFiles(
        files.workload_before_pods_listing,
        files.workload_after_pods_listing,
        WorkloadFile(files.pods.path, pods),
        files.pod_owners,
    )
    return READER.read(edited, cluster_id=CLUSTER_ID, repository=REPOSITORY)


def test_a_pod_being_deleted_is_terminating_and_one_that_stopped_is_finished() -> None:
    def edit(items: list[dict[str, Any]]) -> None:
        items[0]["metadata"]["deletionTimestamp"] = "2026-11-05T03:00:00Z"
        items[1]["status"]["phase"] = "Succeeded"

    reading = _with_pods("deployment-rolled-out", edit)
    states = {entry["pod_state"] for entry in reading.containers_read if entry["name"] == "api"}
    assert states == {"terminating", "finished"} and reading.live_pods_read == 0


def test_a_debugging_container_added_to_a_pod_is_an_ephemeral_container() -> None:
    def edit(items: list[dict[str, Any]]) -> None:
        items[0]["spec"]["ephemeralContainers"] = [{"name": "debug", "image": "busybox:1.37"}]

    reading = _with_pods("stateful-set-rolled-out", edit)
    (debug,) = [entry for entry in reading.containers_read if entry["name"] == "debug"]
    assert (debug["role"], debug["compared"], debug["image_reference"]) == (
        "ephemeral",
        False,
        "docker.io/library/busybox:1.37",
    )


def test_pods_that_share_every_field_share_one_entry() -> None:
    reading = read("deployment-rolled-out")
    (api,) = [entry for entry in reading.containers_read if entry["name"] == "api"]
    assert len(api["pods"]) == 2 and api["pods"] == sorted(api["pods"])
