"""What the tests that reproduce the contract's sample records of tracked runs share: a bundle signed the same way
every time, the key that signs it, the run's terms pinned to it, and the commit and the server's reply the records name.

A record of a run the server opened names the bundle the server served and the key that signed it. The test key is a
development key (its id starts ``dev-``), so no signing keys file of a production server can
list it. Its private scalar is a constant here, and the signature is deterministic (RFC 6979), so the record names
the same digests on every run.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from cryptography.hazmat.primitives.asymmetric import ec
from iltero_schemas.models.common.bundle import BundleDescriptor
from iltero_schemas.trust import SigningKey, read_signing_keys_file
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.run import attribution
from tests.conftest import shipped_file
from tests.signing_keys_helper import trust_keys
from tests.unit.cloud.conftest import DEPLOY_WORKFLOW, STACK_REPOSITORY, allowed_on_main, run_terms
from tests.unit.cloud.signing import MINIMUM_CLI_VERSION, pinned_settings, signed

# The development key the sample records of tracked runs name.
VECTOR_KEY_ID: Final = "dev-signing-key-vectors"
# A fixed private scalar, so the key, and with deterministic signing every signature, is the same on every run. It
# signs nothing but test bundles.
_VECTOR_SCALAR: Final = 0x1C0FFEE5EED0F0BADD00D5EED0FB00D1EC0FFEE5EED0F0BADD00D5EED0FB00D1
VECTOR_KEY: Final = ec.derive_private_key(_VECTOR_SCALAR, ec.SECP256R1())
# The contract's development trust file, which lists the public half of the development key.
_DEVELOPMENT_KEYS: Final = Path(str(VECTORS)) / "signing_keys" / "development.json"
# The commit and the project tree every sample record of a tracked run names.
COMMIT: Final = "c84e7a1" + "0" * 33
TREE: Final = "7e3d5a1" + "0" * 33
# The repository every sample record of a tracked run of an image names. A tracked run of infrastructure names the
# remote every linked test project is cloned from.
IMAGE_REPOSITORY: Final = "acme/app"
# The commit an administrator recorded as the review starting point, three commits before the change's head.
REVIEW_STARTING_POINT: Final = "a1b2c3d" + "0" * 33


def name_the_image_repository(monkeypatch: Any) -> None:
    """Make the record name the repository the sample records of tracked runs of an image name."""
    monkeypatch.setattr(attribution, "origin_repository", lambda repo, *, scratch: IMAGE_REPOSITORY)


def vector_keys() -> Mapping[str, SigningKey]:
    """The trusted set that holds only the development key, as the contract's development trust file lists it."""
    keys = read_signing_keys_file(_DEVELOPMENT_KEYS.read_bytes(), development=True).keys
    return {VECTOR_KEY_ID: keys[VECTOR_KEY_ID]}


def trust_the_vector_keys(monkeypatch: Any) -> None:
    """Make every check trust the development key, as a stage of a sample record did, so each stage names the
    digest of the contract's development trust file."""
    trust_keys(monkeypatch, vector_keys())


def starter_sources(*ids: str) -> list[str]:
    """The shipped starter assertions named by ``ids``, as a server's bundle holds them."""
    return [shipped_file(f"{each}.yaml").read_text(encoding="utf-8") for each in ids]


def vector_bundle(sources: list[str]) -> BundleDescriptor:
    """A bundle of ``sources``, signed by the development key, the same bytes on every run."""
    return signed(sources, MINIMUM_CLI_VERSION, key=VECTOR_KEY, key_id=VECTOR_KEY_ID, deterministic=True)


def tracked_terms(served: BundleDescriptor, commit: str, *, stage: str, production: bool) -> dict[str, Any]:
    """The terms of a stage of a run of a stack, for a job on ``commit``, owing every assertion of ``served``."""
    answer = run_terms(stage=stage)
    answer["ci_identity"] |= {"commit": commit, "job_workflow_commit": commit}
    answer["run_settings"] |= pinned_settings(served, served.assertions)
    answer["run_settings"]["policy"]["is_production"] = production
    answer["run_settings"]["allowed_pipeline_definitions"] = [allowed_on_main(STACK_REPOSITORY, DEPLOY_WORKFLOW)]
    return answer


# The accounts the git host links to the commits and the pull request the sample review counted.
AUTHOR = {"provider": "github", "id": "9100001", "account_kind": "user"}
MERGER = {"provider": "github", "id": "9100002", "account_kind": "user"}


def _writer(role: str, account: dict[str, str]) -> dict[str, Any]:
    """A writer of the commits a review counted, whom the git host linked to ``account``."""
    return {"role": role, "outcome": "named", "account": account}


def commit_review(head: str, repository_id: str) -> dict[str, Any]:
    """A commit review the server decided: every commit the change ships since the review starting point was
    reviewed."""
    return {
        "host_reading_id": "4b1d2c3e-5f60-4718-8a9b-0c1d2e3f4a5b",
        "host_reading_digest": "sha256:" + "6" * 64,
        "decided_at": "2026-09-16T18:29:30Z",
        "repository": {"host": "github", "instance": "github.com", "repository_id": repository_id},
        "head_commit": head,
        "outcome": "reviewed",
        "review_starting_point": {
            "commit": REVIEW_STARTING_POINT,
            "set_by": {"provider": "iltero_user_id", "id": "6d0e9b52-7a41-4c3f-9e85-2b1f0c7a4d93"},
            "set_at": "2026-09-01T08:00:00Z",
            "reason": "Branch protection required reviews from this commit on.",
        },
        "commits_counted": 3,
        "counted_since": {"commit": REVIEW_STARTING_POINT, "earlier_reading": None},
        "written_by": [
            _writer("commit_author", AUTHOR),
            _writer("commit_committer", AUTHOR),
            _writer("merge_commit_author", MERGER),
            _writer("merge_commit_committer", MERGER),
            _writer("pull_request_author", AUTHOR),
        ],
    }


def reviewers_naming_the_approver(actor: dict[str, Any], read_at: str) -> dict[str, Any]:
    """The environment's required reviewers as the server read them when it received an approval. It names the
    approver alone."""
    return {
        "outcome": "reviewers_required",
        "read_at": read_at,
        "reviewers": [{"kind": "account", "account": {"provider": actor["provider"], "id": actor["id"]}}],
        "approvals_required": 1,
        "self_review_allowed": False,
    }


def approval_of(change_digest: str, *, timestamp: str = "2026-09-16T18:40:00Z") -> dict[str, Any]:
    """An independent approval of the change, given in a review in Iltero by someone in the security role, as the
    server serves it. That is what the production approval starter asks of an approval of a change. A CI deployment
    review verifies no role, so it could not give it."""
    actor = {"provider": "iltero_user_id", "id": "3f2a1b4c-5d6e-4f70-8a9b-1c2d3e4f5a6b", "account_kind": "user"}
    return {
        "id": "approval-1",
        "actor": actor,
        "roles": ["security"],
        "status": "approved",
        "subject": {"kind": "change", "digest": change_digest},
        "method": "iltero_review",
        "bound_to": None,
        "independence": "independent",
        "authorship": "not_an_author",
        "policy_version": None,
        "timestamp": timestamp,
        "reviewer_configuration": reviewers_naming_the_approver(actor, timestamp),
    }


def deployment_review_of(run_id: str, *, timestamp: str = "2026-09-21T23:50:00Z") -> dict[str, Any]:
    """An approval of the run that a CI deployment review gave for the job that applies the change, as the server serves
    it. It names that job."""
    actor = {"provider": "github", "id": "4420001", "account_kind": "user"}
    return {
        "id": "approval-2",
        "actor": actor,
        "roles": [],
        "status": "approved",
        "subject": {"kind": "run", "id": run_id},
        "method": "ci_deployment_review",
        "bound_to": {"ci_run_id": "9876543", "ci_run_attempt": 1, "ci_job_id": "28471930012"},
        "independence": "independent",
        "authorship": "not_an_author",
        "policy_version": None,
        "timestamp": timestamp,
        "reviewer_configuration": reviewers_naming_the_approver(actor, timestamp),
    }
