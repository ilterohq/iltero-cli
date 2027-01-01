"""The bundle the evaluator takes its modules from: built here from compiled assertions, or the one a server served.

Every compiled module and a synthesized ``.manifest`` that scopes the bundle
to exactly those assertions are written to a fresh directory, then packed by
the evaluator's own ``build`` command under the capabilities allowlist. That
is the compile-time check that no module calls a function outside it. The
packed file is what the evaluator later takes each module from, and its digest
is the bundle's digest. The pack is reproducible: the same modules give the
same bytes, because the entries carry no timestamps and are named after a
fixed directory name, never after where the build ran.

In a run a server opened, the evaluator takes its modules from the bundle the
server signed, byte for byte as served. Its files were checked against what
this CLI compiles from the same sources before it gets here. The evaluator
applies the same capabilities allowlist when it evaluates either kind.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from iltero_schemas.canonical import DIGEST_PREFIX
from iltero_schemas.compiler import RegoModule
from iltero_schemas.models.common.bundle import MAX_BUNDLE_ASSERTIONS
from iltero_schemas.opa import CAPABILITIES_DIGEST

from iltero.assurance.bundle.manifest import synthesize
from iltero.assurance.evaluation.capabilities import write_capabilities
from iltero.assurance.evaluation.compile import CompiledSet
from iltero.assurance.evaluation.opa_binary import OpaBinary
from iltero.core.exceptions import EvaluatorError, IntegrityError, InvalidInputError, RecordNotSavedError
from iltero.core.fs import atomic_write_private, secure_mkdir, sha256_of
from iltero.core.subprocess import minimal_env, run, sanitize_tool_output

# Names inside the working directory the build uses.
BUNDLE_DIR = "bundle"
TARBALL = "bundle.tar.gz"
MANIFEST_FILE = ".manifest"
# The build reads a handful of small modules; well beyond what it needs.
BUILD_TIMEOUT_SECONDS = 60.0
BUILD_OUTPUT_CAP = 1024 * 1024
BUILD_STDERR_CAP = 64 * 1024
BundleKind = Literal["local_bundle", "server"]
# What a record calls a bundle built here, and one a server served.
LOCAL_KIND: BundleKind = "local_bundle"
SERVED_KIND: BundleKind = "server"
# The name a served bundle is written under in the scratch directory, for the evaluator to take its modules from.
SERVED_TARBALL = "served-bundle.tar.gz"


@dataclass(frozen=True)
class EvaluatorBundle:
    """The packed file the evaluator takes each module from, its digests, and whether it was built here or served.

    Only a served bundle has a content digest, a signing key and the digest of the signing keys file
    its signature was checked against. A bundle built here has none of them.
    """

    tarball: Path
    tarball_digest: str
    capabilities_digest: str
    kind: BundleKind
    content_digest: str | None
    key_id: str | None
    signing_keys_file_digest: str | None

    def reference(self) -> dict[str, Any]:
        """How an event and a stage name this bundle."""
        return {
            "kind": self.kind,
            "tarball_digest": self.tarball_digest,
            "content_digest": self.content_digest,
            "key_id": self.key_id,
        }

    def stage_block(self) -> dict[str, Any]:
        """The ``bundle`` part of a stage's record.

        It holds the reference, the digest of the list of evaluator functions the bundle may use, and the digest of the
        signing keys file its signature was checked against. A bundle built here has no signing keys file.
        """
        return {
            **self.reference(),
            "capabilities_digest": self.capabilities_digest,
            "signing_keys_file_digest": self.signing_keys_file_digest,
        }


@dataclass(frozen=True)
class ServedBundleIdentity:
    """How the server's descriptor names a served bundle: its two digests, the key that signed it, and the digest of
    the signing keys file that lists the key."""

    tarball_digest: str
    content_digest: str
    key_id: str
    signing_keys_file_digest: str


def served_stage_block(identity: ServedBundleIdentity) -> dict[str, Any]:
    """The ``bundle`` part of a stage's record for a served bundle that no evaluator runs at the stage.

    It is the block ``EvaluatorBundle.stage_block`` gives for the same served bundle.
    """
    return {
        "kind": SERVED_KIND,
        "tarball_digest": identity.tarball_digest,
        "content_digest": identity.content_digest,
        "key_id": identity.key_id,
        "capabilities_digest": CAPABILITIES_DIGEST,
        "signing_keys_file_digest": identity.signing_keys_file_digest,
    }


def served_bundle(data: bytes, identity: ServedBundleIdentity, *, work_dir: Path, base: Path) -> EvaluatorBundle:
    """Write the served bundle where the evaluator takes its modules from.

    Its bytes must have exactly the tarball digest.
    """
    if DIGEST_PREFIX + hashlib.sha256(data).hexdigest() != identity.tarball_digest:
        raise IntegrityError("The bundle the server sent does not have the digest that the run settings name.")
    secure_mkdir(work_dir, base=base)
    tarball = work_dir / SERVED_TARBALL
    atomic_write_private(tarball, data, durable=False)
    return EvaluatorBundle(
        tarball,
        identity.tarball_digest,
        CAPABILITIES_DIGEST,
        SERVED_KIND,
        identity.content_digest,
        identity.key_id,
        identity.signing_keys_file_digest,
    )


def build_local_bundle(compiled: CompiledSet, binary: OpaBinary, *, work_dir: Path, base: Path) -> EvaluatorBundle:
    """Pack the modules of ``compiled``; see :func:`build_bundle_of`."""
    return build_bundle_of([item.module for item in compiled.assertions], binary, work_dir=work_dir, base=base)


def build_bundle_of(modules: Sequence[RegoModule], binary: OpaBinary, *, work_dir: Path, base: Path) -> EvaluatorBundle:
    """Write ``modules`` and their manifest under ``work_dir/bundle`` and pack them with the evaluator.

    ``work_dir`` is a private scratch directory under ``base`` (the state
    directory), created level by level with restrictive permissions; the
    bundle directory inside it must not exist yet, so nothing from an earlier
    run can be packed. The same modules always pack to the same bytes, so the
    digest is a digest of the set and not of when it was built.
    """
    if not modules:
        raise EvaluatorError("There is no compiled assertion to put in a bundle.")
    if len(modules) > MAX_BUNDLE_ASSERTIONS:
        raise InvalidInputError(
            f"A stage evaluates at most {MAX_BUNDLE_ASSERTIONS} assertions and hand-written policies, "
            f"but this one has {len(modules)}."
        )
    bundle_dir = work_dir / BUNDLE_DIR
    if bundle_dir.exists():
        raise RecordNotSavedError(f"{bundle_dir} already exists. The CLI builds a bundle in a new folder.")
    secure_mkdir(bundle_dir, base=base)
    manifest = synthesize([module.assertion_id for module in modules])
    for module in modules:
        atomic_write_private(bundle_dir / f"{module.assertion_id}.rego", module.source, durable=False)
    atomic_write_private(bundle_dir / MANIFEST_FILE, manifest.to_bytes(), durable=False)
    capabilities = write_capabilities(work_dir)
    tarball = work_dir / TARBALL
    completed = run(
        [str(binary.path), "build", "--capabilities", str(capabilities), "-b", BUNDLE_DIR, "-o", TARBALL],
        env=minimal_env(home=work_dir, tmp=work_dir),
        cwd=work_dir,
        timeout_seconds=BUILD_TIMEOUT_SECONDS,
        mem_bytes=None,
        max_stdout=BUILD_OUTPUT_CAP,
        max_stderr=BUILD_STDERR_CAP,
        expected_sha256=binary.sha256,
    )
    if completed.timed_out or completed.overflowed or completed.returncode != 0:
        # The evaluator reports build errors on standard output.
        detail = sanitize_tool_output(completed.stdout or completed.stderr, cap=BUILD_STDERR_CAP)
        raise EvaluatorError(f"The evaluator could not build the bundle: {detail.strip() or 'no output'}")
    if not tarball.is_file():
        raise RecordNotSavedError(f"The evaluator reported success but did not write {tarball.name}.")
    return EvaluatorBundle(
        tarball, DIGEST_PREFIX + sha256_of(tarball), CAPABILITIES_DIGEST, LOCAL_KIND, None, None, None
    )
