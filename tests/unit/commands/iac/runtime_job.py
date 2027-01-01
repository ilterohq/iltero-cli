"""A CI job that runs ``iltero iac runtime check`` in a linked project, against a server over the contract's sample of
a tracked run."""

from __future__ import annotations

import base64
import json
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest
from iltero_schemas.canonical.common.encoding import digest
from iltero_schemas.models.iac.applied_identities import AppliedIdentities
from iltero_schemas.models.providers.aws import AwsAccounts
from iltero_schemas.trust import SigningKeysFile

from iltero.assurance.bundle.build import ServedBundleIdentity
from iltero.assurance.run.origin import ServedScannerCheckMapping
from iltero.cli import _run
from iltero.cloud.bundles import TrustedBundle
from iltero.cloud.credentials import RunToken
from iltero.cloud.iac import runtime_session
from iltero.cloud.models.run_settings import PinnedScannerCheckMapping
from iltero.cloud.models.runs import RunTermsResponse, RunTokenResponse
from iltero.cloud.transport import Transport
from iltero.commands.iac import runtime as runtime_command
from tests.conftest import git_project
from tests.smoke.tracked_vectors import starter_sources, vector_bundle
from tests.unit.assurance.iac.runtime.check.tracked_samples import (
    ACCOUNT,
    MAIN,
    RDS_ID,
    report_at,
    sample,
    sample_findings,
    served_mapping,
    served_rules,
)
from tests.unit.cloud.conftest import API_URL, raw_response
from tests.unit.cloud.iac.runtime_server import JOB, Rig, rig

# The CLI's own reader of the identities documents, kept before a test replaces it.
_FETCH_APPLIED_IDENTITIES = runtime_session.fetch_applied_identities


@dataclass(frozen=True)
class Ran:
    code: int
    out: str
    err: str

    def document(self) -> dict[str, Any]:
        found: dict[str, Any] = json.loads(self.out)
        return found


def _git(project: Path, *arguments: str) -> str:
    done = subprocess.run(["git", *arguments], cwd=project, check=True, capture_output=True, text=True)
    return done.stdout.strip()


def _bundle() -> TrustedBundle:
    """The sample run's signed bundle, as the CLI holds it once it trusts it."""
    given = sample(MAIN)
    rules = served_rules(given)
    ids = [each["id"] for each in given.record["stages"]["runtime"]["excluded_assertions"]]
    identity = rules.identity
    assert isinstance(identity, ServedBundleIdentity)
    # The sample's own archive: one compressed here has other bytes on another Python version.
    descriptor = vector_bundle(starter_sources(*ids, RDS_ID)).model_copy(
        update={"tarball": base64.b64encode(rules.tarball).decode(), "tarball_digest": identity.tarball_digest}
    )
    bundle = TrustedBundle(
        descriptor, {}, identity.key_id, identity.signing_keys_file_digest, rules.assertions, rules.bundled
    )
    assert digest(bundle.tarball) == identity.tarball_digest
    assert bundle.descriptor.content_digest == identity.content_digest
    return bundle


class RuntimeJob:
    """The project, the job's environment and the server. A test changes any of them before it runs the command."""

    def __init__(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], *, units: bool
    ) -> None:
        self.tmp_path, self.monkeypatch, self.capsys = tmp_path, monkeypatch, capsys
        self.project = git_project(tmp_path / "project", linked=True)
        if units:
            self.declare_units("database", "left-out")
        monkeypatch.chdir(self.project)
        monkeypatch.setenv("ILTERO_SCRATCH_DIR", str(tmp_path / "state"))
        for name, value in JOB.items():
            monkeypatch.setenv(name, value)
        event = tmp_path / "event.json"
        event.write_text("{}", encoding="utf-8")
        monkeypatch.setenv("ILTERO_API_URL", API_URL)
        monkeypatch.setenv("GITHUB_EVENT_NAME", "schedule")
        monkeypatch.setenv("GITHUB_EVENT_PATH", str(event))
        self.rig: Rig = rig(monkeypatch, tmp_path)
        self.clock, self.server = self.rig.clock, self.rig.server
        monkeypatch.setattr(runtime_command, "monotonic", self.clock)
        monkeypatch.setattr(runtime_command, "sleep", self.clock.sleep)
        self.out = tmp_path / "out"
        self.environment = str(sample(MAIN).record["subject"]["environment"]["name"])
        # The units the server serves an applied identities document for.
        self.documented = ["database", "left-out"]
        # The units a units file of the server's names that have no document, or ``None`` when no units file decides.
        self.without: list[str] | None = None
        self.no_longer_current: list[str] = []
        self.account = ACCOUNT
        # The run that deployed a unit after its document, or ``None``.
        self.later_apply: str | None = None
        self.findings = sample_findings()
        # A unit's applied identities document in place of the sample's.
        self.other_documents: dict[str, bytes] = {}
        self.serve()

    def declare_units(self, *names: str) -> None:
        for name in names:
            (self.project / name).mkdir(exist_ok=True)
            (self.project / name / "main.tf").write_text("", encoding="utf-8")
        units = [{"name": name, "depends_on": [], "working_directory": name} for name in names]
        (self.project / ".iltero" / "units.json").write_text(
            json.dumps({"version": 1, "units": units}), encoding="utf-8"
        )
        _git(self.project, "add", ".")
        _git(self.project, "-c", "user.name=t", "-c", "user.email=t@example.test", "commit", "-m", "units")

    def document_of(self, unit: str) -> bytes:
        return self.other_documents.get(unit) or sample(MAIN).file(f"applied-identities-{unit}.json")

    def _entries(self) -> list[AppliedIdentities]:
        listed = sample(MAIN).record["change"]["applied_identities"]
        entries = [AppliedIdentities.model_validate(each) for each in listed if each["unit"] in self.documented]
        entries = [each.model_copy(update={"later_apply_without_a_document": self.later_apply}) for each in entries]
        return [
            each.model_copy(update={"digest": digest(self.other_documents[each.unit])})
            if each.unit in self.other_documents
            else each
            for each in entries
        ]

    def serve(self, *, identities_through_the_server: bool = False) -> None:
        answer_of = self.server.token_answer
        commit = _git(self.project, "rev-parse", "HEAD")

        def token_answer(unit: str) -> RunTokenResponse:
            answer = answer_of(unit)
            by_units_file = self.without is not None
            settings = answer.run_settings.model_copy(
                update={
                    "applied_identities": self._entries(),
                    "expected_cloud_accounts": [AwsAccounts(provider="aws", accounts=[self.account])],
                    "current_units_record_digest": "sha256:" + "a" * 64 if by_units_file else None,
                    "units_no_longer_current": self.no_longer_current,
                }
            )
            identity = answer.ci_identity.model_copy(update={"commit": commit})
            return answer.model_copy(
                update={
                    "run_settings": settings,
                    "ci_identity": identity,
                    "units_without_applied_identities": self.without or [],
                    "current_units_known_from": "units_file" if by_units_file else "applied_documents_only",
                }
            )

        self.server.token_answer = token_answer  # type: ignore[method-assign]
        self._serve_rules()
        if identities_through_the_server:
            self.monkeypatch.setattr(runtime_session, "fetch_applied_identities", _FETCH_APPLIED_IDENTITIES)
            self._serve_identities()
        else:
            self.monkeypatch.setattr(runtime_session, "fetch_applied_identities", self._fetched_identities)

    def _serve_rules(self) -> None:
        def fetch_bundle(
            transport: Transport,
            token: RunToken,
            terms: RunTermsResponse,
            signing_keys: SigningKeysFile,
            api_url: str,
            *,
            signing_keys_named: str,
        ) -> TrustedBundle:
            return _bundle()

        def fetch_mapping(
            transport: Transport,
            token: RunToken,
            pinned: PinnedScannerCheckMapping,
            bundle: ServedBundleIdentity,
            signing_keys: SigningKeysFile,
        ) -> ServedScannerCheckMapping:
            return served_mapping(sample(MAIN))

        self.monkeypatch.setattr(runtime_session, "fetch_bundle", fetch_bundle)
        self.monkeypatch.setattr(runtime_session, "fetch_scanner_check_mapping", fetch_mapping)

    def _fetched_identities(
        self, transport: Transport, token: RunToken, entries: Sequence[AppliedIdentities]
    ) -> Mapping[str, bytes]:
        return {entry.digest: self.document_of(entry.unit) for entry in entries}

    def _serve_identities(self) -> None:
        handle = self.server.handle

        def served(request: httpx.Request) -> httpx.Response:
            if request.url.path != "/v1/assurance/runtime/identities":
                return handle(request)
            self.server.asked.append("identities")
            data = self.document_of(request.url.params["unit"])
            return raw_response(200, data, {"Content-Type": "application/json"})

        self.server.handle = served  # type: ignore[method-assign]

    def report(self) -> Path:
        return report_at(self.tmp_path, self.findings)

    def arguments(self, *extra: str) -> list[str]:
        return [
            "iac",
            "runtime",
            "check",
            "--scanner",
            "prowler",
            "--environment",
            self.environment,
            "--out",
            str(self.out),
            *extra,
        ]

    def run(self, argv: list[str]) -> Ran:
        self.monkeypatch.setattr(sys, "argv", ["iltero", *argv])
        self.capsys.readouterr()
        code = _run()
        seen = self.capsys.readouterr()
        return Ran(code, seen.out, seen.err)

    def check(self, *extra: str) -> Ran:
        return self.run(self.arguments("--scanner-report", str(self.report()), "--upload", *extra))
