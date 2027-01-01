"""The files a pipeline gives about an image build: each checked on its own, and all of them together."""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import digest
from iltero_schemas.models.image.build_reports import MAX_REPORTS

from iltero.assurance.car import record_package
from iltero.assurance.image.build.attestation import read_attestation
from iltero.assurance.image.build.build_files import (
    BuildFilePaths,
    kept_report_name,
    read_build_files,
    refuse_hidden_in_metadata,
    report_ref,
)
from iltero.assurance.image.build.build_tools import _TOOLS, BUILD_TOOLS, read_build_metadata
from iltero.assurance.image.build.registry import by_name
from iltero.assurance.redaction.policy import policy_from_config
from iltero.config.schema import ExemptPath, RedactionConfig
from iltero.core.exceptions import InvalidInputError, UsageError
from iltero.core.exit_codes import ExitCode
from tests.conftest import IMAGE_FIXTURES
from tests.image_build_paths import BUILDX, INDEX_IMAGE, build_file_paths, image_of, written_json

# The one image the captured build pushed as a single manifest.
SINGLE_IMAGE = json.loads((IMAGE_FIXTURES / "buildx-metadata-single.json").read_bytes())["containerimage.digest"]
PLATFORMS = [
    "sha256:516cd1b561589a55cafa9bf5a70b0021de0119f6863ee330cd5f28eb13c7d2db",
    "sha256:9dac5f2d0a787f79d20f235e3dfcfc8b149a3b9cf3e1bd2ff2c5004db9f2e96b",
]


class TestAttestation:
    def test_a_build_provenance_naming_the_image_is_kept_with_the_type_it_names(self) -> None:
        bundle = read_attestation(IMAGE_FIXTURES / "attestation-image.sigstore.json", INDEX_IMAGE)
        assert bundle.given.file.media_type == "application/vnd.dev.sigstore.bundle.v0.3+json"
        assert bundle.subject_digests == {INDEX_IMAGE} and bundle.statement["subject"][0]["name"] == "image-index.json"

    def test_a_signature_of_the_image_alone_is_refused(self) -> None:
        with pytest.raises(InvalidInputError, match="not the signature of a file"):
            read_attestation(IMAGE_FIXTURES / "signature-image.sigstore.json", INDEX_IMAGE)

    def test_a_bundle_about_another_artifact_is_refused(self) -> None:
        with pytest.raises(InvalidInputError, match="names the image's own digest"):
            read_attestation(IMAGE_FIXTURES / "attestation.sigstore.json", INDEX_IMAGE)

    def test_a_bundle_about_one_platform_image_only_is_refused(self) -> None:
        with pytest.raises(InvalidInputError, match="names the image's own digest"):
            read_attestation(IMAGE_FIXTURES / "attestation-image.sigstore.json", PLATFORMS[0])

    def test_a_file_that_names_no_bundle_type_the_contract_accepts_is_refused(self, tmp_path: Path) -> None:
        path = written_json(tmp_path, "bundle.json", {"mediaType": "application/vnd.in-toto+json"})
        with pytest.raises(InvalidInputError, match="a Sigstore bundle that names its media type"):
            read_attestation(path, INDEX_IMAGE)


class TestAttestationContent:
    @pytest.mark.parametrize(
        "change",
        [
            lambda bundle: bundle["dsseEnvelope"].update(payloadType="text/plain"),
            lambda bundle: bundle["dsseEnvelope"].update(payload="not base64!"),
            lambda bundle: bundle["dsseEnvelope"].update(payload=7),
            lambda bundle: bundle["dsseEnvelope"].update(payload=base64.b64encode(b'{"_type": "x"}').decode()),
            lambda bundle: bundle["dsseEnvelope"].update(payload=_statement(predicateType="https://spdx.dev/Document")),
        ],
        ids=[
            "an envelope without an in-toto statement",
            "a payload that is not base64",
            "a payload that is not text",
            "a statement of another type",
            "a statement that is not build provenance",
        ],
    )
    def test_a_bundle_that_holds_no_readable_build_provenance_is_refused(self, tmp_path: Path, change: Any) -> None:
        bundle = json.loads((IMAGE_FIXTURES / "attestation-image.sigstore.json").read_bytes())
        change(bundle)
        with pytest.raises(InvalidInputError):
            read_attestation(written_json(tmp_path, "bundle.json", bundle), INDEX_IMAGE)


def _statement(**changes: Any) -> str:
    """The fixture's own statement with ``changes`` applied, encoded as an envelope carries it."""
    bundle = json.loads((IMAGE_FIXTURES / "attestation-image.sigstore.json").read_bytes())
    statement = json.loads(base64.b64decode(bundle["dsseEnvelope"]["payload"]))
    return base64.b64encode(json.dumps(statement | changes).encode()).decode()


class TestBuildMetadata:
    def test_every_build_tool_is_registered_once_under_its_name(self) -> None:
        assert len(BUILD_TOOLS) == len(_TOOLS)
        assert all(key == tool.name for key, tool in BUILD_TOOLS.items())
        with pytest.raises(ValueError, match="two build tools have the name 'buildx'"):
            by_name((BUILDX, BUILDX), "build tools")

    def test_the_metadata_ties_the_tag_to_the_digest(self) -> None:
        metadata = read_build_metadata(IMAGE_FIXTURES / "buildx-metadata-index.json", image_of(), BUILDX)
        assert metadata.given.file.media_type == "application/json"

    def test_a_tag_is_found_among_every_name_the_build_pushed(self) -> None:
        latest = image_of("127.0.0.1:5000/acme/api:latest")
        read_build_metadata(IMAGE_FIXTURES / "buildx-metadata-index.json", latest, BUILDX)

    def test_the_build_tool_sets_the_largest_file_it_reads(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(BUILDX, "max_metadata_bytes", 10, raising=True)
        with pytest.raises(InvalidInputError, match="10"):
            read_build_metadata(IMAGE_FIXTURES / "buildx-metadata-index.json", image_of(), BUILDX)

    def test_metadata_about_another_digest_is_refused(self) -> None:
        with pytest.raises(InvalidInputError, match="says it pushed a different image"):
            read_build_metadata(IMAGE_FIXTURES / "buildx-metadata-single.json", image_of(), BUILDX)

    @pytest.mark.parametrize("name", ["127.0.0.1:5000/acme/api:2.0.0", "127.0.0.1:5000/acme/other:1.4.2"])
    def test_a_tag_or_a_repository_the_build_did_not_push_is_refused(self, name: str) -> None:
        with pytest.raises(InvalidInputError, match="does not say it pushed the image as"):
            read_build_metadata(IMAGE_FIXTURES / "buildx-metadata-index.json", image_of(name), BUILDX)

    def test_a_file_that_is_not_buildx_metadata_is_refused(self, tmp_path: Path) -> None:
        path = written_json(tmp_path, "metadata.json", {"image.name": "127.0.0.1:5000/acme/api:1.4.2"})
        with pytest.raises(InvalidInputError, match="not a metadata file of an image that Buildx pushed"):
            read_build_metadata(path, image_of(), BUILDX)


class TestTogether:
    def test_the_captured_build_s_files_are_read_and_checked(self) -> None:
        files = read_build_files(build_file_paths(), policy_from_config(None))
        assert files.platform_digests == PLATFORMS
        assert [given.path.name for given in files.report_files()] == ["junit-passing.xml"]

    def test_an_image_pushed_as_one_manifest_has_no_platforms(self) -> None:
        single = image_of("127.0.0.1:5000/acme/worker:2.0.0", SINGLE_IMAGE)
        paths = build_file_paths(
            image=single,
            build_metadata=IMAGE_FIXTURES / "buildx-metadata-single.json",
            image_index=None,
            attestation=None,
        )
        assert read_build_files(paths, policy_from_config(None)).platform_digests == []

    def test_a_tag_without_the_metadata_that_ties_it_is_a_usage_error(self) -> None:
        with pytest.raises(UsageError, match="Give --build-metadata"):
            read_build_files(build_file_paths(build_metadata=None), policy_from_config(None))

    def test_metadata_without_a_tag_is_kept_for_what_it_says_about_the_build(self) -> None:
        files = read_build_files(build_file_paths(image=image_of("127.0.0.1:5000/acme/api")), policy_from_config(None))
        assert files.metadata is not None and files.build_commit is None

    @pytest.mark.parametrize("other", ["junit-passing.xml", "JUNIT-PASSING.xml", "junit-passing.xml."])
    def test_two_reports_with_names_one_file_system_reads_as_one_are_both_read(
        self, tmp_path: Path, other: str
    ) -> None:
        # The record keeps each report by the digest of its content, so the names the pipeline gave never collide.
        path = tmp_path / other
        path.write_bytes((IMAGE_FIXTURES / "junit-mixed.xml").read_bytes())
        files = read_build_files(
            build_file_paths(test_reports=(IMAGE_FIXTURES / "junit-passing.xml", path)), policy_from_config(None)
        )
        assert len(files.tests) == 2

    def test_a_report_is_kept_under_the_digest_of_its_content(self) -> None:
        digest = "sha256:" + "a" * 64
        assert kept_report_name(digest) == "sha256-" + "a" * 64 + ".xml"
        assert report_ref(digest) == "plan/reports/sha256-" + "a" * 64 + ".xml"

    def test_one_file_given_twice_is_refused(self, tmp_path: Path) -> None:
        copy = tmp_path / "again.xml"
        copy.write_bytes((IMAGE_FIXTURES / "junit-passing.xml").read_bytes())
        with pytest.raises(InvalidInputError, match="have the same content"):
            read_build_files(
                build_file_paths(test_reports=(IMAGE_FIXTURES / "junit-passing.xml", copy)), policy_from_config(None)
            )

    def test_a_json_file_with_a_value_the_redaction_policy_would_hide_is_refused(self, tmp_path: Path) -> None:
        metadata = json.loads((IMAGE_FIXTURES / "buildx-metadata-index.json").read_bytes())
        metadata["build.args"] = {"password": "hunter2"}
        path = written_json(tmp_path, "metadata.json", metadata)
        with pytest.raises(InvalidInputError, match="The redaction policy would hide a value at"):
            read_build_files(build_file_paths(build_metadata=path), policy_from_config(None))

    def test_an_image_the_metadata_says_was_pushed_as_an_index_needs_its_index(self) -> None:
        with pytest.raises(UsageError, match="Give --image-index"):
            read_build_files(build_file_paths(image_index=None), policy_from_config(None))

    def test_a_report_named_as_a_windows_device_is_read_because_the_record_never_uses_its_name_as_a_path(
        self, tmp_path: Path
    ) -> None:
        path = tmp_path / "con.xml"
        path.write_bytes((IMAGE_FIXTURES / "junit-mixed.xml").read_bytes())
        files = read_build_files(build_file_paths(test_reports=(path,)), policy_from_config(None))
        assert [report.file.path.name for report in files.tests] == ["con.xml"]

    def test_more_reports_than_the_contract_holds_are_a_usage_error(self) -> None:
        many = tuple(Path(f"r{index}.xml") for index in range(MAX_REPORTS + 1))
        with pytest.raises(UsageError, match=f"--test-report: Give at most {MAX_REPORTS}"):
            read_build_files(build_file_paths(test_reports=many), policy_from_config(None))

    @pytest.mark.parametrize(
        "hidden",
        [
            '<property name="x" password="hunter2"/>',
            '<property name="DB_PASSWORD" value="hunter2"/>',
            "<!-- AKIA" + "Z" * 16 + " -->",
        ],
        ids=["an attribute", "a property's value", "a comment"],
    )
    def test_a_test_report_with_a_value_the_redaction_policy_would_hide_is_refused(
        self, tmp_path: Path, hidden: str
    ) -> None:
        path = tmp_path / "junit.xml"
        path.write_text(
            f'<testsuite><properties>{hidden}</properties><testcase name="a"/></testsuite>', encoding="utf-8"
        )
        with pytest.raises(InvalidInputError, match="The redaction policy would hide a value at"):
            read_build_files(build_file_paths(test_reports=(path,)), policy_from_config(None))

    def test_an_attestation_whose_statement_holds_a_value_the_policy_would_hide_is_refused(
        self, tmp_path: Path
    ) -> None:
        bundle = json.loads((IMAGE_FIXTURES / "attestation-image.sigstore.json").read_bytes())
        statement = json.loads(base64.b64decode(bundle["dsseEnvelope"]["payload"]))
        statement["predicate"]["invocation"]["parameters"]["args"] = {"password": "hunter2"}
        bundle["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(statement).encode()).decode()
        path = written_json(tmp_path, "bundle.json", bundle)
        with pytest.raises(InvalidInputError, match="The redaction policy would hide a value at"):
            read_build_files(build_file_paths(attestation=path), policy_from_config(None))


@pytest.mark.parametrize("mode", ["min", "max"])
def test_the_metadata_of_a_build_of_a_git_repository_names_the_commit_it_was_built_from(mode: str) -> None:
    path = IMAGE_FIXTURES / f"buildx-metadata-git-context-{mode}.json"
    pushed = json.loads(path.read_bytes())["containerimage.digest"]
    metadata = read_build_metadata(path, image_of("127.0.0.1:5000/acme/hello:" + mode, pushed), BUILDX)
    assert metadata.pushed.commit == "522bcd2faf422c60b9d20e64d7cd6d56600aec97"


GIT_BUILD_METADATA = IMAGE_FIXTURES / "buildx-metadata-git-context-min.json"
GIT_BUILD_COMMIT = "522bcd2faf422c60b9d20e64d7cd6d56600aec97"


def _git_build_metadata(path: Path, mode: str = "min") -> Any:
    pushed = json.loads(path.read_bytes())["containerimage.digest"]
    return read_build_metadata(path, image_of("127.0.0.1:5000/acme/hello:" + mode, pushed), BUILDX)


def _git_build_with(tmp_path: Path, **parameters: Any) -> Path:
    """The captured metadata of a build of a Git repository, with ``parameters`` set in its provenance."""
    document = json.loads(GIT_BUILD_METADATA.read_bytes())
    document["buildx.build.provenance"]["invocation"]["parameters"].update(parameters)
    return written_json(tmp_path, "metadata.json", document)


def _refused_at(path: Path, where: str) -> None:
    with pytest.raises(InvalidInputError, match=f"would hide a value at {re.escape(where)}"):
        refuse_hidden_in_metadata(_git_build_metadata(path), BUILDX, policy_from_config(None))


_SECRETS_AT = "buildx.build.provenance.invocation.parameters.secrets"


@pytest.mark.parametrize("mode", ["min", "max"])
def test_the_list_of_secret_ids_in_the_metadata_of_a_build_of_a_git_repository_is_let_through(mode: str) -> None:
    path = IMAGE_FIXTURES / f"buildx-metadata-git-context-{mode}.json"
    refuse_hidden_in_metadata(_git_build_metadata(path, mode), BUILDX, policy_from_config(None))


def test_the_metadata_of_a_build_of_a_git_repository_is_read_with_its_commit(tmp_path: Path) -> None:
    document = json.loads(GIT_BUILD_METADATA.read_bytes())
    document["containerimage.descriptor"]["mediaType"] = "application/vnd.oci.image.manifest.v1+json"
    path = written_json(tmp_path, "metadata.json", document)
    image = image_of("127.0.0.1:5000/acme/hello:min", document["containerimage.digest"])
    paths = build_file_paths(image=image, build_metadata=path, image_index=None, attestation=None, test_reports=())
    files = read_build_files(paths, policy_from_config(None))
    assert (files.build_commit, files.build_commit_read_from) == (GIT_BUILD_COMMIT, "buildx_provenance")


def test_a_secret_id_shaped_like_a_credential_is_still_refused(tmp_path: Path) -> None:
    _refused_at(_git_build_with(tmp_path, secrets=[{"id": "ghp_" + "a" * 36}]), f"{_SECRETS_AT}[0].id")


@pytest.mark.parametrize(
    "secrets",
    [
        pytest.param("not-a-list", id="a string"),
        pytest.param(["GIT_AUTH_TOKEN"], id="a list of strings"),
        pytest.param([{"id": "GIT_AUTH_TOKEN", "value": "plain"}], id="an entry with another key"),
        pytest.param([{"id": "GIT_AUTH_TOKEN", "optional": "yes"}], id="an optional that is not true or false"),
        pytest.param([{"id": "a" * 129}], id="an id that is too long"),
        pytest.param([{"id": "has space"}], id="an id that is not a plain identifier"),
        pytest.param([{"id": f"S{index}"} for index in range(65)], id="too many entries"),
    ],
)
def test_a_list_of_secrets_shaped_otherwise_is_refused_by_the_contract_reader_with_exit_5(
    tmp_path: Path, secrets: Any
) -> None:
    path = _git_build_with(tmp_path, secrets=secrets)
    with pytest.raises(InvalidInputError, match="list of the build's secrets") as refused:
        _git_build_metadata(path)
    assert refused.value.code == ExitCode.INVALID_INPUT


def test_a_credential_elsewhere_in_the_metadata_of_a_build_of_a_git_repository_is_still_refused(
    tmp_path: Path,
) -> None:
    _refused_at(
        _git_build_with(tmp_path, **{"password": "not-a-real-password"}),
        "buildx.build.provenance.invocation.parameters.password",
    )


def test_the_metadata_of_a_build_of_a_local_folder_names_no_commit() -> None:
    metadata = read_build_metadata(IMAGE_FIXTURES / "buildx-metadata-index.json", image_of(), BUILDX)
    assert (metadata.pushed.commit, metadata.pushed.commit_read_from) == (None, None)


def test_a_key_shaped_like_a_credential_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "junit.xml"
    path.write_text(f'<testsuite><testcase name="a" AKIA{"Z" * 16}="1"/></testsuite>', encoding="utf-8")
    with pytest.raises(InvalidInputError, match="junit.xml: .*shaped like a credential"):
        read_build_files(build_file_paths(test_reports=(path,)), policy_from_config(None))


def test_an_image_nothing_says_was_pushed_as_one_manifest_needs_its_index() -> None:
    untagged = build_file_paths(image=image_of("127.0.0.1:5000/acme/api"), build_metadata=None, image_index=None)
    with pytest.raises(UsageError, match="Nothing given says whether the image was built for one platform"):
        read_build_files(untagged, policy_from_config(None))


def test_files_that_hold_more_than_a_record_can_keep_are_a_usage_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(record_package, "MAX_GIVEN_BYTES", 1024)
    with pytest.raises(UsageError, match="more than a record can keep"):
        read_build_files(build_file_paths(), policy_from_config(None))


def test_a_project_whose_exempt_paths_leave_no_room_for_the_build_s_secret_id_list_is_refused_as_input() -> None:
    """The build tool's list of secret ids is one more exempt path. With the project's 64, it breaks the limit."""
    path = IMAGE_FIXTURES / "buildx-metadata-git-context-max.json"
    full = RedactionConfig(
        additional_paths=[], exempt_paths=[ExemptPath(path=f"p{index}", reason="public") for index in range(64)]
    )
    with pytest.raises(InvalidInputError, match="lists of secret IDs and the project's redaction.exempt_paths"):
        refuse_hidden_in_metadata(_git_build_metadata(path, "max"), BUILDX, policy_from_config(full))


def _edited_index(tmp_path: Path, edit: Callable[[dict[str, Any]], None]) -> BuildFilePaths:
    """The options of a build that pushed the captured index, edited, and nothing else that names the image."""
    index = json.loads((IMAGE_FIXTURES / "image-index.json").read_bytes())
    edit(index)
    path = written_json(tmp_path, "index.json", index)
    image = image_of("127.0.0.1:5000/acme/api", digest(path.read_bytes()))
    return build_file_paths(image=image, build_metadata=None, image_index=path, attestation=None)


@pytest.mark.parametrize(
    "edit",
    [
        lambda index: index["manifests"][0]["platform"].update(variant=""),
        lambda index: index["manifests"].append(
            {**index["manifests"][0], "platform": {"os": "linux", "architecture": "s390x"}}
        ),
    ],
    ids=["an empty variant", "one digest listed for two platforms"],
)
def test_an_index_whose_platform_images_cannot_be_named_is_refused_before_any_run(
    tmp_path: Path, edit: Callable[[dict[str, Any]], None]
) -> None:
    with pytest.raises(InvalidInputError, match="index.json: The CLI cannot name the platform images"):
        read_build_files(_edited_index(tmp_path, edit), policy_from_config(None))


def test_each_platform_image_of_the_index_is_named() -> None:
    files = read_build_files(build_file_paths(), policy_from_config(None))
    assert [image.digest for image in files.platform_images] == PLATFORMS
