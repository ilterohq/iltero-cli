"""The list of secret ids in the statement of an image build's attestation, and the redaction check of that file."""

from __future__ import annotations

import base64
import dataclasses
import json
import re
from pathlib import Path
from typing import Any

import pytest

from iltero.assurance.image.build.attestation import read_attestation
from iltero.assurance.image.build.build_files import BuildFiles, read_build_files, refuse_hidden_in_statement
from iltero.assurance.redaction.policy import policy_from_config
from iltero.config.schema import ExemptPath, RedactionConfig
from iltero.core.exceptions import InvalidInputError
from iltero.core.exit_codes import ExitCode
from tests.conftest import IMAGE_FIXTURES
from tests.image_build_paths import build_file_paths, image_of, written_json

# The provenance of a real build of a Git repository, which lists the ids of its secrets, signed separately with a
# throwaway key.
ATTESTED_SECRET_IDS = IMAGE_FIXTURES / "attestation-image-git-context-secret-ids.sigstore.json"
_METADATA = IMAGE_FIXTURES / "buildx-metadata-git-context-attested.json"
_ATTESTED_IMAGE = json.loads(_METADATA.read_bytes())
_STATEMENT_SECRETS_AT = "predicate.invocation.parameters.secrets"


def _statement() -> dict[str, Any]:
    statement: dict[str, Any] = read_attestation(
        ATTESTED_SECRET_IDS, _ATTESTED_IMAGE["containerimage.digest"]
    ).statement
    return statement


def _check_statement(statement: Any, config: RedactionConfig | None = None) -> None:
    attestation = read_attestation(ATTESTED_SECRET_IDS, _ATTESTED_IMAGE["containerimage.digest"])
    refuse_hidden_in_statement(dataclasses.replace(attestation, statement=statement), policy_from_config(config))


def _statement_refused_at(statement: Any, where: str, config: RedactionConfig | None = None) -> None:
    with pytest.raises(InvalidInputError, match=f"would hide a value at {re.escape(where)}"):
        _check_statement(statement, config)


def _read(tmp_path: Path, **changes: Any) -> BuildFiles:
    """Every file of the build read and checked, with the attestation that lists the ids."""
    paths = {
        "image": image_of("127.0.0.1:5000/acme/hello:attested", _ATTESTED_IMAGE["containerimage.digest"]),
        "build_metadata": _METADATA,
        "image_index": IMAGE_FIXTURES / "image-index-git-context-attested.json",
        "attestation": ATTESTED_SECRET_IDS,
    }
    return read_build_files(build_file_paths(**(paths | changes)), policy_from_config(None))


def _bundle() -> dict[str, Any]:
    bundle: dict[str, Any] = json.loads(ATTESTED_SECRET_IDS.read_bytes())
    return bundle


def test_the_list_of_secret_ids_in_an_attestation_s_statement_is_let_through(tmp_path: Path) -> None:
    files = _read(tmp_path)
    assert files.attestation is not None and files.attestation.statement["predicateType"].endswith("/v0.2")


def test_a_credential_beside_the_list_in_a_statement_is_refused() -> None:
    statement = _statement()
    statement["predicate"]["invocation"]["parameters"]["password"] = "not-a-real-password"
    _statement_refused_at(statement, "predicate.invocation.parameters.password")


def test_the_list_in_a_statement_is_refused_through_every_file_s_check(tmp_path: Path) -> None:
    """The check of all the build's files reads the statement too."""
    bundle, statement = _bundle(), _statement()
    statement["predicate"]["buildType"] = "https://example.com/builder@v1"
    bundle["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(statement).encode()).decode()
    with pytest.raises(InvalidInputError, match=re.escape(_STATEMENT_SECRETS_AT)):
        _read(tmp_path, attestation=written_json(tmp_path, "attestation.json", bundle))


def test_the_list_in_the_bundle_around_the_statement_is_refused(tmp_path: Path) -> None:
    bundle = _bundle()
    bundle["predicateType"] = _statement()["predicateType"]
    bundle["predicate"] = _statement()["predicate"]
    with pytest.raises(InvalidInputError, match=re.escape(_STATEMENT_SECRETS_AT)):
        _read(tmp_path, attestation=written_json(tmp_path, "attestation.json", bundle))


def test_the_list_where_the_metadata_has_it_is_refused_in_a_statement() -> None:
    statement = _statement() | {"buildx.build.provenance": _ATTESTED_IMAGE["buildx.build.provenance"]}
    _statement_refused_at(statement, "buildx.build.provenance.invocation.parameters.secrets")


def test_the_list_where_a_statement_has_it_is_refused_in_the_metadata(tmp_path: Path) -> None:
    statement = _statement()
    metadata = _ATTESTED_IMAGE | {key: statement[key] for key in ("predicateType", "predicate")}
    with pytest.raises(InvalidInputError, match=re.escape(_STATEMENT_SECRETS_AT)):
        _read(tmp_path, build_metadata=written_json(tmp_path, "metadata.json", metadata))


@pytest.mark.parametrize("key", ["predicateType", "buildType"])
def test_a_statement_that_repeats_a_key_is_refused(tmp_path: Path, key: str) -> None:
    bundle = _bundle()
    text = json.dumps(_statement())
    repeated = text.replace(f'"{key}":', f'"{key}": "other", "{key}":', 1)
    assert repeated != text
    bundle["dsseEnvelope"]["payload"] = base64.b64encode(repeated.encode()).decode()
    with pytest.raises(InvalidInputError):
        read_attestation(written_json(tmp_path, "attestation.json", bundle), _ATTESTED_IMAGE["containerimage.digest"])


def test_a_secret_id_shaped_like_a_credential_in_a_statement_is_still_refused() -> None:
    statement = _statement()
    statement["predicate"]["invocation"]["parameters"]["secrets"] = [{"id": "ghp_" + "a" * 36}]
    _statement_refused_at(statement, f"{_STATEMENT_SECRETS_AT}[0].id")


@pytest.mark.parametrize(
    "secrets",
    [
        pytest.param([{"id": "GIT_AUTH_TOKEN", "value": "plain"}], id="an entry with another key"),
        pytest.param([{"id": "GIT_AUTH_TOKEN", "optional": "yes"}], id="an optional that is not true or false"),
        pytest.param([{"id": "has space"}], id="an id that is not a plain identifier"),
        pytest.param([{"id": f"S{index}"} for index in range(65)], id="too many entries"),
    ],
)
def test_a_list_of_secrets_shaped_otherwise_in_a_statement_is_refused_by_the_contract_reader_with_exit_5(
    tmp_path: Path, secrets: Any
) -> None:
    bundle, statement = _bundle(), _statement()
    statement["predicate"]["invocation"]["parameters"]["secrets"] = secrets
    bundle["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(statement).encode()).decode()
    path = written_json(tmp_path, "attestation.json", bundle)
    with pytest.raises(InvalidInputError, match="list of the build's secrets") as refused:
        read_attestation(path, _ATTESTED_IMAGE["containerimage.digest"])
    assert refused.value.code == ExitCode.INVALID_INPUT


@pytest.mark.parametrize(
    ("holder", "key", "value"),
    [
        pytest.param((), "predicateType", "https://slsa.dev/provenance/v1", id="SLSA provenance 1.0"),
        pytest.param(("predicate",), "buildType", "https://example.com/builder@v1", id="another builder"),
    ],
)
def test_the_list_in_a_statement_of_another_type_or_builder_is_refused(
    holder: tuple[str, ...], key: str, value: str
) -> None:
    statement = _statement()
    node = statement
    for name in holder:
        node = node[name]
    node[key] = value
    _statement_refused_at(statement, _STATEMENT_SECRETS_AT)


def test_the_list_elsewhere_in_a_statement_is_refused() -> None:
    statement = _statement()
    parameters = statement["predicate"]["invocation"]["parameters"]
    statement["predicate"]["invocation"]["secrets"] = parameters.pop("secrets")
    _statement_refused_at(statement, "predicate.invocation.secrets")


@pytest.mark.parametrize("inside", ["", "[*].id"], ids=["the list", "something inside it"])
def test_a_project_that_hides_the_list_in_a_statement_or_something_inside_it_is_not_overridden(inside: str) -> None:
    config = RedactionConfig(additional_paths=[_STATEMENT_SECRETS_AT + inside], exempt_paths=[])
    _statement_refused_at(_statement(), _STATEMENT_SECRETS_AT, config)


def test_a_project_that_exempts_the_list_in_a_statement_itself_is_not_refused_for_naming_it_twice() -> None:
    _check_statement(
        _statement(),
        RedactionConfig(
            additional_paths=[], exempt_paths=[ExemptPath(path=_STATEMENT_SECRETS_AT, reason="ids, not values")]
        ),
    )


def test_a_project_whose_exempt_paths_leave_no_room_for_the_list_in_a_statement_is_refused_as_input() -> None:
    full = RedactionConfig(
        additional_paths=[], exempt_paths=[ExemptPath(path=f"p{index}", reason="public") for index in range(64)]
    )
    with pytest.raises(InvalidInputError, match="secret-ids.sigstore.json: The build's lists of secret IDs"):
        _check_statement(_statement(), full)
