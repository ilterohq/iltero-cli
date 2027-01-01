"""The list of server routes the CLI calls: current, complete, and each route bound to one kind of credential."""

from __future__ import annotations

import importlib
import json
import pkgutil
from dataclasses import replace
from pathlib import Path

import pytest

import iltero.cloud
from iltero.cloud.credentials import IdentityToken
from iltero.cloud.route import Route
from iltero.cloud.routes import ROUTES, route_list, route_list_text
from iltero.cloud.signing_keys_file import GET_SIGNING_KEYS

ROUTES_FILE = Path(__file__).resolve().parents[3] / "contract" / "routes.json"


def test_the_committed_list_is_current() -> None:
    """When this fails, run ``pdm run routes`` and commit the result."""
    assert ROUTES_FILE.read_text(encoding="utf-8") == route_list_text()


def test_every_route_any_module_declares_is_in_the_list() -> None:
    declared = set()
    for module in pkgutil.walk_packages(iltero.cloud.__path__, "iltero.cloud."):
        declared |= {
            id(value) for value in vars(importlib.import_module(module.name)).values() if isinstance(value, Route)
        }
    assert declared == {id(route) for route in ROUTES}


def test_route_names_and_paths_are_unique() -> None:
    assert len({route.name for route in ROUTES}) == len(ROUTES)
    assert len({(route.method, route.path) for route in ROUTES}) == len(ROUTES)


def test_every_route_names_one_kind_of_credential() -> None:
    assert {entry["credential"] for entry in route_list()["routes"]} <= {"ci_identity_token", "run_token", "none"}


def test_no_route_sent_with_an_identity_token_is_repeated() -> None:
    assert all(not route.repeatable for route in ROUTES if route.credential is IdentityToken)


def test_every_route_handles_success_and_refusal() -> None:
    assert all({route.success, 401} <= route.statuses for route in ROUTES)


def test_every_model_a_route_names_is_in_the_list() -> None:
    listed = route_list()
    names = {ref.rsplit("/", 1)[1] for entry in listed["routes"] for ref in (entry["request"], entry["answer"]) if ref}
    assert names <= set(listed["models"])


def test_the_list_holds_no_prose() -> None:
    text = route_list_text()
    assert json.loads(text) == route_list()
    assert '"description": "' not in text
    assert '"title": "' not in text


def test_contract_models_are_named_by_their_import_path_only() -> None:
    models = route_list()["models"]
    named = {name: body for name, body in models.items() if "contract_model" in body}
    assert named["CAR"] == {"contract_model": "iltero_schemas.models.common.car.CAR"}
    assert all(set(body) == {"contract_model"} for body in named.values())
    assert "RunTokenResponse" in models and "contract_model" not in models["RunTokenResponse"]


def test_every_model_is_listed_by_its_own_class_name() -> None:
    """Every model the list reaches has a name of its own, so no body is listed under a module path instead."""
    assert not any("__" in name for name in route_list()["models"])


def test_each_route_handles_exactly_the_statuses_the_server_declares_for_it() -> None:
    """The server's own drift test compares these lists with the statuses it declares, both ways."""
    expected = {
        "run_token": {200, 400, 401, 402, 429, 503},
        "close_run": {200, 400, 401, 409, 429, 503},
        "get_bundle": {200, 401, 429, 503},
        "get_scanner_check_mapping": {200, 401, 429, 503},
        "get_reply": {200, 400, 401, 411, 413, 429, 503},
        "get_applied_identities": {200, 401, 404, 429, 503},
        "upload_events": {200, 400, 401, 403, 411, 413, 429, 503},
        "upload_resource_identities": {200, 400, 401, 411, 413, 429, 503},
        "upload_record": {200, 400, 401, 411, 413, 429, 503},
        "upload_runtime_file": {200, 400, 401, 403, 404, 409, 411, 413, 422, 429, 503},
        "upload_runtime_record": {200, 202, 400, 401, 404, 411, 413, 429, 503},
        "get_runtime_record_answer": {200, 202, 401, 404, 429, 503},
        "get_run_statement": {200, 202, 401, 409, 429, 503},
        "get_signing_keys": {200, 401, 403, 404, 429, 503},
        "get_cited_scan_file": {200, 401, 404, 409, 410, 429, 503},
    }
    assert {route.name: set(route.statuses) for route in ROUTES} == expected


def test_the_statement_route_lists_its_file_answer_and_its_two_other_answers() -> None:
    (entry,) = [entry for entry in route_list()["routes"] if entry["name"] == "get_run_statement"]
    assert entry["answer"] is None and entry["answer_is_file"] is True
    assert entry["other_answers"] == {"202": "#/models/RunStatementPending", "409": "#/models/RunStatementNotMade"}
    assert {"RunStatementPending", "RunStatementNotMade"} <= set(route_list()["models"])
    assert "FileAnswer" not in route_list()["models"]


def test_the_statement_route_is_read_with_an_identity_token_and_never_repeated() -> None:
    (route,) = [route for route in ROUTES if route.name == "get_run_statement"]
    assert route.credential is IdentityToken and not route.repeatable and route.method == "GET"


def test_only_the_record_upload_has_a_multipart_form_and_the_list_names_it() -> None:
    forms = {entry["name"]: entry["with_files"] for entry in route_list()["routes"] if entry["with_files"]}
    assert forms == {
        "upload_record": {
            "content_type": "multipart/form-data",
            "first_part": "record",
            "answer": "#/models/RecordSubmissionOutcome",
            "max_parts": 258,
            "max_body_bytes": 17 * 1024 * 1024 + 258 * 1152,
        }
    }
    assert "RecordSubmissionOutcome" in route_list()["models"]


def test_a_sentence_for_a_status_the_route_does_not_handle_is_refused() -> None:
    with pytest.raises(ValueError, match="status 418 of status_errors"):
        replace(GET_SIGNING_KEYS, status_errors={418: "is a teapot."})
