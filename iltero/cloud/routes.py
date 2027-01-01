"""Every server route the CLI calls, and the list of them the server's own tests compare with the server.

The list names each route's method, path and credential, the models of its
URL query, its body and its answer, the multipart form of a route that may send
files beside its document, and the statuses the CLI handles. Each model the server
owns appears once, under ``models``, as its JSON Schema without descriptions,
so a change of wording does not change the list. A model of the shared
contract package is named by its import path instead: both sides install that
package, and comparing it is that package's own check. The list holds only
the routes the CLI calls.
"""

from __future__ import annotations

import json
from typing import Any, Final, get_args

from pydantic import BaseModel
from pydantic.json_schema import models_json_schema

from iltero.cloud.bundles import GET_BUNDLE
from iltero.cloud.cited_scan_file import GET_CITED_SCAN_FILE
from iltero.cloud.iac.applied_identities import GET_APPLIED_IDENTITIES
from iltero.cloud.iac.runtime_routes import GET_RUNTIME_RECORD_ANSWER, UPLOAD_RUNTIME_FILE, UPLOAD_RUNTIME_RECORD
from iltero.cloud.multipart import BODY_MEDIA_TYPE
from iltero.cloud.record_files import RECORD_PART
from iltero.cloud.reply import GET_REPLY
from iltero.cloud.route import Route
from iltero.cloud.runs.close import CLOSE_RUN
from iltero.cloud.runs.statement import GET_RUN_STATEMENT
from iltero.cloud.runs.token import RUN_TOKEN
from iltero.cloud.scanner_check_mapping import GET_SCANNER_CHECK_MAPPING
from iltero.cloud.signing_keys_file import GET_SIGNING_KEYS
from iltero.cloud.upload_routes import UPLOAD_EVENTS, UPLOAD_RECORD, UPLOAD_RESOURCE_IDENTITIES

ROUTES: Final[tuple[Route[Any, Any, Any, Any], ...]] = (
    RUN_TOKEN,
    GET_BUNDLE,
    GET_SCANNER_CHECK_MAPPING,
    GET_APPLIED_IDENTITIES,
    GET_REPLY,
    GET_CITED_SCAN_FILE,
    UPLOAD_EVENTS,
    UPLOAD_RESOURCE_IDENTITIES,
    UPLOAD_RECORD,
    UPLOAD_RUNTIME_FILE,
    UPLOAD_RUNTIME_RECORD,
    GET_RUNTIME_RECORD_ANSWER,
    CLOSE_RUN,
    GET_RUN_STATEMENT,
    GET_SIGNING_KEYS,
)
# The version of the list's own layout. It changes only when the layout does.
ROUTE_LIST_VERSION: Final = 4
# The package whose models the list names by import path.
_CONTRACT_PACKAGE: Final = "iltero_schemas"
# What a route's model reference points into.
_MODELS_REF: Final = "#/models/{model}"
# Words a schema uses to describe itself to a person. They are left out of the list.
_PROSE_KEYS: Final = frozenset({"title", "description"})


def route_list() -> dict[str, Any]:
    """The list of routes, as the committed file holds it."""
    models: list[type[BaseModel]] = []
    for route in ROUTES:
        parts = (
            route.query,
            route.request,
            None if route.answer_is_file else route.answer,
            *route.other_answers.values(),
            None if route.with_files is None else route.with_files.answer,
        )
        models += [model for model in parts if model is not None and model not in models]
    _, schema = models_json_schema([(model, "validation") for model in models], ref_template=_MODELS_REF)
    return {
        "version": ROUTE_LIST_VERSION,
        "paths_are_relative_to": "ILTERO_API_URL",
        "routes": [
            {
                "name": route.name,
                "method": route.method,
                "path": route.path,
                "credential": route.credential.kind,
                "query": None if route.query is None else _MODELS_REF.format(model=route.query.__name__),
                "request": None if route.request is None else _MODELS_REF.format(model=route.request.__name__),
                "answer": None if route.answer_is_file else _MODELS_REF.format(model=route.answer.__name__),
                "answer_is_file": route.answer_is_file,
                "with_files": None
                if route.with_files is None
                else {
                    "content_type": BODY_MEDIA_TYPE,
                    "first_part": RECORD_PART,
                    "answer": _MODELS_REF.format(model=route.with_files.answer.__name__),
                    "max_parts": route.with_files.max_parts,
                    "max_body_bytes": route.with_files.max_body_bytes,
                },
                "other_answers": {
                    str(status): _MODELS_REF.format(model=model.__name__)
                    for status, model in sorted(route.other_answers.items())
                },
                "success": route.success,
                "statuses": sorted(route.statuses),
            }
            for route in sorted(ROUTES, key=lambda route: route.name)
        ],
        "models": _server_owned(_without_prose(schema["$defs"]), models),
    }


def _server_owned(defs: dict[str, Any], roots: list[type[BaseModel]]) -> dict[str, Any]:
    """``defs`` with each contract model replaced by its import path, and the models only those reach left out."""
    contract = {cls.__name__: f"{cls.__module__}.{cls.__qualname__}" for cls in _reachable(roots)}
    contract = {name: path for name, path in contract.items() if path.startswith(f"{_CONTRACT_PACKAGE}.")}
    named = {name: ({"contract_model": contract[name]} if name in contract else body) for name, body in defs.items()}
    kept: set[str] = set()
    pending = [root.__name__ for root in roots]
    while pending:
        name = pending.pop()
        if name in kept or name not in named:
            continue
        kept.add(name)
        pending.extend(_refs(named[name]))
    return {name: named[name] for name in sorted(kept)}


def _reachable(roots: list[type[BaseModel]]) -> set[type[BaseModel]]:
    """Every model class ``roots`` reach through their fields, the roots included."""
    seen: set[type[BaseModel]] = set()
    pending: list[Any] = list(roots)
    while pending:
        item = pending.pop()
        if isinstance(item, type) and issubclass(item, BaseModel):
            if item in seen:
                continue
            seen.add(item)
            pending.extend(field.annotation for field in item.model_fields.values())
        pending.extend(get_args(item))
    return seen


def _refs(node: Any) -> list[str]:
    """The names of the models ``node`` refers to."""
    if isinstance(node, dict):
        ref = node.get("$ref")
        found = [ref.rsplit("/", 1)[1]] if isinstance(ref, str) else []
        return found + [name for value in node.values() for name in _refs(value)]
    if isinstance(node, list):
        return [name for item in node for name in _refs(item)]
    return []


def route_list_text() -> str:
    """The list as the committed file's text: sorted keys, two-space indents, one final line break."""
    return json.dumps(route_list(), indent=2, sort_keys=True) + "\n"


def _without_prose(node: Any) -> Any:
    """``node`` with every schema's title and description left out. A property that is named so is kept."""
    if isinstance(node, dict):
        return {
            key: _without_prose(value)
            for key, value in node.items()
            if not (key in _PROSE_KEYS and isinstance(value, str))
        }
    if isinstance(node, list):
        return [_without_prose(item) for item in node]
    return node
