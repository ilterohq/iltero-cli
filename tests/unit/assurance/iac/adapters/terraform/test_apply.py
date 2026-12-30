"""The apply-log adapter: the three real logs (create, a change of every kind, an errored apply) and edge cases."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, get_args

import pytest
from iltero_schemas.models.common.fields import Action
from iltero_schemas.models.iac.deployment import ApplyTiming
from iltero_schemas.models.iac.tools.terraform import TerraformApplySummary

from iltero.assurance.iac.adapters.terraform import apply as terraform_apply
from iltero.assurance.iac.adapters.terraform.apply import PLANNED_ACTIONS, load_apply_log
from iltero.assurance.iac.adapters.terraform.apply_hooks import CONTRACT_ACTIONS
from iltero.assurance.iac.adapters.terraform.name import TOOL_NAME
from iltero.assurance.iac.readings import ApplyReading
from iltero.core.exceptions import InvalidInputError
from tests.unit.assurance.iac.adapters.conftest import APPLY, apply_reading, detail

LOGS = ("create", "change", "errored")
VERSION = {"type": "version", "terraform": "1.14.0", "ui": "1.2"}


def _resource(address: str) -> dict[str, Any]:
    return {"addr": address, "module": "", "resource": address, "resource_key": None}


def _planned(address: str, action: str) -> dict[str, Any]:
    return {"type": "planned_change", "change": {"resource": _resource(address), "action": action}}


def _hook(kind: str, address: str, action: str, at: str = "2026-09-22T21:46:43.342446-04:00") -> dict[str, Any]:
    return {"@timestamp": at, "type": kind, "hook": {"resource": _resource(address), "action": action}}


def _ran(address: str, action: str) -> tuple[dict[str, Any], dict[str, Any]]:
    return _hook("apply_start", address, action), _hook("apply_complete", address, action)


def _summary(operation: str = "apply", **counts: Any) -> dict[str, Any]:
    changes = {"add": 0, "change": 0, "import": 0, "remove": 0, "operation": operation, **counts}
    return {"type": "change_summary", "changes": changes}


def _diagnostic(**fields: Any) -> dict[str, Any]:
    return {"type": "diagnostic", "diagnostic": {"severity": "error", "summary": "failed", **fields}}


def _as_terraform_writes(message: Any) -> Any:
    """A message as Terraform writes it for the person running it: first its level, then its module."""
    return {"@level": "info", "@module": "terraform.ui", **message} if isinstance(message, dict) else message


def _write(tmp_path: Path, *messages: Any, raw: str = "") -> Path:
    path = tmp_path / "apply.ndjson"
    lines = "".join(json.dumps(_as_terraform_writes(m), ensure_ascii=False) + "\n" for m in messages)
    path.write_text(lines + raw, encoding="utf-8")
    return path


# What the applied plan would say each log word needed, for tests that have no plan: it stands in for
# the plan, and a create-then-forget is the one case where it is wrong (tested on its own).
_PLAN_STAND_IN = {
    "create": frozenset({"create"}),
    "update": frozenset({"update"}),
    "delete": frozenset({"delete"}),
    "replace": frozenset({"create", "delete"}),
}


def _by_log_action(outcome: ApplyReading) -> dict[str, Any]:
    """The reading by the stand-in plan: which changes applied, errored, never started or needed nothing."""
    by_outcome: dict[str, list[str]] = {"applied": [], "errored": [], "not_attempted": [], "no_operation": []}
    for change in outcome.changes:
        by_outcome[change.outcome(_PLAN_STAND_IN.get(change.log_action, frozenset()))].append(change.address)
    return {**outcome.as_dict(), **by_outcome}


def _read(tmp_path: Path, *messages: Any, raw: str = "") -> dict[str, Any]:
    return _by_log_action(load_apply_log(_write(tmp_path, VERSION, *messages, raw=raw)))


# --- the real logs -----------------------------------------------------------------------------


def test_a_clean_apply_reads_every_created_resource_as_applied() -> None:
    reading = _by_log_action(apply_reading("create"))
    assert len(reading["applied"]) == 11 and reading["errored"] == reading["not_attempted"] == []
    assert reading["summary"] == {"added": 11, "changed": 0, "imported": 0, "removed": 0}
    assert 'module.svc["worker"].terraform_data.instance[1]' in reading["applied"]
    assert (reading["tool"], reading["tool_version"]) == ("terraform", "1.14.0")


def test_a_data_source_read_during_the_apply_is_not_a_change() -> None:
    """The real log plans the read and runs it; the reading never names it."""
    raw = (APPLY / "create.apply.ndjson").read_text(encoding="utf-8")
    assert '"addr":"data.local_file.manifest"' in raw
    assert "data.local_file.manifest" not in json.dumps(_by_log_action(apply_reading("create")))


def test_a_replacement_is_one_resource_applied_once_both_halves_completed() -> None:
    assert _by_log_action(apply_reading("change"))["applied"].count("random_password.db") == 1


def test_a_change_without_an_operation_is_listed_as_none_ran() -> None:
    """A resource taken out of management is planned with no operation; a rename and an import are not planned."""
    reading = _by_log_action(apply_reading("change"))
    assert reading["no_operation"] == ["random_id.kept_outside"] and reading["not_attempted"] == []
    assert reading["summary"] == {"added": 1, "changed": 1, "imported": 1, "removed": 4}


def test_an_errored_apply_names_what_failed_and_what_it_stopped() -> None:
    reading = _by_log_action(apply_reading("errored"))
    assert reading["applied"] == ["terraform_data.independent"]
    assert reading["errored"] == ["local_file.unwritable"]
    assert reading["not_attempted"] == ["terraform_data.after_unwritable"]
    assert reading["summary"] is None


def test_a_diagnostic_keeps_its_summary_and_never_its_detail() -> None:
    reading = _by_log_action(apply_reading("errored"))
    assert reading["diagnostics"] == [
        {"severity": "error", "summary": "Create local file error", "address": "local_file.unwritable"}
    ]
    raw = (APPLY / "errored.apply.ndjson").read_text(encoding="utf-8")
    assert "read-only file system" in raw and "read-only file system" not in json.dumps(reading)


@pytest.mark.parametrize("name", LOGS)
def test_the_reading_keeps_no_resource_id_the_log_carried(name: str) -> None:
    raw = [json.loads(line) for line in (APPLY / f"{name}.apply.ndjson").read_text(encoding="utf-8").splitlines()]
    ids = {m["hook"]["id_value"] for m in raw if "id_value" in m.get("hook", {}) and m["hook"]["id_value"] != "none"}
    kept = json.dumps(apply_reading(name).as_dict())
    assert ids and not any(value in kept for value in ids)


@pytest.mark.parametrize("name", LOGS)
def test_the_counts_and_times_are_the_contracts_own(name: str) -> None:
    outcome = apply_reading(name)
    summary = detail(outcome).summary
    assert summary is None or isinstance(summary, TerraformApplySummary)
    assert isinstance(outcome.timing, ApplyTiming) and outcome.timing.trust == "asserted"


def test_the_time_of_the_apply_is_the_logs_clock_written_in_utc() -> None:
    timing = apply_reading("errored").timing
    assert timing is not None
    assert (timing.started_at, timing.ended_at) == ("2026-09-23T01:46:44.833Z", "2026-09-23T01:46:44.844Z")


def test_a_replacement_that_forgets_its_old_object_is_applied_by_the_plans_own_actions(tmp_path: Path) -> None:
    """Terraform logs create-then-forget as ``replace`` with only a create; the applied plan says a create is all."""
    change = load_apply_log(_write(tmp_path, VERSION, _planned("a.x", "replace"), *_ran("a.x", "create"))).changes[0]
    assert change.outcome(frozenset({"create"})) == "applied"
    assert change.outcome(frozenset({"create", "delete"})) == "errored"


def test_an_operation_the_applied_plan_did_not_call_for_is_refused_never_counted(tmp_path: Path) -> None:
    """The plan says create; the log shows a delete ran. That log is not the log of this plan."""
    change = load_apply_log(_write(tmp_path, VERSION, _planned("a.x", "replace"), *_ran("a.x", "delete"))).changes[0]
    with pytest.raises(InvalidInputError, match="an operation the applied plan did not call for"):
        change.outcome(frozenset({"create"}))
    with pytest.raises(InvalidInputError, match="an operation the applied plan did not call for"):
        change.outcome(frozenset())


def test_every_log_word_has_the_contracts_word() -> None:
    assert set(CONTRACT_ACTIONS) == PLANNED_ACTIONS - {"read"}
    assert set(CONTRACT_ACTIONS.values()) == set(get_args(Action))


@pytest.mark.parametrize(
    ("log_action", "action"),
    [("remove", "forget"), ("noop", "no-op"), ("move", "no-op"), ("import", "no-op"), ("replace", "replace")],
)
def test_a_logged_change_is_named_in_the_contracts_words(tmp_path: Path, log_action: str, action: str) -> None:
    change = load_apply_log(_write(tmp_path, VERSION, _planned("a.x", log_action))).changes[0]
    assert (change.log_action, change.action) == (log_action, action)


def test_a_log_with_no_operation_has_no_time(tmp_path: Path) -> None:
    assert load_apply_log(_write(tmp_path, VERSION, _planned("a.x", "remove"))).timing is None


@pytest.mark.parametrize(
    "at",
    [
        None,
        "yesterday",
        "2026-09-22T21:46:43",
        "2026-W38-3T18:38:00Z",
        "20260916T183800Z",
        "2026-09-16T18:38:00,5Z",
        "2026-09-16T18+00:00",
        "2026-09-16T18:38:00+00:00:30",
        "2026-02-30T18:38:00Z",
    ],
    ids=["none", "not a time", "no zone", "week date", "basic", "comma", "no minutes", "offset seconds", "no such day"],
)
def test_an_operation_without_a_time_terraform_writes_is_refused(tmp_path: Path, at: Any) -> None:
    start = _hook("apply_start", "a.x", "create")
    start["@timestamp"] = at
    with pytest.raises(InvalidInputError, match="This operation has no time"):
        load_apply_log(_write(tmp_path, VERSION, _planned("a.x", "create"), start))


@pytest.mark.parametrize("name", LOGS)
def test_the_source_digest_is_over_the_exact_bytes(name: str) -> None:
    path = APPLY / f"{name}.apply.ndjson"
    assert apply_reading(name).source_digest == "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.mark.parametrize("name", LOGS)
def test_the_reading_names_terraform_as_its_tool(name: str) -> None:
    assert apply_reading(name).tool == TOOL_NAME


def test_the_outcome_prints_counts_not_addresses() -> None:
    assert "unwritable" not in repr(apply_reading("errored"))


# --- what happened to each resource --------------------------------------------------------------


def test_a_replacement_whose_create_never_started_is_errored(tmp_path: Path) -> None:
    """The delete ran and nothing replaced it: the resource is gone, which is not "applied"."""
    reading = _read(tmp_path, _planned("a.x", "replace"), *_ran("a.x", "delete"))
    assert reading["errored"] == ["a.x"] and reading["applied"] == reading["not_attempted"] == []


def test_a_replacement_whose_old_object_was_never_removed_is_errored(tmp_path: Path) -> None:
    """Create before destroy: the new object exists and the delete never ran."""
    assert _read(tmp_path, _planned("a.x", "replace"), *_ran("a.x", "create"))["errored"] == ["a.x"]


def test_an_operation_started_and_never_ended_is_errored(tmp_path: Path) -> None:
    reading = _read(tmp_path, _planned("a.x", "replace"), *_ran("a.x", "delete"), _hook("apply_start", "a.x", "create"))
    assert reading["errored"] == ["a.x"] and reading["summary"] is None


def test_a_replacement_whose_create_failed_is_errored_not_applied(tmp_path: Path) -> None:
    reading = _read(
        tmp_path,
        _planned("a.x", "replace"),
        *_ran("a.x", "delete"),
        _hook("apply_start", "a.x", "create"),
        _hook("apply_errored", "a.x", "create"),
    )
    assert reading["errored"] == ["a.x"]


def test_a_failed_data_source_read_marks_nothing_errored_and_keeps_its_diagnostic(tmp_path: Path) -> None:
    reading = _read(
        tmp_path,
        _hook("apply_start", "data.x.y", "read"),
        _hook("apply_errored", "data.x.y", "read"),
        _diagnostic(address="data.x.y"),
    )
    assert reading["errored"] == [] and reading["diagnostics"][0]["address"] == "data.x.y"


def test_a_destroy_is_read_like_an_apply(tmp_path: Path) -> None:
    reading = _read(tmp_path, _planned("a.x", "delete"), *_ran("a.x", "delete"), _summary("destroy", remove=1))
    assert reading["applied"] == ["a.x"]
    assert reading["summary"] == {"added": 0, "changed": 0, "imported": 0, "removed": 1}


# --- lines ---------------------------------------------------------------------------------------


def test_a_line_that_is_not_json_is_counted_as_noise_unless_it_carries_terraforms_mark(tmp_path: Path) -> None:
    noise = "panic: provider crashed\n{broken\n\n"
    reading = _read(tmp_path, [1, 2], raw=noise)
    assert (reading["noise_lines"], reading["damaged_lines"]) == (2, 0)
    cut = '{"@level":"info","@message":"a.x: Creation complete","@module":"terraform.ui","@timest\n'
    split = 'provider says {"@module":"terraform.ui","type":"apply_\n'
    outcome = load_apply_log(_write(tmp_path, VERSION, raw=cut + split))
    assert (detail(outcome).noise_lines, detail(outcome).damaged_lines) == (0, 2)


def test_a_cut_line_that_starts_like_a_message_is_damage_only_at_the_end(tmp_path: Path) -> None:
    """Terraform's debug log starts its lines the same way; only a stopped job cuts the last line short."""
    cut = '{"@level":"info","@message":"a.x: Creati\n'
    middle = load_apply_log(
        _write(tmp_path, VERSION, raw=cut + json.dumps(_as_terraform_writes(_planned("a.x", "create"))) + "\n")
    )
    assert (detail(middle).noise_lines, detail(middle).damaged_lines) == (1, 0)
    end = load_apply_log(_write(tmp_path, VERSION, _planned("a.x", "create"), raw=cut))
    assert (detail(end).noise_lines, detail(end).damaged_lines) == (0, 1)


def test_a_message_terraform_did_not_mark_as_its_own_is_not_read(tmp_path: Path) -> None:
    """Its debug log, or anything else mixed into the file, cannot say what the apply did."""
    foreign = {"@level": "info", "@module": "terraform", "type": "apply_start", "hook": {}}
    path = _write(tmp_path, VERSION, _planned("a.x", "create"), raw=json.dumps(foreign) + "\n")
    reading = load_apply_log(path)
    assert [change.started for change in reading.changes] == [frozenset()]
    assert (detail(reading).noise_lines, detail(reading).damaged_lines) == (0, 0)


def test_a_line_is_split_at_newlines_only(tmp_path: Path) -> None:
    """Terraform writes U+2028 and U+0085 raw inside strings; neither ends a line."""
    reading = _read(tmp_path, _diagnostic(summary="one two\u0085three"))
    assert reading["noise_lines"] == reading["damaged_lines"] == 0 and len(reading["diagnostics"]) == 1


def test_an_address_holding_a_line_break_is_refused_not_lost(tmp_path: Path) -> None:
    with pytest.raises(InvalidInputError, match="not a resource address"):
        _read(tmp_path, _planned('module.m["a\u0085b"].x.y', "create"))


def test_a_message_this_reads_nothing_from_is_not_checked(tmp_path: Path) -> None:
    """The outputs carry the user's own values, which are never kept."""
    assert _read(tmp_path, {"type": "outputs", "outputs": {"o": {"value": {"__redacted": True}}}})["applied"] == []


def test_windows_line_endings_are_read(tmp_path: Path) -> None:
    path = tmp_path / "apply.ndjson"
    messages = (VERSION, _planned("a.x", "create"))
    path.write_bytes(b"\r\n".join(json.dumps(_as_terraform_writes(m)).encode() for m in messages) + b"\r\n")
    assert _by_log_action(load_apply_log(path))["not_attempted"] == ["a.x"]


# --- diagnostics ---------------------------------------------------------------------------------


def test_a_diagnostic_summary_is_read_as_the_provider_wrote_it(tmp_path: Path) -> None:
    """Redaction has to see the whole text. It is cleaned and cut only when it is kept."""
    written = "\x1b]0;x\x07" + "s" * 2000
    assert _read(tmp_path, _diagnostic(summary=written))["diagnostics"][0]["summary"] == written


def test_diagnostics_past_the_cap_are_counted_not_kept(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(terraform_apply, "MAX_DIAGNOSTICS", 2)
    reading = _read(tmp_path, *[_diagnostic() for _ in range(5)])
    assert len(reading["diagnostics"]) == 2 and reading["diagnostics_dropped"] == 3


def test_every_error_is_counted_the_dropped_ones_too_and_no_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(terraform_apply, "MAX_DIAGNOSTICS", 1)
    warnings = [_diagnostic(severity="warning") for _ in range(3)]
    reading = _read(tmp_path, *warnings, _diagnostic(), _diagnostic())
    assert (reading["errors_reported"], reading["diagnostics_dropped"]) == (2, 4)


@pytest.mark.parametrize(
    ("capture", "summary", "errors", "unfinished"),
    [("interrupted", False, 3, 0), ("killed", False, 0, 1), ("warning", True, 0, 0), ("output-error", False, 1, 0)],
    ids=["an interrupt", "a kill", "a warning only", "an output that failed"],
)
def test_a_real_log_ends_with_its_counts_or_its_errors_unless_it_was_cut(
    capture: str, summary: bool, errors: int, unfinished: int
) -> None:
    """Terraform 1.14.0 stopped by SIGINT ends with its errors; stopped by SIGKILL, with neither."""
    log = apply_reading(capture)
    found = (detail(log).summary is not None, detail(log).errors_reported)
    assert (*found, sum(change.unfinished for change in log.changes)) == (summary, errors, unfinished)


# --- refused -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("messages", "message"),
    [
        ((_summary(), _diagnostic()), "both the counts of a finished apply and an error"),
        ((_planned("a.x", "create"), _diagnostic(), *_ran("a.x", "create")), "This operation comes after an error"),
        ((_summary("plan"),), "the log of a plan, not of an apply"),
        ((_summary(add=-1),), "changes.add: This value is not a count"),
        ((_summary(add=True),), "changes.add: This value is not a count"),
        ((_summary(), _summary()), "The log has a second change summary"),
        (
            (_planned("a.x", "create"), *_ran("a.x", "create"), _summary()),
            "added count does not match what the log shows",
        ),
        ((_planned("a.x", "create"), _summary(add=1)), "added count does not match what the log shows"),
        ((_planned("a.x", "delete"), *_ran("a.x", "delete"), _summary(remove=2)), "removed count does not match what"),
        ((_hook("apply_start", "a.x", "create"),), "The plan did not call for"),
        ((_planned("a.x", "remove"), _hook("apply_start", "a.x", "create")), "The plan did not call for"),
        ((_planned("a.x", "create"), _hook("apply_start", "a.x", "delete")), "The plan did not call for"),
        ((_planned("a.x", "create"), _hook("apply_start", "a.x", "noop")), "The plan did not call for"),
        ((_planned("a.x", "create"), _hook("apply_complete", "a.x", "create")), "ended that was not running"),
        ((_planned("a.x", "create"), _hook("apply_errored", "a.x", "create")), "ended that was not running"),
        ((_planned("a.x", "create"), *_ran("a.x", "create"), _hook("apply_complete", "a.x", "create")), "not running"),
        ((_planned("a.x", "create"), *_ran("a.x", "create"), _hook("apply_start", "a.x", "create")), "started twice"),
        ((_planned("a.x", "create"), _planned("a.x", "remove")), "This is a second planned change for one resource"),
        ((_planned("a.x", "rename"),), "not an action Terraform plans"),
        ((_planned("a\x00x", "create"),), "not a resource address"),
        ((_planned("x" * 2049, "create"),), "not a resource address"),
        (({"type": "planned_change", "change": {"resource": {"addr": 7}, "action": "create"}},), "address"),
        (({"type": "planned_change", "change": {"resource": _resource("a.x")}},), "action: This value is missing"),
        (({"type": "planned_change", "change": []},), "not an object"),
        ((_diagnostic(severity="fatal"),), "not a diagnostic Terraform writes"),
        (({"type": "diagnostic", "diagnostic": {"severity": "error"}},), "not a diagnostic Terraform writes"),
        ((_diagnostic(summary=5),), "summary: This value is not a string"),
        ((_diagnostic(address="a\x00x"),), "not a resource address"),
        ((_planned("a.x", "create"), {**_planned("a.y", "create"), "__redacted": True}), "reserved for redaction"),
        ((VERSION,), "The log has a second version message"),
    ],
    ids=[
        "counts and an error",
        "operation after an error",
        "plan log",
        "negative count",
        "boolean count",
        "two summaries",
        "summary short of the log",
        "summary beyond the log",
        "removed beyond the log",
        "unplanned operation",
        "operation on a forget",
        "wrong operation",
        "no-op operation",
        "completed without starting",
        "errored without starting",
        "completed twice",
        "started twice",
        "planned twice",
        "unknown action",
        "control character",
        "long address",
        "address not a string",
        "no action",
        "change not an object",
        "unknown severity",
        "no summary",
        "summary not a string",
        "diagnostic address",
        "marker key",
        "two versions",
    ],
)
def test_a_log_this_cannot_read_honestly_is_refused(tmp_path: Path, messages: tuple[Any, ...], message: str) -> None:
    with pytest.raises(InvalidInputError, match=message):
        _read(tmp_path, *messages)


@pytest.mark.parametrize(
    ("first", "message"),
    [
        (_planned("a.x", "create"), "does not open with Terraform's version message"),
        ({**VERSION, "ui": "2.0"}, "log format version is not supported"),
        ({**VERSION, "ui": "1.2\x1b[31m"}, "log format version is not supported"),
        ({**VERSION, "terraform": "1.14\x1b[31m"}, "not plain text"),
    ],
    ids=["no version", "ui major", "ui not plain", "version not plain"],
)
def test_a_log_that_does_not_open_as_terraform_writes_one_is_refused(
    tmp_path: Path, first: dict[str, Any], message: str
) -> None:
    with pytest.raises(InvalidInputError, match=message):
        load_apply_log(_write(tmp_path, first))


def test_an_empty_log_is_refused(tmp_path: Path) -> None:
    with pytest.raises(InvalidInputError, match="does not open with Terraform's version message"):
        load_apply_log(_write(tmp_path))


def test_a_key_given_twice_in_one_message_is_refused(tmp_path: Path) -> None:
    with pytest.raises(InvalidInputError, match="A key appears twice"):
        _read(tmp_path, raw='{"type":"apply_errored","type":"apply_complete"}\n')


@pytest.mark.parametrize("depth", [300, 100_000], ids=["past the guard", "past the parser"])
def test_a_line_nested_too_deep_is_refused(tmp_path: Path, depth: int) -> None:
    raw = '{"@module":"terraform.ui","type":"diagnostic","diagnostic":' + "[" * depth + "]" * depth + "}\n"
    with pytest.raises(InvalidInputError, match="nested"):
        _read(tmp_path, raw=raw)


def test_a_log_that_is_not_utf8_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "apply.ndjson"
    path.write_bytes(json.dumps(_as_terraform_writes(VERSION)).encode() + b"\n\xff\xfe\n")
    with pytest.raises(InvalidInputError, match="not UTF-8"):
        load_apply_log(path)


def test_a_log_past_its_byte_cap_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(terraform_apply, "MAX_APPLY_LOG_BYTES", 64)
    with pytest.raises(InvalidInputError, match="larger than 64 bytes"):
        _read(tmp_path, _planned("a.x", "create"))


def test_a_log_past_its_line_cap_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(terraform_apply, "MAX_APPLY_LOG_LINES", 3)
    with pytest.raises(InvalidInputError, match="more than 3 lines"):
        _read(tmp_path, raw="\n\n\n\n")


def test_a_log_planning_more_changes_than_the_contract_holds_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(terraform_apply, "MAX_RESOURCES", 1)
    with pytest.raises(InvalidInputError, match="more than 1 planned changes"):
        _read(tmp_path, _planned("a.x", "create"), _planned("a.y", "create"))


@pytest.mark.parametrize(
    "at",
    ["0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00", "1999-12-31T23:59:59Z"],
    ids=["before year one", "after the last year", "before the window"],
)
def test_an_operation_at_a_time_no_apply_can_have_run_is_refused(tmp_path: Path, at: str) -> None:
    start = _hook("apply_start", "a.x", "create", at=at)
    with pytest.raises(InvalidInputError, match="This operation has (a time at which no apply|no time)"):
        load_apply_log(_write(tmp_path, VERSION, _planned("a.x", "create"), start))


def test_an_operation_that_ended_before_it_started_is_refused(tmp_path: Path) -> None:
    start = _hook("apply_start", "a.x", "create", at="2026-09-22T21:46:43.5-04:00")
    end = _hook("apply_complete", "a.x", "create", at="2026-09-22T21:46:43.4-04:00")
    with pytest.raises(InvalidInputError, match="ended before it started"):
        load_apply_log(_write(tmp_path, VERSION, _planned("a.x", "create"), start, end))
