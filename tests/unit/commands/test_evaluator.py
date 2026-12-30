"""``iltero evaluator pin``: the pinned evaluator release for a platform, as one checked line or as JSON."""

from __future__ import annotations

import dataclasses
import json
import re
import sys

import pytest
from iltero_schemas.opa import OPA_RELEASE_PIN

from iltero import cli
from iltero.assurance.evaluation import pin as pin_module
from iltero.core.exceptions import EvaluatorError, IntegrityError
from iltero.core.exit_codes import ExitCode

LINE = re.compile(r"v\d+\.\d+\.\d+ [a-z0-9_.]+ [0-9a-f]{64}\n")


def _pin(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, str, str]:
    monkeypatch.setattr(sys, "argv", ["iltero", "evaluator", "pin", *argv])
    code = cli._run()
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_the_text_output_is_one_line_of_the_three_fields(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = _pin(monkeypatch, capsys, "--platform", "linux-x86_64")
    binary = OPA_RELEASE_PIN.binaries["linux-x86_64"]
    assert code == ExitCode.OK
    assert out == f"{OPA_RELEASE_PIN.release_tag} {binary.asset} {binary.sha256}\n"
    assert LINE.fullmatch(out)


def test_a_narrow_terminal_does_not_wrap_the_line(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("COLUMNS", "40")
    _, out, _ = _pin(monkeypatch, capsys, "--platform", "linux-aarch64")
    assert out.count("\n") == 1 and LINE.fullmatch(out)


def test_without_a_platform_it_prints_this_machine_s_pin(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(pin_module, "host_platform", lambda: "linux-aarch64")
    code, out, _ = _pin(monkeypatch, capsys)
    assert code == ExitCode.OK and out.split()[1] == OPA_RELEASE_PIN.binaries["linux-aarch64"].asset


def test_the_json_output_names_the_four_fields(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, _ = _pin(monkeypatch, capsys, "--platform", "windows-x86_64", "--format", "json")
    binary = OPA_RELEASE_PIN.binaries["windows-x86_64"]
    assert code == ExitCode.OK
    assert json.loads(out) == {
        "platform": "windows-x86_64",
        "release_tag": OPA_RELEASE_PIN.release_tag,
        "asset": binary.asset,
        "sha256": binary.sha256,
    }


def test_a_platform_the_pin_does_not_name_is_a_usage_error_that_lists_the_platforms(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, err = _pin(monkeypatch, capsys, "--platform", "solaris-sparc")
    assert code == ExitCode.USAGE_ERROR and out == ""
    assert all(platform in err for platform in OPA_RELEASE_PIN.binaries)


def test_a_machine_the_pin_does_not_cover_is_a_usage_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def unknown() -> str:
        raise pin_module.EvaluatorError("no pinned opa release for this platform: SunOS sparc")

    monkeypatch.setattr(pin_module, "host_platform", unknown)
    code, out, err = _pin(monkeypatch, capsys)
    assert code == ExitCode.USAGE_ERROR and out == "" and "--platform" in err


def test_a_contract_that_differs_from_its_file_list_prints_nothing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def changed() -> None:
        raise IntegrityError("the installed iltero-schemas does not match its own file list")

    monkeypatch.setattr(pin_module, "contract_identity", changed)
    code, out, _ = _pin(monkeypatch, capsys, "--platform", "linux-x86_64")
    assert code == ExitCode.INTEGRITY_FAILED and out == ""


@pytest.mark.parametrize("output_format", ["text", "json"])
@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("release_tag", "v1.20.2 extra"),
        ("asset", "opa;rm -rf"),
        ("asset", "../opa"),
        ("asset", ".opa"),
        ("asset", "opa..exe"),
        ("sha256", "abc"),
    ],
)
def test_a_field_of_the_wrong_shape_prints_nothing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], field: str, value: str, output_format: str
) -> None:
    binary = OPA_RELEASE_PIN.binaries["linux-x86_64"]
    if field == "release_tag":
        pin = dataclasses.replace(OPA_RELEASE_PIN, release_tag=value)
    else:
        pin = dataclasses.replace(
            OPA_RELEASE_PIN, binaries={"linux-x86_64": dataclasses.replace(binary, **{field: value})}
        )
    monkeypatch.setattr(pin_module, "OPA_RELEASE_PIN", pin)
    code, out, _ = _pin(monkeypatch, capsys, "--platform", "linux-x86_64", "--format", output_format)
    assert code == ExitCode.INTEGRITY_FAILED and out == ""


def test_every_pinned_asset_has_the_expected_shape() -> None:
    assert all(pin_module.FIELD_SHAPES["asset"].fullmatch(binary.asset) for binary in OPA_RELEASE_PIN.binaries.values())


def test_a_contract_with_no_installed_metadata_exits_4_and_prints_nothing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def unidentified() -> None:
        raise EvaluatorError("iltero-schemas has no installed metadata, so a record cannot name it")

    monkeypatch.setattr(pin_module, "contract_identity", unidentified)
    code, out, _ = _pin(monkeypatch, capsys, "--platform", "linux-x86_64")
    assert code == ExitCode.EVALUATOR_ERROR and out == ""
