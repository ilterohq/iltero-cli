"""Finding the line of Terraform code that declares a resource."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from iltero.assurance.iac.adapters.terraform import source
from iltero.assurance.iac.adapters.terraform.source import locate
from iltero.assurance.iac.tool import SourceLine
from tests.conftest import TERRAFORM_FIXTURES

SHAPES = (TERRAFORM_FIXTURES / "plan-shapes").resolve()


def _line(address: str, directory: Path = SHAPES, boundary: Path = SHAPES) -> SourceLine | None:
    return locate(directory, [address], boundary).get(address)


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def test_a_resource_is_found_at_the_first_line_of_its_block() -> None:
    assert _line("aws_s3_bucket.b") == SourceLine(SHAPES / "main.tf", 141)


def test_a_data_source_is_found_at_its_data_block() -> None:
    assert _line("data.aws_iam_policy_document.d") == SourceLine(SHAPES / "main.tf", 157)


def test_an_instance_of_count_or_for_each_is_found_at_its_block() -> None:
    assert _line("aws_s3_bucket.b[0]") == SourceLine(SHAPES / "main.tf", 141)
    assert _line('aws_s3_bucket.b["a.b[c]"]') == SourceLine(SHAPES / "main.tf", 141)


def test_a_resource_of_a_local_module_is_found_in_the_modules_folder() -> None:
    assert _line("module.p.aws_kms_key.k") == SourceLine(SHAPES / "modules" / "p" / "main.tf", 17)
    nested = "module.m[3].module.n[0].terraform_data.deep"
    assert _line(nested) == SourceLine(SHAPES / "modules" / "m" / "n" / "main.tf", 1)


def test_a_resource_of_a_remote_module_is_found_at_the_module_call(tmp_path: Path) -> None:
    main = _write(tmp_path / "main.tf", 'module "vpc" {\n  source  = "terraform-aws-modules/vpc/aws"\n}\n')
    assert _line("module.vpc.aws_vpc.this[0]", tmp_path, tmp_path) == SourceLine(main, 1)


def test_a_label_written_bare_is_found(tmp_path: Path) -> None:
    main = _write(tmp_path / "main.tf", "\nresource aws_s3_bucket logs {\n}\n")
    assert _line("aws_s3_bucket.logs", tmp_path, tmp_path) == SourceLine(main, 2)


def test_an_address_the_code_does_not_declare_has_no_line() -> None:
    assert _line("aws_s3_bucket.missing") is None
    assert _line("module.absent.aws_s3_bucket.b") is None
    assert _line("not an address") is None


def test_many_addresses_are_found_in_one_search() -> None:
    found = locate(SHAPES, ["aws_vpc.v", "aws_subnet.s", "aws_vpc.v", "aws_vpc.nowhere"], SHAPES)
    assert {address: line.line for address, line in found.items()} == {"aws_vpc.v": 82, "aws_subnet.s": 110}


def test_a_module_whose_source_leaves_the_boundary_is_found_at_its_call(tmp_path: Path) -> None:
    _write(tmp_path / "outside" / "main.tf", 'resource "aws_s3_bucket" "b" {\n}\n')
    unit = tmp_path / "repo" / "unit"
    main = _write(unit / "main.tf", 'module "x" {\n  source = "../../outside"\n}\n')
    assert _line("module.x.aws_s3_bucket.b", unit, tmp_path / "repo") == SourceLine(main, 1)


def test_a_folder_outside_the_boundary_is_not_searched(tmp_path: Path) -> None:
    _write(tmp_path / "unit" / "main.tf", 'resource "aws_s3_bucket" "b" {\n}\n')
    assert _line("aws_s3_bucket.b", tmp_path / "unit", tmp_path / "repo") is None


@pytest.mark.skipif(os.name == "nt", reason="creating a symbolic link needs a privilege on Windows")
def test_a_file_that_is_a_link_is_not_read(tmp_path: Path) -> None:
    target = _write(tmp_path / "elsewhere.txt", 'resource "aws_s3_bucket" "b" {\n}\n')
    (tmp_path / "unit").mkdir()
    (tmp_path / "unit" / "main.tf").symlink_to(target)
    assert _line("aws_s3_bucket.b", tmp_path / "unit", tmp_path) is None


def test_a_file_past_the_size_cap_is_not_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _write(tmp_path / "main.tf", 'resource "aws_s3_bucket" "b" {\n}\n')
    monkeypatch.setattr(source, "MAX_SOURCE_BYTES", 8)
    assert _line("aws_s3_bucket.b", tmp_path, tmp_path) is None


def test_a_file_that_is_not_utf_8_is_skipped(tmp_path: Path) -> None:
    (tmp_path / "a.tf").write_bytes(b"\xff\xfe")
    main = _write(tmp_path / "main.tf", 'resource "aws_s3_bucket" "b" {\n}\n')
    assert _line("aws_s3_bucket.b", tmp_path, tmp_path) == SourceLine(main, 1)


def test_a_module_block_written_on_one_line_is_followed(tmp_path: Path) -> None:
    _write(tmp_path / "main.tf", 'module "x" { source = "./x" }\n')
    inner = _write(tmp_path / "x" / "main.tf", 'resource "aws_s3_bucket" "b" {\n}\n')
    assert _line("module.x.aws_s3_bucket.b", tmp_path, tmp_path) == SourceLine(inner, 1)


def test_a_source_the_system_cannot_use_falls_back_to_the_module_call(tmp_path: Path) -> None:
    main = _write(tmp_path / "main.tf", 'module "x" {\n  source = "./a\x00b"\n}\n')
    assert _line("module.x.aws_s3_bucket.b", tmp_path, tmp_path) == SourceLine(main, 1)


@pytest.mark.skipif(os.name == "nt", reason="creating a symbolic link needs a privilege on Windows")
def test_a_module_folder_that_links_outside_the_boundary_falls_back_to_the_module_call(tmp_path: Path) -> None:
    _write(tmp_path / "outside" / "main.tf", 'resource "aws_s3_bucket" "b" {\n}\n')
    unit = tmp_path / "repo"
    main = _write(unit / "main.tf", 'module "x" {\n  source = "./x"\n}\n')
    (unit / "x").symlink_to(tmp_path / "outside", target_is_directory=True)
    assert _line("module.x.aws_s3_bucket.b", unit, unit) == SourceLine(main, 1)


def test_an_address_whose_brackets_or_quotes_do_not_close_has_no_line() -> None:
    assert _line("aws_s3_bucket.b]x") is None
    assert _line('aws_s3_bucket.b["x') is None
    assert _line("aws_s3_bucket.b[0") is None


def test_the_search_stops_reading_at_its_total_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _write(tmp_path / "a.tf", 'resource "aws_s3_bucket" "a" {\n}\n')
    _write(tmp_path / "b.tf", 'resource "aws_s3_bucket" "b" {\n}\n')
    monkeypatch.setattr(source, "MAX_SEARCH_BYTES", len((tmp_path / "a.tf").read_bytes()))
    found = locate(tmp_path, ["aws_s3_bucket.a", "aws_s3_bucket.b"], tmp_path)
    assert list(found) == ["aws_s3_bucket.a"]


def test_a_folder_reads_at_most_its_file_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _write(tmp_path / "a.tf", 'resource "aws_s3_bucket" "a" {\n}\n')
    _write(tmp_path / "b.tf", 'resource "aws_s3_bucket" "b" {\n}\n')
    monkeypatch.setattr(source, "MAX_SOURCE_FILES", 1)
    assert list(locate(tmp_path, ["aws_s3_bucket.a", "aws_s3_bucket.b"], tmp_path)) == ["aws_s3_bucket.a"]


def test_a_folder_with_too_many_entries_is_not_searched(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _write(tmp_path / "a.tf", 'resource "aws_s3_bucket" "a" {\n}\n')
    _write(tmp_path / "notes.txt", "")
    monkeypatch.setattr(source, "MAX_FOLDER_ENTRIES", 1)
    assert _line("aws_s3_bucket.a", tmp_path, tmp_path) is None
