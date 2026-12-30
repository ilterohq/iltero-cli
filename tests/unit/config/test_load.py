"""Finding and reading the project configuration."""

from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path

import pytest

from iltero.config import load as load_mod
from iltero.config.load import find_config, load, load_found, parse_yaml, project_root_of
from iltero.core import fs
from iltero.core.exceptions import UsageError

GOOD_YAML = """\
version: 1
iac_tool: terraform
assertions:
  paths: [./assertions]
  include_starter_assertions: false
  custom_policies: []
  scanner_check_mapping: scanner-check-mapping.yaml
  iac_scanner_requirements: []
  image_scanner_requirements: []
  local_exceptions: null
  values_known_after_deployment: postpone
redaction:
  additional_paths: []
  exempt_paths: []
environments:
  production: {git_ref: {type: branch, name: main}}
stages: {out_of_scope: []}
"""

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="symlinks")


def _write(root: Path, text: str = GOOD_YAML) -> Path:
    (root / ".iltero").mkdir(parents=True, exist_ok=True)
    path = root / ".iltero" / "config.yml"
    path.write_text(text, encoding="utf-8")
    return path


@pytest.fixture(autouse=True)
def _profile(isolated_home: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("LOCALAPPDATA", str(isolated_home / "AppData" / "Local"))
    (isolated_home / "AppData" / "Local").mkdir(parents=True)
    return isolated_home


class TestFind:
    def test_found_at_the_start(self, tmp_path: Path) -> None:
        _write(tmp_path / "repo")
        assert find_config(tmp_path / "repo") == (tmp_path / "repo").resolve()

    def test_found_above_the_start(self, tmp_path: Path) -> None:
        _write(tmp_path / "repo")
        deep = tmp_path / "repo" / "infra" / "units" / "net"
        deep.mkdir(parents=True)
        assert find_config(deep) == (tmp_path / "repo").resolve()

    def test_nearest_wins(self, tmp_path: Path) -> None:
        _write(tmp_path / "repo")
        _write(tmp_path / "repo" / "unit")
        (tmp_path / "repo" / "unit" / "sub").mkdir()
        assert find_config(tmp_path / "repo" / "unit" / "sub") == (tmp_path / "repo" / "unit").resolve()

    def test_absent(self, tmp_path: Path) -> None:
        (tmp_path / "repo").mkdir()
        assert find_config(tmp_path / "repo") is None

    def test_a_missing_start_is_a_usage_error(self, tmp_path: Path) -> None:
        with pytest.raises(UsageError, match="cannot search"):
            find_config(tmp_path / "nope")

    def test_the_walk_stops_at_the_repository_root(self, tmp_path: Path) -> None:
        """A configuration above the checkout never governs it."""
        _write(tmp_path)
        repo = tmp_path / "repo"
        (repo / ".git").mkdir(parents=True)
        (repo / "sub").mkdir()
        assert find_config(repo / "sub") is None

    def test_a_git_file_marks_a_worktree_root_too(self, tmp_path: Path) -> None:
        _write(tmp_path)
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".git").write_text("gitdir: elsewhere\n")
        assert find_config(repo) is None

    @pytest.mark.parametrize("local", ["outside", "inside"], ids=["app data outside home", "app data inside home"])
    def test_the_walk_never_reaches_the_home_directory(
        self, tmp_path: Path, _profile: Path, local: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The home directory holds no project, whatever platform the tool's own state lives under.

        On Windows the tool's state lives under ``%LOCALAPPDATA%``, which is not the home directory, so the
        walk must stop at home itself. Pretending to be Windows makes that visible on every platform.
        """
        monkeypatch.setattr(fs, "_IS_WINDOWS", True)
        app_data = tmp_path / "elsewhere" if local == "outside" else _profile / "AppData" / "Local"
        monkeypatch.setenv("LOCALAPPDATA", str(app_data))
        _write(_profile)
        work = _profile / "work" / "repo"
        work.mkdir(parents=True)
        assert find_config(work) is None


class TestProjectRoot:
    def test_root_of_a_well_placed_file(self, tmp_path: Path) -> None:
        assert project_root_of(tmp_path / "repo" / ".iltero" / "config.yml") == tmp_path / "repo"

    @pytest.mark.parametrize("name", ["iltero.yml", "config/config.yml", ".iltero/other.yml"])
    def test_other_layouts_are_refused(self, tmp_path: Path, name: str) -> None:
        with pytest.raises(UsageError, match=r"\.iltero/config\.yml"):
            project_root_of(tmp_path / name)


class TestLoad:
    def test_loads_and_reports_root_and_digest(self, tmp_path: Path) -> None:
        path = _write(tmp_path)
        loaded = load(tmp_path)
        assert loaded.root == tmp_path.resolve()
        assert loaded.path == path
        assert loaded.digest == "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
        assert loaded.config.assertions.paths == ["./assertions"]

    def test_missing_file_is_a_usage_error(self, tmp_path: Path) -> None:
        with pytest.raises(UsageError):
            load(tmp_path)

    def test_malformed_yaml_names_the_file(self, tmp_path: Path) -> None:
        _write(tmp_path, "environments: [not: valid\n")
        with pytest.raises(UsageError, match="not valid YAML"):
            load(tmp_path)

    def test_schema_error_names_the_file_and_the_key(self, tmp_path: Path) -> None:
        _write(tmp_path, GOOD_YAML.replace("type: branch", "type: release").replace("production", "prod"))
        with pytest.raises(UsageError, match=r"config\.yml: environments\.prod\.git_ref\.type: Input should be"):
            load(tmp_path)

    def test_non_mapping_top_level_is_refused(self, tmp_path: Path) -> None:
        _write(tmp_path, "- just\n- a list\n")
        with pytest.raises(UsageError, match="top level of the file must be a mapping"):
            load(tmp_path)

    def test_oversized_file_is_refused(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _write(tmp_path)
        monkeypatch.setattr(load_mod, "MAX_CONFIG_BYTES", 64)
        with pytest.raises(UsageError, match="larger than 64 bytes"):
            load(tmp_path)

    @posix_only
    def test_symlinked_config_file_is_a_usage_error(self, tmp_path: Path) -> None:
        real = _write(tmp_path / "real")
        (tmp_path / ".iltero").mkdir()
        (tmp_path / ".iltero" / "config.yml").symlink_to(real)
        with pytest.raises(UsageError, match="is a link"):
            load(tmp_path)

    @posix_only
    def test_symlinked_config_directory_is_refused(self, tmp_path: Path) -> None:
        _write(tmp_path / "elsewhere")
        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / ".iltero").symlink_to(tmp_path / "elsewhere" / ".iltero")
        with pytest.raises(UsageError, match="is a link"):
            load(repo)


class TestParseYaml:
    @pytest.mark.parametrize("text", [b"a: &x [1, 2]\nb: *x\n", b"a: &x 1\n"])
    def test_anchors_and_aliases_are_refused(self, text: bytes) -> None:
        """An alias needs an anchor; refusing anchors closes both."""
        with pytest.raises(UsageError, match="not allowed"):
            parse_yaml(text, source="t")

    def test_repeated_keys_are_refused(self) -> None:
        """The last value would silently win, redirecting an environment a reviewer read."""
        with pytest.raises(UsageError, match="repeated"):
            parse_yaml(b"environments:\n  production: 1\n  staging: 2\n  production: 3\n", source="t")

    def test_merge_keys_are_refused(self) -> None:
        """A merge key injects a mapping without an alias; it is not plain data."""
        with pytest.raises(UsageError):
            parse_yaml(b"environments:\n  <<: {production: 1}\n", source="t")

    def test_complex_keys_are_a_usage_error_not_a_crash(self) -> None:
        with pytest.raises(UsageError, match="not a plain value"):
            parse_yaml(b"? [a, b]\n: x\n", source="t")

    def test_custom_tags_are_refused(self) -> None:
        with pytest.raises(UsageError):
            parse_yaml(b"a: !!python/object/apply:os.system ['true']\n", source="t")

    def test_deep_nesting_is_refused_not_a_crash(self) -> None:
        with pytest.raises(UsageError):
            parse_yaml(b"[" * 20000 + b"]" * 20000, source="t")

    def test_plain_data_parses(self) -> None:
        assert parse_yaml(b"a: [1, two]\n", source="t") == {"a": [1, "two"]}


def test_nothing_in_the_loader_writes(tmp_path: Path) -> None:
    _write(tmp_path)
    before = sorted(os.listdir(tmp_path / ".iltero"))
    load(tmp_path)
    assert sorted(os.listdir(tmp_path / ".iltero")) == before


class TestPlantedConfig:
    """A configuration the walk finds outside every repository could have been placed by someone else."""

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX ownership; Windows relies on the profile access list")
    def test_a_config_every_user_may_write_is_refused(self, tmp_path: Path) -> None:
        config = _write(tmp_path / "loose")
        config.chmod(0o646)
        with pytest.raises(UsageError, match="every user may write to it"):
            load_found(tmp_path / "loose")

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX ownership; Windows relies on the profile access list")
    @pytest.mark.parametrize("owned", ["the file", "its folder"])
    def test_a_config_another_user_owns_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, owned: str
    ) -> None:
        """Both the file, as opened, and its ``.iltero`` folder are checked."""
        config = _write(tmp_path / "loose")
        foreign = os.lstat(config if owned == "the file" else config.parent).st_ino
        real = fs.writable_by_another_user
        monkeypatch.setattr(load_mod, "writable_by_another_user", lambda st: st.st_ino == foreign or real(st))
        with pytest.raises(UsageError, match="another user owns it"):
            load_found(tmp_path / "loose")

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions; Windows relies on the profile access list")
    def test_a_git_folder_in_a_folder_open_to_every_user_does_not_make_a_repository(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Anyone may create ``/tmp/.git``, so it cannot switch the check off for a configuration in ``/tmp``."""
        shared = tmp_path / "shared"
        _write(shared)
        (shared / ".git").mkdir()
        shared.chmod(0o1777)
        monkeypatch.setattr(fs, "_current_uid", lambda: os.lstat(tmp_path).st_uid + 1)
        with pytest.raises(UsageError, match="another user owns it"):
            load_found(shared)

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions; Windows relies on the profile access list")
    def test_a_project_folder_every_user_may_rewrite_is_refused_unless_sticky(self, tmp_path: Path) -> None:
        """Anyone could swap the ``.iltero`` folder of an open, non-sticky folder; a sticky one keeps it the owner's."""
        _write(tmp_path / "loose")
        (tmp_path / "loose").chmod(0o777)
        with pytest.raises(UsageError, match="every user may replace what is in it"):
            load_found(tmp_path / "loose")
        (tmp_path / "loose").chmod(0o1777)
        assert load_found(tmp_path / "loose") is not None

    def test_a_config_in_a_repository_came_with_the_checkout(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A checkout is often written by another user than the one who runs the tool; its digest is recorded."""
        repo = tmp_path / "repo"
        _write(repo)
        (repo / ".git").mkdir()
        monkeypatch.setattr(fs, "_current_uid", lambda: os.lstat(tmp_path).st_uid + 1)
        assert load_found(repo) is not None

    def test_an_explicit_config_is_the_users_choice(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """``--config`` names a file on purpose, so it is read whoever owns it."""
        _write(tmp_path / "loose")
        monkeypatch.setattr(fs, "_current_uid", lambda: os.lstat(tmp_path).st_uid + 1)
        assert load(tmp_path / "loose").digest.startswith("sha256:")

    def test_the_walk_stops_before_the_filesystem_root(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Anyone may create a directory at the root of a Windows drive, so no configuration is read there."""
        monkeypatch.setattr(load_mod, "user_home", lambda: tmp_path / "not-on-the-way")
        probed: list[Path] = []
        real_is_file = Path.is_file

        def is_file(path: Path) -> bool:
            probed.append(path)
            return real_is_file(path)

        monkeypatch.setattr(Path, "is_file", is_file)
        work = tmp_path / "loose" / "project"
        work.mkdir(parents=True)
        find_config(work)
        root = Path(work.resolve().anchor)
        assert probed and all(path.parent.parent != root for path in probed)
