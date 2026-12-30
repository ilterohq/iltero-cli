"""Filesystem primitives: private directories, atomic writes, guarded reads."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

import pytest

from iltero.core import fs, scratch
from iltero.core.exceptions import InvalidInputError, RecordNotSavedError, UsageError

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes, uids and symlinks")


@pytest.fixture
def home(isolated_home: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """The shared private home, with a Windows-style profile directory inside it."""
    monkeypatch.setenv("LOCALAPPDATA", str(isolated_home / "AppData" / "Local"))
    (isolated_home / "AppData" / "Local").mkdir(parents=True)
    return isolated_home


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


class TestSecureMkdir:
    @posix_only
    def test_creates_every_level_private(self, tmp_path: Path) -> None:
        fs.secure_mkdir(tmp_path / "a" / "b" / "c", base=tmp_path)
        for level in ("a", "a/b", "a/b/c"):
            assert _mode(tmp_path / level) == 0o700

    def test_existing_private_levels_are_accepted(self, tmp_path: Path) -> None:
        (tmp_path / "a").mkdir(0o700)
        fs.secure_mkdir(tmp_path / "a" / "b", base=tmp_path)
        assert (tmp_path / "a" / "b").is_dir()

    @posix_only
    def test_a_level_readable_by_others_is_refused_with_the_remedy(self, tmp_path: Path) -> None:
        (tmp_path / "a").mkdir(0o755)
        with pytest.raises(UsageError, match="chmod 700"):
            fs.secure_mkdir(tmp_path / "a" / "b", base=tmp_path)
        assert _mode(tmp_path / "a") == 0o755

    @posix_only
    def test_a_symlinked_level_is_refused(self, tmp_path: Path) -> None:
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir(0o700)
        (tmp_path / "a").symlink_to(elsewhere)
        with pytest.raises(UsageError):
            fs.secure_mkdir(tmp_path / "a" / "b", base=tmp_path)
        assert not (elsewhere / "b").exists()

    @posix_only
    def test_a_level_owned_by_another_user_is_refused(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        (tmp_path / "a").mkdir(0o700)
        other = os.geteuid() + 1
        monkeypatch.setattr(os, "geteuid", lambda: other)
        with pytest.raises(UsageError, match="owned by another user"):
            fs.secure_mkdir(tmp_path / "a", base=tmp_path)

    @posix_only
    def test_a_base_writable_by_others_must_be_sticky(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        shared = tmp_path / "shared"
        shared.mkdir()
        shared.chmod(0o777)
        other = os.geteuid() + 1
        monkeypatch.setattr(os, "geteuid", lambda: other)
        with pytest.raises(UsageError, match="no sticky bit"):
            fs.secure_mkdir(shared / "a", base=shared)
        shared.chmod(0o1777)
        with pytest.raises(UsageError, match="owned by another user"):
            fs.secure_mkdir(shared / "a", base=shared)  # the new level itself is ours, but euid is faked

    def test_windows_applies_no_posix_mode_or_uid_check(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        (tmp_path / "a").mkdir(0o755)
        monkeypatch.setattr(fs, "_IS_WINDOWS", True)
        fs.secure_mkdir(tmp_path / "a" / "b", base=tmp_path)
        assert (tmp_path / "a" / "b").is_dir()

    def test_a_reparse_point_is_refused_on_windows(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        (tmp_path / "a").mkdir(0o700)
        real = os.lstat(tmp_path / "a")

        class Reparsed:
            st_mode = real.st_mode
            st_uid = real.st_uid
            st_file_attributes = stat.FILE_ATTRIBUTE_REPARSE_POINT

        monkeypatch.setattr(fs, "_IS_WINDOWS", True)
        monkeypatch.setattr(os, "lstat", lambda _path: Reparsed())
        with pytest.raises(UsageError, match="is a link"):
            fs.secure_mkdir(tmp_path / "a", base=tmp_path)

    def test_a_file_in_the_way_is_refused(self, tmp_path: Path) -> None:
        (tmp_path / "a").write_bytes(b"")
        with pytest.raises(UsageError):
            fs.secure_mkdir(tmp_path / "a" / "b", base=tmp_path)

    def test_path_must_be_below_base(self, tmp_path: Path) -> None:
        with pytest.raises(UsageError, match="not below"):
            fs.secure_mkdir(tmp_path, base=tmp_path)
        with pytest.raises(UsageError, match="not below"):
            fs.secure_mkdir(tmp_path.parent / "x", base=tmp_path)

    def test_missing_base_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(UsageError, match="base folder"):
            fs.secure_mkdir(tmp_path / "gone" / "a", base=tmp_path / "gone")

    def test_io_failure_is_evidence_not_persisted(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        def boom(*_args: object, **_kwargs: object) -> None:
            raise OSError(30, "Read-only file system")

        monkeypatch.setattr(os, "mkdir", boom)
        with pytest.raises(RecordNotSavedError, match="Read-only"):
            fs.secure_mkdir(tmp_path / "a", base=tmp_path)


class TestResolveDirs:
    def test_default_scratch_dir_is_created_under_the_profile(self, home: Path) -> None:
        resolved = fs.resolve_scratch_dir(None, None, workspace=home / "repo", allow_scratch_in_working_tree=False)
        assert resolved == fs.default_scratch_dir()
        assert resolved.is_dir()

    @posix_only
    def test_default_works_when_home_is_a_symlink(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        real = tmp_path / "real_home"
        real.mkdir()
        link = tmp_path / "home_link"
        link.symlink_to(real)
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: link))
        resolved = fs.resolve_scratch_dir(None, None, workspace=tmp_path / "repo", allow_scratch_in_working_tree=False)
        assert resolved == real / ".iltero" / "scratch"

    def test_flag_outranks_setting(self, home: Path) -> None:
        # Under the profile, which is where Windows requires a scratch directory to be.
        base = fs.default_scratch_dir().parent
        base.mkdir(parents=True)
        resolved = fs.resolve_scratch_dir(
            base / "flag", base / "setting", workspace=home / "repo", allow_scratch_in_working_tree=False
        )
        assert resolved == base / "flag"

    def test_state_inside_the_working_tree_is_refused(self, tmp_path: Path, home: Path) -> None:
        repo = tmp_path / "repo"
        repo.mkdir()
        with pytest.raises(UsageError, match="inside the working tree"):
            fs.resolve_scratch_dir(repo / ".iltero-state", None, workspace=repo, allow_scratch_in_working_tree=False)
        assert not (repo / ".iltero-state").exists()

    def test_state_inside_the_working_tree_needs_the_explicit_flag(self, home: Path) -> None:
        repo = fs.default_scratch_dir().parent / "repo"  # under the profile, as Windows requires
        repo.mkdir(parents=True)
        resolved = fs.resolve_scratch_dir(repo / "state", None, workspace=repo, allow_scratch_in_working_tree=True)
        assert resolved == repo / "state"

    def test_missing_parent_is_a_usage_error(self, home: Path) -> None:
        # Under the profile, so Windows reaches the parent check rather than refusing the place first.
        with pytest.raises(UsageError, match="does not exist"):
            fs.resolve_scratch_dir(
                fs.default_scratch_dir().parent / "nope" / "scratch",
                None,
                workspace=home / "repo",
                allow_scratch_in_working_tree=False,
            )

    def test_windows_refuses_a_directory_outside_the_profile(
        self, tmp_path: Path, home: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(fs, "_IS_WINDOWS", True)
        with pytest.raises(UsageError, match="under the user profile"):
            fs.resolve_scratch_dir(
                tmp_path / "elsewhere" / "scratch", None, workspace=home / "repo", allow_scratch_in_working_tree=False
            )

    def test_out_dir_inside_the_scratch_dir_is_refused(self, tmp_path: Path) -> None:
        state = tmp_path / "state"
        with pytest.raises(UsageError, match="overlaps the scratch folder"):
            fs.resolve_out_dir(state / "runs" / "r1" / "out", scratch_dir=state)
        assert fs.resolve_out_dir(tmp_path / "out", scratch_dir=state) == tmp_path / "out"


@pytest.mark.real_fsync
class TestAtomicWritePrivate:
    @pytest.fixture
    def out(self, tmp_path: Path) -> Path:
        """An empty directory, so a leftover temporary file is visible."""
        out = tmp_path / "out"
        out.mkdir()
        return out

    def test_writes_content_atomically(self, out: Path) -> None:
        target = out / "run.json"
        fs.atomic_write_private(target, b"{}", durable=False)
        assert target.read_bytes() == b"{}"
        assert [p.name for p in out.iterdir()] == ["run.json"]

    @posix_only
    def test_mode_is_private_at_creation_even_when_replacing(self, tmp_path: Path) -> None:
        target = tmp_path / "run.json"
        target.write_bytes(b"old")
        target.chmod(0o644)
        fs.atomic_write_private(target, b"new", durable=False)
        assert target.read_bytes() == b"new"
        assert _mode(target) == 0o600

    def test_durable_writes_sync_the_file_and_its_directory(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        synced: list[bool] = []
        real_fsync = os.fsync
        monkeypatch.setattr(os, "fsync", lambda fd: synced.append(stat.S_ISDIR(os.fstat(fd).st_mode)) or real_fsync(fd))
        fs.atomic_write_private(tmp_path / "car.json", b"{}", durable=True)
        assert synced == ([False, True] if sys.platform != "win32" else [False])

    def test_scratch_writes_do_not_sync(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(os, "fsync", lambda fd: pytest.fail("fsync called for a scratch write"))
        fs.atomic_write_private(tmp_path / "scratch.json", b"{}", durable=False)

    def test_failure_leaves_no_temporary_file(self, out: Path) -> None:
        with pytest.raises(RecordNotSavedError):
            fs.atomic_write_private(out / "missing" / "run.json", b"{}", durable=False)
        assert list(out.iterdir()) == []

    def test_write_failure_is_reported_and_cleaned(self, out: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        def boom(_tmp: str, _target: str) -> None:
            raise OSError(28, "No space left on device")

        monkeypatch.setattr(os, "replace", boom)
        with pytest.raises(RecordNotSavedError, match="No space left"):
            fs.atomic_write_private(out / "run.json", b"{}", durable=False)
        assert list(out.iterdir()) == []

    def test_interrupt_leaves_no_temporary_file(self, out: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        def interrupted(_fd: int) -> None:
            raise KeyboardInterrupt

        monkeypatch.setattr(os, "fsync", interrupted)
        with pytest.raises(KeyboardInterrupt):
            fs.atomic_write_private(out / "run.json", b"{}", durable=True)
        assert list(out.iterdir()) == []


class TestAtomicAppendPrivate:
    def test_creates_private_and_appends(self, tmp_path: Path) -> None:
        target = tmp_path / "out.txt"
        fs.atomic_append_private(target, b"a=1\n")
        fs.atomic_append_private(target, b"b=2\n")
        assert target.read_bytes() == b"a=1\nb=2\n"
        if sys.platform != "win32":
            assert _mode(target) == 0o600

    @posix_only
    def test_an_existing_mode_is_left_alone(self, tmp_path: Path) -> None:
        target = tmp_path / "out.txt"
        target.write_bytes(b"")
        target.chmod(0o644)
        fs.atomic_append_private(target, b"x")
        assert _mode(target) == 0o644

    def test_failure_is_evidence_not_persisted(self, tmp_path: Path) -> None:
        with pytest.raises(RecordNotSavedError, match="cannot append"):
            fs.atomic_append_private(tmp_path / "missing" / "out.txt", b"x")

    @posix_only
    def test_a_link_is_refused(self, tmp_path: Path) -> None:
        real = tmp_path / "real.txt"
        real.write_bytes(b"")
        link = tmp_path / "out.txt"
        link.symlink_to(real)
        with pytest.raises(RecordNotSavedError):
            fs.atomic_append_private(link, b"x")
        assert real.read_bytes() == b""

    def test_a_directory_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(RecordNotSavedError):
            fs.atomic_append_private(tmp_path, b"x")


class TestSha256Of:
    def test_digests_a_regular_file(self, tmp_path: Path) -> None:
        target = tmp_path / "f"
        target.write_bytes(b"abc")
        assert fs.sha256_of(target) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

    @posix_only
    def test_refuses_a_link(self, tmp_path: Path) -> None:
        target = tmp_path / "f"
        target.write_bytes(b"abc")
        link = tmp_path / "l"
        link.symlink_to(target)
        with pytest.raises(InvalidInputError):
            fs.sha256_of(link)


class TestOpenRo:
    def test_reads_a_regular_file(self, tmp_path: Path) -> None:
        target = tmp_path / "plan.json"
        target.write_bytes(b"{}")
        with fs.open_ro(target) as handle:
            assert handle.read() == b"{}"

    @posix_only
    def test_a_file_owned_by_another_user_is_accepted(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Inputs are routinely written by a container step running as root."""
        target = tmp_path / "plan.json"
        target.write_bytes(b"{}")
        other = os.geteuid() + 1
        monkeypatch.setattr(os, "geteuid", lambda: other)
        with fs.open_ro(target) as handle:
            assert handle.read() == b"{}"

    @posix_only
    def test_symlink_is_refused(self, tmp_path: Path) -> None:
        real = tmp_path / "real.json"
        real.write_bytes(b"{}")
        link = tmp_path / "link.json"
        link.symlink_to(real)
        with pytest.raises(InvalidInputError, match="is a link"):
            fs.open_ro(link)

    def test_directory_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(InvalidInputError):
            fs.open_ro(tmp_path)

    def test_missing_file_is_invalid_input(self, tmp_path: Path) -> None:
        with pytest.raises(InvalidInputError, match="cannot open"):
            fs.open_ro(tmp_path / "missing.json")

    def test_file_swapped_between_check_and_open_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = tmp_path / "plan.json"
        target.write_bytes(b"{}")
        other = tmp_path / "other.json"
        other.write_bytes(b"{}")
        real_lstat = os.lstat
        monkeypatch.setattr(os, "lstat", lambda path: real_lstat(other))
        with pytest.raises(InvalidInputError, match="not a regular file"):
            fs.open_ro(target)

    def test_reparse_point_is_refused_on_windows(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        target = tmp_path / "plan.json"
        target.write_bytes(b"{}")
        real = os.lstat(target)

        class Reparsed:
            st_mode = real.st_mode
            st_dev = real.st_dev
            st_ino = real.st_ino
            st_file_attributes = stat.FILE_ATTRIBUTE_REPARSE_POINT

        monkeypatch.setattr(os, "lstat", lambda _path: Reparsed())
        with pytest.raises(InvalidInputError, match="is a link"):
            fs.open_ro(target)


class TestPurgeRun:
    def test_removes_only_the_run_directory(self, tmp_path: Path) -> None:
        run = tmp_path / "runs" / "r1"
        run.mkdir(parents=True)
        (run / "bundle").mkdir()
        (tmp_path / "runs" / "r2").mkdir()
        scratch.purge_run(tmp_path, "r1")
        assert not run.exists()
        assert (tmp_path / "runs" / "r2").is_dir()

    def test_missing_run_is_a_no_op(self, tmp_path: Path) -> None:
        scratch.purge_run(tmp_path, "never")

    @pytest.mark.parametrize("run_id", ["", ".", "..", "a/b", "r1/../r2", "/abs"])
    def test_run_id_must_be_one_component(self, tmp_path: Path, run_id: str) -> None:
        (tmp_path / "runs" / "r1").mkdir(parents=True)
        with pytest.raises(UsageError, match="single folder name"):
            scratch.purge_run(tmp_path, run_id)
        assert (tmp_path / "runs" / "r1").is_dir()

    @posix_only
    def test_a_symlinked_run_directory_is_refused(self, tmp_path: Path) -> None:
        out = tmp_path / "out"
        out.mkdir()
        (out / "car.json").write_bytes(b"{}")
        (tmp_path / "runs").mkdir()
        (tmp_path / "runs" / "r1").symlink_to(out)
        with pytest.raises(RecordNotSavedError, match="will not delete"):
            scratch.purge_run(tmp_path, "r1")
        assert (out / "car.json").exists()

    @posix_only
    def test_a_link_inside_the_run_directory_is_not_followed(self, tmp_path: Path) -> None:
        out = tmp_path / "out"
        out.mkdir()
        (out / "car.json").write_bytes(b"{}")
        run = tmp_path / "runs" / "r1"
        run.mkdir(parents=True)
        (run / "link").symlink_to(out)
        scratch.purge_run(tmp_path, "r1")
        assert not run.exists()
        assert (out / "car.json").exists()


@pytest.mark.skipif(sys.platform == "win32", reason="named pipes are POSIX")
def test_open_ro_refuses_a_named_pipe_before_opening_it(tmp_path: Path) -> None:
    pipe = tmp_path / "pipe"
    os.mkfifo(pipe)
    with pytest.raises(InvalidInputError, match="not a regular file"):
        fs.open_ro(pipe)  # would block forever if it were opened first


def test_chosen_scratch_dir_prefers_flag_then_setting_then_default(tmp_path: Path) -> None:
    assert fs.chosen_scratch_dir(tmp_path / "flag", tmp_path / "setting") == (tmp_path / "flag").resolve()
    assert fs.chosen_scratch_dir(None, tmp_path / "setting") == (tmp_path / "setting").resolve()
    assert fs.chosen_scratch_dir(None, None) == fs.default_scratch_dir().resolve()
    assert not (tmp_path / "flag").exists()


class TestEnsureOutputDir:
    def test_a_folder_that_must_be_new_is_created_once(self, tmp_path: Path) -> None:
        target = tmp_path / "out" / "attach"
        assert fs.ensure_output_dir(target, must_be_new=True) == target and target.is_dir()
        with pytest.raises(RecordNotSavedError, match="already exists"):
            fs.ensure_output_dir(target, must_be_new=True)

    def test_creates_the_directory_and_returns_it(self, tmp_path: Path) -> None:
        target = tmp_path / "out" / "artifacts"
        assert fs.ensure_output_dir(target) == target and target.is_dir()
        assert fs.ensure_output_dir(target) == target

    def test_refuses_a_file_in_its_place(self, tmp_path: Path) -> None:
        (tmp_path / "out").write_text("a file", encoding="utf-8")
        with pytest.raises(RecordNotSavedError, match="cannot create"):
            fs.ensure_output_dir(tmp_path / "out")

    @pytest.mark.skipif(sys.platform == "win32", reason="symlinks need a privilege on Windows")
    def test_refuses_a_link_in_its_place(self, tmp_path: Path) -> None:
        (tmp_path / "elsewhere").mkdir()
        (tmp_path / "out").symlink_to(tmp_path / "elsewhere")
        with pytest.raises(RecordNotSavedError, match="is a link"):
            fs.ensure_output_dir(tmp_path / "out")

    @pytest.mark.skipif(sys.platform == "win32", reason="symlinks need a privilege on Windows")
    def test_refuses_a_link_at_a_level_above_it_and_creates_nothing_beyond(self, tmp_path: Path) -> None:
        out, elsewhere = tmp_path / "out", tmp_path / "elsewhere"
        out.mkdir()
        elsewhere.mkdir()
        (out / "units").symlink_to(elsewhere)
        with pytest.raises(RecordNotSavedError, match="reached through one"):
            fs.ensure_output_dir(out / "units" / "root" / "plan")
        assert list(elsewhere.iterdir()) == []


def _empty(tmp_path: Path) -> Path:
    """A directory of its own: the shared fixtures put a home directory in ``tmp_path``."""
    directory = tmp_path / "written"
    directory.mkdir()
    return directory


@pytest.mark.real_fsync
class TestCreateNew:
    def test_writes_a_new_file_whole_with_its_mode_and_leaves_no_temporary_file(self, tmp_path: Path) -> None:
        tmp_path = _empty(tmp_path)
        target = tmp_path / "doc.json"
        fs.create_new(target, b"{}", mode=0o600)
        assert target.read_bytes() == b"{}" and [p.name for p in tmp_path.iterdir()] == ["doc.json"]
        if sys.platform != "win32":
            assert stat.S_IMODE(target.stat().st_mode) == 0o600

    def test_an_existing_file_is_never_replaced(self, tmp_path: Path) -> None:
        tmp_path = _empty(tmp_path)
        target = tmp_path / "doc.json"
        target.write_bytes(b"first")
        with pytest.raises(RecordNotSavedError, match="already exists"):
            fs.create_new(target, b"second", mode=0o600)
        assert target.read_bytes() == b"first" and [p.name for p in tmp_path.iterdir()] == ["doc.json"]

    @pytest.mark.skipif(sys.platform == "win32", reason="links are POSIX here")
    def test_a_dangling_link_is_refused_and_nothing_is_written_where_it_points(self, tmp_path: Path) -> None:
        tmp_path = _empty(tmp_path)
        target = tmp_path / "doc.json"
        target.symlink_to(tmp_path / "elsewhere")
        with pytest.raises(RecordNotSavedError, match="already exists"):
            fs.create_new(target, b"{}", mode=0o600)
        assert not (tmp_path / "elsewhere").exists()

    def test_a_write_that_fails_leaves_nothing_behind(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        tmp_path = _empty(tmp_path)

        def full(fd: int) -> None:
            raise OSError(28, "No space left on device")

        monkeypatch.setattr(fs.os, "fsync", full)
        with pytest.raises(RecordNotSavedError, match="No space left"):
            fs.create_new(tmp_path / "doc.json", b"{}", mode=0o600)
        assert list(tmp_path.iterdir()) == []


def test_a_replacement_whose_block_fails_leaves_the_old_file_and_nothing_else(tmp_path: Path) -> None:
    folder = tmp_path / "folder"
    folder.mkdir()
    target = folder / "kept.bin"
    target.write_bytes(b"old")
    with pytest.raises(ValueError, match="stop"), fs.private_replacement(target, durable=False) as handle:
        handle.write(b"new")
        raise ValueError("stop")
    assert target.read_bytes() == b"old"
    assert list(folder.iterdir()) == [target]
