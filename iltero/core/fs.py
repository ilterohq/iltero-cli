"""Filesystem primitives every write and every untrusted read goes through.

Scratch files live under a per-user directory, never in
the working tree: a checked-out repository is input, and a runner's workspace
is shared with whatever the previous job left behind. Private directories are
created one level at a time with restrictive permissions and each level is
checked as it is on disk; files are written to a temporary name with
restrictive mode at creation and renamed into place, so a reader never sees a
partial file and there is no window where the file is world-readable.

What "restrictive" means differs by platform, and the level reached is
recorded in provenance:

* ``posix`` — mode ``0700`` directories and ``0600`` files, owned by the
  current user, each level opened without following links.
* ``windows_profile_acl`` — scratch directories are required to be
  under the user's profile, so they inherit its access control list; reparse
  points (the Windows equivalent of a symlink) are refused. No ACL is read
  and there is no user-id check.

An environment that fails these checks is refused, never repaired: a
directory that is readable by others is reported with the remedy and exits
as a usage error, because the condition is deterministic and retrying cannot
clear it.
"""

from __future__ import annotations

import hashlib
import os
import stat
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path, PureWindowsPath
from typing import BinaryIO, Literal

from iltero.core.exceptions import InvalidInputError, RecordNotSavedError, UsageError

_HASH_CHUNK = 1024 * 1024

Hardening = Literal["posix", "windows_profile_acl"]

_IS_WINDOWS = sys.platform == "win32"
_DIR_MODE = 0o700
_GROUP_OTHER_BITS = 0o077
_WRITABLE_BY_OTHERS = 0o022
_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
_FILE_FLAGS = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0)


def _on_the_network(path: str) -> bool:
    """Whether Windows reads ``path`` as a network (UNC) path, whichever slashes it is written with."""
    return PureWindowsPath(path).drive[:2] in ("\\\\", "//", "\\/", "/\\")


def user_home() -> Path:
    """The user's home directory (``%USERPROFILE%`` on Windows), resolved."""
    try:
        return Path.home().resolve(strict=False)
    except RuntimeError as exc:
        raise UsageError("The CLI cannot find your home directory. Set HOME, or USERPROFILE on Windows.") from exc


def profile_root() -> Path:
    """The per-user directory under which iltero keeps its scratch files, resolved."""
    if _IS_WINDOWS:
        local = os.environ.get("LOCALAPPDATA")
        if not local:  # an empty variable counts as unset
            return (user_home() / "AppData" / "Local").resolve(strict=False)
        chosen = Path(local)
        resolved = chosen.resolve(strict=False)
        # A relative or network (UNC) value would move where the tool keeps its files. A mapped network drive
        # resolves to a network path, so the resolved path is checked too.
        if not chosen.is_absolute() or _on_the_network(local) or _on_the_network(str(resolved)):
            raise UsageError(f"LOCALAPPDATA must be an absolute local path, not {local!r}.")
        return resolved
    return user_home()


def _app_dir() -> Path:
    return profile_root() / ("iltero" if _IS_WINDOWS else ".iltero")


def default_scratch_dir() -> Path:
    """``~/.iltero/scratch`` (``%LOCALAPPDATA%\\iltero\\scratch`` on Windows)."""
    return _app_dir() / "scratch"


def default_cache_dir() -> Path:
    """``~/.iltero/cache`` (``%LOCALAPPDATA%\\iltero\\cache`` on Windows)."""
    return _app_dir() / "cache"


def platform_hardening() -> Hardening:
    """The hardening level this platform's scratch directories get."""
    return "windows_profile_acl" if _IS_WINDOWS else "posix"


def _current_uid() -> int:
    """The effective user id; only meaningful where ownership is a uid."""
    if sys.platform == "win32":
        return 0
    return os.geteuid()


def _is_reparse_point(st: os.stat_result) -> bool:
    return bool(getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def is_link(st: os.stat_result) -> bool:
    """Whether an ``lstat`` result is a symbolic link or, on Windows, a reparse point (junction)."""
    return stat.S_ISLNK(st.st_mode) or _is_reparse_point(st)


def writable_by_another_user(st: os.stat_result) -> bool:
    """Whether a user other than this one could have written what ``st`` describes.

    That is: another user owns it, or every user may write to it. Something
    owned by root is accepted, since root can change any file anyway. A group
    that may write is accepted too: most Linux systems give each user a group
    of their own. Always ``False`` on Windows, where the profile's access list
    decides who may write.
    """
    if _IS_WINDOWS:
        return False
    return _owned_by_another_user(st) or open_to_every_user(st)


def _owned_by_another_user(st: os.stat_result) -> bool:
    """Whether a user other than this one or root owns what ``st`` describes."""
    return st.st_uid not in (_current_uid(), 0)


def open_to_every_user(st: os.stat_result) -> bool:
    """Whether every user may write to what ``st`` describes. Always ``False`` on Windows (see above)."""
    return not _IS_WINDOWS and bool(stat.S_IMODE(st.st_mode) & stat.S_IWOTH)


def replaceable_by_another_user(st: os.stat_result) -> bool:
    """Whether every user may replace entries in the directory ``st`` describes: writable by all and not sticky."""
    return open_to_every_user(st) and not stat.S_IMODE(st.st_mode) & stat.S_ISVTX


def program_replaceable_by_another_user(program: os.stat_result, folder: os.stat_result) -> bool:
    """Whether a user other than this one could replace a program the CLI is about to start.

    ``program`` describes the program's file and ``folder`` the folder it is in. It returns ``True`` when a user other
    than this one or root owns the program or its folder. It also returns ``True`` when a group or every user may write
    to the program, or to its folder when that folder is not sticky. Unlike ``writable_by_another_user``, it refuses a
    group that may write, because a replaced program runs with the CLI's own rights. ``replaceable_by_another_user``
    is a narrower rule about folders only. Always ``False`` on Windows (see above).
    """
    if _IS_WINDOWS:
        return False
    if _owned_by_another_user(program) or _owned_by_another_user(folder):
        return True
    if stat.S_IMODE(program.st_mode) & _WRITABLE_BY_OTHERS:
        return True
    folder_mode = stat.S_IMODE(folder.st_mode)
    return bool(folder_mode & _WRITABLE_BY_OTHERS) and not folder_mode & stat.S_ISVTX


def _check_private_dir(level: Path, st: os.stat_result) -> None:
    """Refuse a level that is not a plain, private directory of ours."""
    if stat.S_ISLNK(st.st_mode) or _is_reparse_point(st):
        raise UsageError(f"{level} is a link. The CLI does not use a link as a private folder.")
    if not stat.S_ISDIR(st.st_mode):
        raise UsageError(f"{level} exists and is not a folder.")
    if _IS_WINDOWS:
        return
    if st.st_uid != _current_uid():
        raise UsageError(f"{level} is owned by another user. Remove it or choose another folder.")
    if stat.S_IMODE(st.st_mode) & _GROUP_OTHER_BITS:
        raise UsageError(f"{level} is open to other users. Run `chmod 700 {level}` to close it.")


def _check_base(base: Path) -> None:
    """A base others can write to must be sticky, or a level below it could be swapped."""
    st = os.stat(base)
    if not stat.S_ISDIR(st.st_mode):
        raise UsageError(f"The CLI cannot use the base folder {base}.")
    if _IS_WINDOWS:
        return
    mode = stat.S_IMODE(st.st_mode)
    if st.st_uid != _current_uid() and mode & _WRITABLE_BY_OTHERS and not mode & stat.S_ISVTX:
        raise UsageError(f"Other users can write to {base}, and it has no sticky bit. Choose another folder.")


def _mkdir_levels_posix(base: Path, parts: tuple[str, ...]) -> None:
    """Create and verify each level relative to an open directory descriptor."""
    parent_fd = os.open(base, _DIR_FLAGS)
    try:
        level = base
        for part in parts:
            level = level / part
            try:
                os.mkdir(part, _DIR_MODE, dir_fd=parent_fd)
            except FileExistsError:
                pass
            try:
                fd = os.open(part, _DIR_FLAGS, dir_fd=parent_fd)
            except OSError as exc:
                raise UsageError(f"{level} is not a plain folder: {exc.strerror}.") from exc
            os.close(parent_fd)
            parent_fd = fd
            _check_private_dir(level, os.fstat(fd))
    finally:
        os.close(parent_fd)


def _mkdir_levels_windows(base: Path, parts: tuple[str, ...]) -> None:
    level = base
    for part in parts:
        level = level / part
        try:
            os.mkdir(level, _DIR_MODE)
        except FileExistsError:
            pass
        _check_private_dir(level, os.lstat(level))


def secure_mkdir(path: Path, *, base: Path) -> None:
    """Create ``path`` under ``base`` one level at a time, checking each level.

    ``base`` must already exist; every level below it is created with mode
    ``0700`` if absent and verified — plain directory, ours, private — whether
    it was just created or already there. On POSIX each level is opened
    relative to its parent's descriptor, so what is checked is what is used.
    An existing level that fails the check is refused (usage error, with the
    remedy); an I/O failure creating one is reported as evidence not
    persisted.
    """
    # Normalised lexically so each level is checked as it is on disk.
    path = Path(os.path.normpath(path.absolute()))
    base = Path(os.path.normpath(base.absolute()))
    if not base.is_dir():
        raise UsageError(f"The CLI cannot use the base folder {base}.")
    _check_base(base)
    if not path.is_relative_to(base) or path == base:
        raise UsageError(f"{path} is not below {base}. The folder and its parent must be real folders.")
    parts = path.relative_to(base).parts
    try:
        if _IS_WINDOWS or os.mkdir not in os.supports_dir_fd:
            _mkdir_levels_windows(base, parts)
        else:
            _mkdir_levels_posix(base, parts)
    except OSError as exc:
        raise RecordNotSavedError(f"The CLI cannot create {path}: {exc.strerror}.") from exc


def _resolve_dir(chosen: Path, *, explicit: bool, flag: str) -> Path:
    chosen = chosen.expanduser().resolve(strict=False)
    profile = profile_root()
    if _IS_WINDOWS and not chosen.is_relative_to(profile):
        raise UsageError(f"{flag} must be under the user profile ({profile}), to get its permissions.")
    base = chosen.parent if explicit else profile
    if not base.is_dir():
        raise UsageError(f"The parent folder of {flag} does not exist: {base}.")
    secure_mkdir(chosen, base=base)
    return chosen


def chosen_scratch_dir(override: Path | None, configured: Path | None) -> Path:
    """The scratch directory a run would use (flag, then setting, then default), without creating it."""
    return (override or configured or default_scratch_dir()).expanduser().resolve(strict=False)


def resolve_scratch_dir(
    override: Path | None, configured: Path | None, *, workspace: Path, allow_scratch_in_working_tree: bool
) -> Path:
    """Pick the scratch directory (flag, then setting, then default) and create it.

    A scratch directory inside ``workspace`` — the checked-out tree — is refused
    unless explicitly allowed: scratch files would then be committed, scanned, or
    inherited by the next job.
    """
    chosen = chosen_scratch_dir(override, configured)
    if not allow_scratch_in_working_tree and chosen.is_relative_to(workspace.resolve(strict=False)):
        raise UsageError(
            f"The scratch folder {chosen} is inside the working tree. Pass --scratch-dir with a folder outside it, "
            "or pass --allow-scratch-in-working-tree."
        )
    return _resolve_dir(chosen, explicit=bool(override or configured), flag="--scratch-dir")


def resolve_out_dir(out: Path, *, scratch_dir: Path) -> Path:
    """Resolve ``--out``; it may be anywhere that does not overlap the scratch directory.

    Scratch files are purged at exit and outputs are never deleted, so neither
    may contain the other: scratch files under ``--out`` would put deleted files in
    the record, and a record under the scratch directory would be purged.
    """
    resolved = out.expanduser().resolve(strict=False)
    scratch = scratch_dir.resolve(strict=False)
    if resolved.is_relative_to(scratch) or scratch.is_relative_to(resolved):
        raise UsageError(f"The --out folder {resolved} overlaps the scratch folder {scratch}. Use separate folders.")
    return resolved


def _reached_through_a_link(path: Path) -> bool:
    """Whether a link stands anywhere on the way to ``path``, or to the nearest level of it that exists."""
    existing = path
    while not os.path.lexists(existing) and existing.parent != existing:
        existing = existing.parent
    return os.path.normcase(os.path.realpath(existing)) != os.path.normcase(os.path.abspath(existing))


def ensure_output_dir(path: Path, *, must_be_new: bool = False) -> Path:
    """Create a private output directory, a place a command writes under ``--out``.

    With ``must_be_new`` the last level must not exist, and the CLI refuses when it does, in the same step that would
    create it, so a folder made in between is never reused.

    ``path`` is the resolved ``--out`` or a folder under it, so no level of it may be a link. The CLI refuses a link
    at any level, before it creates anything and again after, so a folder under ``--out`` that was replaced by a link
    cannot send a write somewhere else.
    """
    if _reached_through_a_link(path):
        raise RecordNotSavedError(
            f"The CLI refuses to write to {path}, because it is a link or is reached through one."
        )
    try:
        path.mkdir(mode=0o700, parents=True, exist_ok=not must_be_new)
        st = path.lstat()
    except OSError as exc:
        if must_be_new and isinstance(exc, FileExistsError):
            raise RecordNotSavedError(f"{path} already exists.") from None
        raise RecordNotSavedError(f"The CLI cannot create {path}: {exc.strerror}.") from exc
    if is_link(st) or not stat.S_ISDIR(st.st_mode) or _reached_through_a_link(path):
        raise RecordNotSavedError(f"The CLI refuses to write to {path}, because it is a link or is not a folder.")
    return path


def _fsync_dir(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_write_private(path: Path, data: bytes, *, durable: bool) -> None:
    """Write ``data`` to ``path`` so that it appears whole and private, as :func:`private_replacement` does."""
    with private_replacement(path, durable=durable) as handle:
        handle.write(data)


@contextmanager
def private_replacement(path: Path, *, durable: bool) -> Iterator[BinaryIO]:
    """A new private file to write, which takes the place of ``path`` when the block ends without an error.

    The temporary file is created with mode ``0600`` (``mkstemp``). With ``durable`` the file and, on POSIX, its
    directory are synced, so a record survives a crash. On any failure the temporary file is removed.
    """
    try:
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    except OSError as exc:
        raise RecordNotSavedError(f"The CLI cannot make a temporary file next to {path.name}: {exc.strerror}.") from exc
    try:
        with os.fdopen(fd, "wb") as handle:
            yield handle
            if durable:
                handle.flush()
                os.fsync(handle.fileno())
        os.replace(tmp, path)
        if durable and not _IS_WINDOWS:
            _fsync_dir(path.parent)
    except BaseException as exc:
        with suppress(OSError):
            os.unlink(tmp)
        if isinstance(exc, OSError):
            raise RecordNotSavedError(f"The CLI cannot write {path.name}: {exc.strerror}.") from exc
        raise


def atomic_append_private(path: Path, data: bytes) -> None:
    """Append ``data`` to ``path``, creating it with mode ``0600`` if absent.

    Used for a runner's output file. It is opened for appending in one step, so it never exists with a wider mode.
    """
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | _FILE_FLAGS & ~os.O_RDONLY
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as exc:
        raise RecordNotSavedError(f"The CLI cannot append to {path}: {exc.strerror}.") from exc
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise RecordNotSavedError(f"{path} is not a regular file, so the CLI does not append to it.")
    try:
        with os.fdopen(fd, "ab") as handle:
            handle.write(data)
    except OSError as exc:
        raise RecordNotSavedError(f"The CLI cannot append to {path}: {exc.strerror}.") from exc


def create_new(path: Path, data: bytes, *, mode: int) -> None:
    """Write ``data`` to a new file at ``path`` with ``mode``; refuse if anything is already there.

    The bytes go to a private temporary file beside it, synced, and the file
    is then linked into place. A link refuses an existing name — a file, a
    directory, or a link, dangling or not — in the same step it creates it,
    so nothing is ever replaced and nothing is written through a link; and a
    write that fails leaves nothing behind for a later run to trip over.
    """
    try:
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    except OSError as exc:
        raise RecordNotSavedError(f"The CLI cannot make a temporary file next to {path.name}: {exc.strerror}.") from exc
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        os.link(tmp, path)
        if not _IS_WINDOWS:
            _fsync_dir(path.parent)
    except FileExistsError as exc:
        raise RecordNotSavedError(f"{path} already exists.") from exc
    except OSError as exc:
        raise RecordNotSavedError(f"The CLI cannot write {path}: {exc.strerror}.") from exc
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


@contextmanager
def exclusive(path: Path) -> Iterator[None]:
    """Hold a lock beside ``path`` for the length of a read-modify-write of it.

    A record under ``--out`` is read, added to and written back. Each write is
    atomic on its own, but the pair is not: two processes that read the same
    record both write their own version and one loses. The lock file is created
    with ``O_EXCL``, so whoever creates it holds it, and the other is told to
    try again rather than quietly overwriting.
    """
    lock = path.with_name(f"{path.name}.lock")
    try:
        fd = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as exc:
        raise RecordNotSavedError(
            f"{path} is being written by another run ({lock.name} exists). Try again. "
            f"If no other iltero run is using this folder, delete {lock.name}."
        ) from exc
    except OSError as exc:
        raise RecordNotSavedError(f"The CLI cannot lock {path}: {exc.strerror}.") from exc
    try:
        os.close(fd)
        yield
    finally:
        lock.unlink(missing_ok=True)


def open_ro(path: Path, *, named: str | None = None) -> BinaryIO:
    """Open an input file for reading, refusing links and non-regular files.

    The final component is never followed if it is a link (``O_NOFOLLOW`` on POSIX, a reparse-point check on Windows),
    and the file that was opened is confirmed to be the file that was checked. Ownership is not a condition: inputs are
    often produced by another user (a container step), and their integrity rests on their digest. A refusal names the
    file as ``named``, or by its path when that is ``None``.
    """
    what = named or str(path)
    try:
        before = os.lstat(path)
        if is_link(before):
            raise InvalidInputError(f"{what} is a link, so the CLI does not read it.")
        if not stat.S_ISREG(before.st_mode):
            raise InvalidInputError(f"{what} is not a regular file.")
        fd = os.open(path, _FILE_FLAGS)
    except OSError as exc:
        said = f"The CLI cannot open {path}" if named is None else f"{named}: The CLI cannot open it"
        raise InvalidInputError(f"{said}: {exc.strerror}.") from exc
    after = os.fstat(fd)
    if not stat.S_ISREG(after.st_mode) or (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
        os.close(fd)
        raise InvalidInputError(f"{what} is not a regular file.")
    return os.fdopen(fd, "rb")


def read_capped(path: Path, cap: int, *, named: str | None = None) -> bytes:
    """The whole file. An input past its cap is refused, never read in part; a file of exactly the cap is read."""
    with open_ro(path, named=named) as handle:
        data = handle.read(cap + 1)
    if len(data) > cap:
        raise InvalidInputError(f"{named or path}: The file is larger than {cap} bytes.")
    return data


def sha256_of(path: Path) -> str:
    """SHA-256 of a regular file, read through :func:`open_ro`."""
    digest = hashlib.sha256()
    with open_ro(path) as handle:
        while chunk := handle.read(_HASH_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()
