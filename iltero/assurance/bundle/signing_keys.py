"""The signing keys file of a server: the public keys that may sign what that server serves.

The CLI ships no key. A user gives the file with ``ILTERO_SIGNING_KEYS_FILE``, or with ``--signing-keys-file`` on a
command that has the option. A stage of a run a server opens, and ``image statement``, download it from the server when
none was given, and keep it in memory. ``iltero keys fetch`` writes a downloaded file to a path. A stage of a local run
never opens a file, because it needs no key. A command that reads a record reads the file whenever one was given.

A file inside the git repository the command runs in, or inside the one that holds the file ``--config`` names, is
refused in CI and in a run the server opens.

A file that was given may not lie inside the folder of a record, run or audit package the command reads, or inside
``--out``.

A stage that checks a server's bundle records the digest of the file it used.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from iltero_schemas.display import DISPLAY_WORDS, render
from iltero_schemas.models.common.assertion import CONTROL_CHARACTERS
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.report_trust import ReportedSigningKeysFile
from iltero_schemas.trust import (
    MAX_SIGNING_KEYS_FILE_BYTES,
    SigningKey,
    SigningKeysFile,
    SigningKeysFileError,
    read_signing_keys_file,
)

from iltero.assurance.bundle.served_keys import served_stage_bundles
from iltero.config.load import enclosing_repository, repository_of_current_folder
from iltero.core.cache import is_inside
from iltero.core.ci import is_ci
from iltero.core.exceptions import IntegrityError, InvalidInputError, UsageError
from iltero.core.trusted_file import folder_replaceable_by_another_user, read_capped_unreplaceable

SIGNING_KEYS_FILE_SETTING: Final = "ILTERO_SIGNING_KEYS_FILE"
SIGNING_KEYS_FILE_OPTION: Final = "--signing-keys-file"


class SigningKeyRefusedError(IntegrityError):
    """The signing keys file does not allow the key that signed what a stage checks."""


@dataclass(frozen=True)
class DownloadedSigningKeys:
    """A signing keys file as a server sent it: its exact bytes, what they hold, and the server's address."""

    data: bytes
    file: SigningKeysFile
    address: str


def refuse_empty_setting(environ: Mapping[str, str]) -> None:
    """Raise a usage error when the setting is there and empty.

    Only an absent setting lets the CLI download the file.
    """
    if SIGNING_KEYS_FILE_SETTING in environ and not environ[SIGNING_KEYS_FILE_SETTING]:
        raise UsageError(
            f"{SIGNING_KEYS_FILE_SETTING} is set but empty. Set it to the path of the server's signing keys file, or "
            "remove the variable."
        )


def _lies_inside(path: Path, folder: Path) -> bool:
    """Whether ``path`` is inside ``folder``. The path as given and the file it leads to are both checked, so a link
    cannot take the file out of or into the folder unseen. A folder of the path may itself be a link, so each one is
    resolved."""
    places = (path, *Path(os.path.abspath(path)).parents)
    resolved = folder.resolve(strict=False)
    return any(is_inside(place.resolve(strict=False), resolved) for place in places)


def check_new_file_place(path: Path, environ: Mapping[str, str], *, config_file: Path | None) -> None:
    """Raise a usage error unless a signing keys file may be written to ``path``.

    Nothing may be there yet. Its folder must exist, and no other user may be able to replace a file in it, or the
    command that reads the file would refuse it. In CI the path may not be inside the git repository of the current
    folder or of the configuration file ``config_file``.
    """
    if CONTROL_CHARACTERS.search(str(path)):
        raise UsageError("--file holds a control character.")
    if os.path.lexists(path):
        raise UsageError(f"--file names {path}, which already exists. Give a path where nothing is yet.")
    if not path.parent.is_dir():
        raise UsageError(f"--file names {path}, but its folder does not exist.")
    if folder_replaceable_by_another_user(path.parent):
        raise UsageError(
            f"--file names {path}, and another user could replace a file in its folder. Give a folder that only you "
            "can write to."
        )
    if is_ci(environ):
        SigningKeysSource(path, option_offered=False, config_file=config_file).refuse_inside_the_repository()


def _lies_beside(path: Path, other: Path) -> bool:
    """Whether ``path``, or the file it leads to, is in the same folder as ``other``, or the file that one leads to."""
    folders = {each.resolve(strict=False) for each in (Path(os.path.abspath(other)).parent, other.resolve().parent)}
    return any(
        is_inside(folder, held) and is_inside(held, folder)
        for folder in (Path(os.path.abspath(path)).parent.resolve(strict=False), path.resolve(strict=False).parent)
        for held in folders
    )


def read_given_file(data: bytes) -> SigningKeysFile:
    """The signing keys file ``data`` holds. A development key is refused: no option or setting accepts one."""
    return read_signing_keys_file(data, development=False)


class SigningKeysSource:
    """The signing keys file a command uses: the one given at ``path``, or one downloaded from the server.

    ``option_offered`` says whether the command has ``--signing-keys-file``, so a message names only what the user can
    use. The file is read once, the first time it is needed.
    """

    def __init__(self, path: Path | None, *, option_offered: bool, config_file: Path | None = None) -> None:
        self._path = path
        self._config_file = config_file
        self._option_offered = option_offered
        self._file: SigningKeysFile | None = None
        self._downloaded_from: str | None = None
        self._apart_from: tuple[Path, ...] = ()

    @property
    def path(self) -> Path | None:
        """The signing keys file this command was given, or ``None``."""
        return self._path

    @property
    def downloaded_from(self) -> str | None:
        """The address of the server the file was downloaded from, or ``None`` when it was not downloaded."""
        return self._downloaded_from

    def take_download(self, downloaded: DownloadedSigningKeys) -> None:
        """Use ``downloaded``. A file that was given always wins, so a source with a path takes no download."""
        if self._path is not None or self._file is not None:
            raise ValueError("a signing keys source with a file takes no downloaded one")
        self._file, self._downloaded_from = downloaded.file, downloaded.address

    def named(self, server: str) -> str:
        """How a message says where the file of ``server`` came from."""
        if self._downloaded_from is not None:
            return f"downloaded from {self._downloaded_from}"
        return f"given for {server}"

    def came_from(self) -> dict[str, str | None] | None:
        """Where the file the command used came from, for its output, or ``None`` when it used none."""
        if self._file is None:
            return None
        source = "given" if self._downloaded_from is None else "downloaded"
        return {"source": source, "server_address": self._downloaded_from}

    def expired_words(self, file: SigningKeysFile) -> str:
        """What is said of ``file``, this source's file, once it has expired."""
        return signing_keys_file_expired(file, downloaded_from=self._downloaded_from)

    def ways_to_give(self) -> str:
        """How the user can give a file to this command. It names the option only when the command has it."""
        if self._option_offered:
            return f"{SIGNING_KEYS_FILE_OPTION} or {SIGNING_KEYS_FILE_SETTING}"
        return SIGNING_KEYS_FILE_SETTING

    def keep_apart_from(self, *paths: Path) -> None:
        """Refuse a given file that is kept with a record, run statement, run list, audit package, manifest or
        expectations file the command reads, or with its ``--out``. It may not be inside a folder in ``paths``, nor in
        the same folder as a file in ``paths``.

        A command adds each path as it learns it. A path added after the file was read is checked at once.
        """
        self._apart_from = (*self._apart_from, *paths)
        if self._path is not None and self._file is not None:
            self._refuse_beside_what_is_read(self._path)

    def file(self) -> SigningKeysFile | None:
        """The file, read on first use, or ``None`` when none was given or downloaded.

        A file that cannot be read, that another user could replace, or that the contract refuses is an input error.
        """
        if self._path is not None and self._file is None:
            if is_ci(os.environ):
                self.refuse_inside_the_repository()
            self._refuse_beside_what_is_read(self._path)
            self._file = _read(self._path)
        return self._file

    def keys(self) -> Mapping[str, SigningKey]:
        """The keys the file lists, by id. Empty when no file was given."""
        found = self.file()
        return {} if found is None else found.keys

    def required_file(self) -> SigningKeysFile:
        """The file, for a command that cannot work without one. Raise a usage error when none was given."""
        found = self.file()
        if found is None:
            how = self.ways_to_give()
            raise UsageError(
                f"This command checks signatures, so it requires the server's signing keys file. Give it with {how}. "
                "Get the file from the server's operator, or with `iltero keys fetch` in a project "
                "linked to the server."
            )
        return found

    def current_file(self, now: str) -> SigningKeysFile:
        """The file, for a decision made at ``now``. A file that has expired by then is an input error."""
        found = self.required_file()
        if found.has_expired(now):
            raise InvalidInputError(self.expired_words(found))
        return found

    def _refuse_beside_what_is_read(self, path: Path) -> None:
        for other in self._apart_from:
            if other.is_file():
                kept_with, where = _lies_beside(path, other), f"in the same folder as {other}"
            else:
                kept_with, where = _lies_inside(path, other), f"inside {other}"
            if kept_with:
                raise UsageError(
                    f"The signing keys file {path} is {where}, which this command reads or writes. Keep the file apart "
                    "from records, runs and audit packages."
                )

    def refuse_inside_the_repository(self) -> None:
        """Raise a usage error when the file is inside the git repository that holds the current folder, or inside the
        one that holds the configuration file ``--config`` names."""
        if self._path is None:
            return
        repositories = [repository_of_current_folder()]
        if self._config_file is not None:
            repositories.append(enclosing_repository(self._config_file.resolve(strict=False).parent))
        for repository in repositories:
            if repository is not None and _lies_inside(self._path, repository):
                raise UsageError(
                    f"The signing keys file {self._path} is inside the git repository at {repository}. Keep the file "
                    "outside the repository."
                )


def signing_keys_file_expired(file: SigningKeysFile | ReportedSigningKeysFile, *, downloaded_from: str | None) -> str:
    """Said of the signing keys file ``file``, which has expired. A given file is spoken of in the contract's words. A
    file downloaded from ``downloaded_from`` cannot be replaced by the user, so the sentence says who can."""
    if file.expires_at is None:
        raise ValueError("a signing keys file with no expiry date does not expire")
    if downloaded_from is None:
        return render(DISPLAY_WORDS.signing_keys_file_expired, {"expires_at": file.expires_at})
    return (
        f"The signing keys file downloaded from {downloaded_from} expired at {file.expires_at}. Ask the server's "
        "operator to publish a current file."
    )


def record_signing_keys_file(car: CAR, source: SigningKeysSource) -> SigningKeysFile | None:
    """The signing keys file the checks of ``car`` take their keys from, or ``None`` when they need none or none was
    given.

    Only a record of a run a server opened, or a record that names a server's bundle, holds something a server signed.
    The checks of a local run's record never open the file, so a stage of a local run never does. A command that reads a
    record also reports the file it was given, and reads it for that.
    """
    if served_stage_bundles(car) or car.run.opened_by == "server":
        return source.file()
    return None


def record_keys(car: CAR, source: SigningKeysSource) -> Mapping[str, SigningKey]:
    """The keys a check of ``car`` verifies its served bundles and mapping with. With no key, any served part the record
    claims is reported as not checked."""
    found = record_signing_keys_file(car, source)
    return {} if found is None else found.keys


def _read(path: Path) -> SigningKeysFile:
    # The path is shown in sentences, which never hold a control character.
    if CONTROL_CHARACTERS.search(str(path)):
        raise InvalidInputError("The signing keys file's path holds a control character.")
    try:
        return read_given_file(read_capped_unreplaceable(path, MAX_SIGNING_KEYS_FILE_BYTES))
    except SigningKeysFileError as exc:
        raise InvalidInputError(f"{path}: This is not a signing keys file this CLI accepts: {exc}") from exc
