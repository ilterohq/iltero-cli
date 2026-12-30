"""The words for a record that could not be checked because something was not given.

Two things can be missing: a signing key that the signing keys file does not list, and a file of a runtime check.
The contract's ``integrity`` result says which one decides the record. Every report takes its words from the table
here, by that result's reason. A command without a report uses ``not_given_sentences``.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Final

from iltero_schemas.change_types.common.kept_file_problems import (
    first_runtime_file_not_given,
    only_keys_or_runtime_files_not_given,
)
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.kept_bundles import KEY_NOT_IN_THE_TRUST_SET
from iltero_schemas.models.common.numbered_files import FileNotGiven
from iltero_schemas.models.common.verification_states import RUNTIME_FILES_NOT_GIVEN, SIGNING_KEY_NOT_HELD

from iltero.assurance.bundle.served_keys import served_stage_bundles, unlisted_bundle_keys
from iltero.assurance.bundle.signing_keys import (
    SigningKeysSource,
)
from iltero.assurance.car.loaded_record import Problem
from iltero.assurance.car.record_evaluations import not_given_message
from iltero.assurance.run.explain import plural
from iltero.core.exceptions import IntegrityError

# Why a served bundle's signature was not checked, and what to do: with no signing keys file, and with a file that does
# not list the key. ``{subject}`` names what was not checked and ``{keys}`` the keys.
_NO_FILE_GIVEN: Final = (
    "{subject} was not checked, because no signing keys file was given. The bundle names {keys} as its signer. Give "
    "the server's signing keys file with {ways}."
)
_KEY_NOT_LISTED: Final = (
    "{subject} was not checked, because the signing keys file {file} does not list {keys}, which the bundle names as "
    "its signer. Ask the server's operator for the current signing keys file."
)


def _not_checked(key_ids: Sequence[str], source: SigningKeysSource, *, subject: str) -> str:
    named = " and ".join(f"key {key_id}" for key_id in key_ids)
    file = source.file()
    if file is None:
        return _NO_FILE_GIVEN.format(subject=subject, keys=named, ways=source.ways_to_give())
    return _KEY_NOT_LISTED.format(subject=subject, file=source.named(file.server), keys=named)


def bundle_signature_not_checked(key_ids: Sequence[str], source: SigningKeysSource) -> str:
    """What is said of served bundles whose keys ``key_ids`` the signing keys file does not list."""
    return _not_checked(key_ids, source, subject="The signature of an assertion bundle the server sent")


def with_key_words(problems: Iterable[Problem], car: CAR, source: SigningKeysSource) -> list[Problem]:
    """``problems`` with the CLI's own words for each served bundle whose signature was not checked, naming its key, the
    file's server and what to do. A problem whose bundle the CLI cannot find keeps the contract's message."""
    keys: dict[str, list[str]] = {}
    for served in served_stage_bundles(car):
        if served.entry is not None:
            keys.setdefault(f"evidence_refs.{served.entry}", []).append(served.key_id)
    return [
        replace(
            problem,
            words=_not_checked(
                list(dict.fromkeys(keys[problem.where])),
                source,
                subject="the signature of this stage's assertion bundle",
            ),
        )
        if problem.message == KEY_NOT_IN_THE_TRUST_SET and problem.where in keys
        else problem
        for problem in problems
    ]


def files_not_given_words(count: int, *, starts_sentence: bool = False) -> str:
    """Which files of a runtime check are not given, in words: the number when it is known. When the CLI's own check
    names none, the contract still says the record lists files that are not given, so no number is known."""
    words = (
        plural(count, "file of a runtime check is", "files of a runtime check are")
        if count
        else "files of a runtime check are"
    )
    return words[:1].upper() + words[1:] if starts_sentence else words


@dataclass(frozen=True)
class NotGivenWords:
    """The words for one reason a record could not be decided."""

    # What could not be checked for want of a signing key. None when only files are missing.
    signature: str | None
    # What the check did find and did not do.
    rest: str

    def cause(self, files: int, *, counted: bool = True, starts_sentence: bool = False) -> str:
        """Why the record could not be decided, as a clause without a full stop. ``files`` is how many files of a
        runtime check the CLI found missing. With ``counted`` false, the clause does not say how many."""
        missing = f"{files_not_given_words(files if counted else 0)} not given"
        if self.signature is None:
            words = missing
        else:
            words = f"{self.signature}, and {missing}" if files else self.signature
        return words[:1].upper() + words[1:] if starts_sentence else words


# By the reason of the contract's ``integrity`` result.
NOT_GIVEN_WORDS: dict[str, NotGivenWords] = {
    RUNTIME_FILES_NOT_GIVEN[1]: NotGivenWords(
        None, "No problem was found in the files given. The checks that require every file were not made."
    ),
    SIGNING_KEY_NOT_HELD[1]: NotGivenWords(
        "the signature of an assertion bundle the server sent was not checked",
        "No other problem was found. The checks that require the signature were not made.",
    ),
}


def not_given_sentences(problems: Sequence[Problem], car: CAR, source: SigningKeysSource) -> tuple[str, ...] | None:
    """What was not given, when that is all that ``problems`` say: a signing key, a file of a runtime check, or both.
    ``car`` and ``source`` name the key and the signing keys file.

    ``None`` when there is no problem, or when any problem is a real failure.
    """
    pairs = [(problem.where, problem.message) for problem in problems]
    if not only_keys_or_runtime_files_not_given(pairs):
        return None
    sentences = []
    if any(message == KEY_NOT_IN_THE_TRUST_SET for _, message in pairs):
        sentences.append(bundle_signature_not_checked(unlisted_bundle_keys(car, source.keys()), source))
    missing = first_runtime_file_not_given(pairs)
    if missing is not None:
        where, what = missing
        count = sum(isinstance(message, FileNotGiven) for _, message in pairs)
        sentences.append(f"{not_given_message(count)}. The first is {where}, which the record names by {what.digest}.")
    return tuple(sentences)


def scope_refusal(
    target: Path, problems: Sequence[Problem], car: CAR, signing_keys_source: SigningKeysSource
) -> IntegrityError:
    """Why ``record scope`` does not answer for the record at ``target``, whose check found ``problems``."""
    not_given = not_given_sentences(problems, car, signing_keys_source)
    if not_given is None:
        return IntegrityError(f"{target}: The record does not verify. Run `iltero record verify` to see why.")
    error = IntegrityError(f"{target}: The record could not be verified.")
    error.next_steps = not_given
    return error
