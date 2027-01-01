"""No command takes a token in an option. A value on the command line is visible to other processes and logs.

A credential reaches the CLI only from the CI system that runs the job, or
from the environment. This test walks every command and every option.
"""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any, Final

import typer

from iltero.cli import app

# Every option and argument of every command, as reviewed. A new one fails the test below until it is reviewed
# and added here: an option that takes a value is where a credential could reach the command line.
REVIEWED: Final[dict[str, tuple[str, ...]]] = {
    "iltero": ("--allow-scratch-in-working-tree", "--debug", "--no-color", "--scratch-dir", "--version"),
    "iltero doctor": ("--format",),
    "iltero evaluator": (),
    "iltero evaluator pin": ("--format", "--platform"),
    "iltero keys": (),
    "iltero keys fetch": ("--config", "--format", "--file"),
    "iltero scanners": (),
    "iltero scanners install": ("--change-type", "--format", "--stage"),
    "iltero image scan": (
        "--advisory",
        "--assertions",
        "--config",
        "--custom-policy",
        "--format",
        "--image",
        "--image-index",
        "--image-layout",
        "--java-database-metadata",
        "--keep-scratch",
        "--local",
        "--out",
        "--scanner",
        "--scanner-package-list",
        "--scanner-report",
        "--unit",
        "--vulnerability-database-age-limit-days",
        "--vulnerability-database-metadata",
    ),
    "iltero image check": (
        "--advisory",
        "--application",
        "--assertions",
        "--attestation",
        "--build-metadata",
        "--cluster-id",
        "--config",
        "--custom-policy",
        "--environment",
        "--image",
        "--image-index",
        "--image-layout",
        "--java-database-metadata",
        "--keep-scratch",
        "--local",
        "--out",
        "--pod-owners",
        "--pods",
        "--scanner",
        "--scanner-package-list",
        "--scanner-report",
        "--stage",
        "--test-report",
        "--vulnerability-database-age-limit-days",
        "--vulnerability-database-metadata",
        "--unit",
        "--upload",
        "--store",
        "--format",
        "--workload-after-pods-listing",
        "--workload-before-pods-listing",
    ),
    "iltero iac check": (
        "--advisory",
        "--apply-log",
        "--assertions",
        "--config",
        "--custom-policy",
        "--environment",
        "--fail-on-difference",
        "--keep-scratch",
        "--local",
        "--local-exceptions",
        "--minimum-interval-seconds",
        "--out",
        "--plan",
        "--refresh-plan",
        "--replan",
        "--require-scanner",
        "--saved-plan",
        "--scanner",
        "--scanner-check-mapping",
        "--scanner-report",
        "--stage",
        "--state",
        "--state-unreadable",
        "--store",
        "--unit",
        "--upload",
        "--format",
    ),
    "iltero init": (
        "--assertions",
        "--environment",
        "--git-ref",
        "--project-dir",
        "--include-starter-assertions",
        "--expect-post-verify",
        "--iac-tool",
    ),
    "iltero assertions": (),
    "iltero assertions validate": ("--format", "paths"),
    "iltero assertions digest": ("--format", "paths"),
    "iltero assertions compile": ("--format", "--out", "paths"),
    "iltero run": (),
    "iltero iac runtime": (),
    "iltero iac runtime check": (
        "--config",
        "--environment",
        "--format",
        "--keep-scratch",
        "--opening-unit",
        "--out",
        "--scanner",
        "--scanner-report",
        "--scanner-wrote-no-report",
        "--upload",
    ),
    "iltero run close": ("--application", "--environment", "--config", "--out", "--format", "--runtime-check"),
    "iltero record": (),
    "iltero record build": ("--out", "--allow-missing-stages", "--unit"),
    "iltero record verify": ("--format", "--signing-keys-file", "--statement", "target"),
    "iltero storage": (),
    # --bucket-owner names an account, and --from is held to the shape of a storage location: neither is a credential.
    "iltero storage fetch": (
        "--bucket-owner",
        "--format",
        "--from",
        "--signing-keys-file",
        "--out",
        "--package",
        "--record",
        "--unsigned",
    ),
    "iltero audit": (),
    "iltero audit package": (
        "--cited-files",
        "--format",
        "--signing-keys-file",
        "--out",
        "--run-list",
        "--unsigned",
        "package",
    ),
    "iltero audit runs": (
        "--format",
        "--signing-keys-file",
        "--organization",
        "--record",
        "--run-statement",
        "files",
    ),
    "iltero record scope": ("--format", "--signing-keys-file", "--run-id", "--stage", "target"),
    "iltero record replay": ("--allow-different-evaluator", "--format", "--signing-keys-file", "target"),
    "iltero record report": (
        "--config",
        "--exit-with-record",
        "--format",
        "--signing-keys-file",
        "--out",
        "--statement",
        "--summary",
        "target",
    ),
    "iltero environment": (),
    "iltero environment detect": ("--config", "--current-git-ref", "--format"),
    "iltero evidence": (),
    "iltero evidence collect": ("--out", "--plan", "report", "tool"),
    "iltero identity": (),
    "iltero identity extract": ("--out", "--state", "--unit"),
    "iltero config": (),
    "iltero config show": ("--config", "--format"),
    "iltero state": (),
    "iltero state check": ("--working-directory",),
    "iltero units": (),
    "iltero iac": (),
    "iltero image": (),
    "iltero image admission": (),
    "iltero image admission check": (
        "--expectations",
        "--format",
        "--image",
        "--manifest",
        "--signing-keys-file",
        "--record",
        "--statement",
    ),
    "iltero image statement": ("--config", "--format", "--signing-keys-file", "--out"),
    "iltero units list": ("--config", "--format"),
}
# The signing keys file holds public keys only, so naming it gives no credential.
_OPTIONS_OF_PUBLIC_KEYS = frozenset({"--signing-keys-file"})
# Words an option that carried or pointed at a credential would use in its name.
_CREDENTIAL_WORDS = ("token", "secret", "password", "credential", "oidc", "jwt", "key")


def _commands(command: Any, path: str = "iltero") -> Iterator[tuple[str, Any]]:
    """Every command under ``command``, with the words that call it. A group lists its commands in ``commands``."""
    yield path, command
    for name, sub in getattr(command, "commands", {}).items():
        yield from _commands(sub, f"{path} {name}")


def test_no_option_of_any_command_takes_a_credential() -> None:
    offenders = [
        f"{path}: {option}"
        for path, command in _commands(typer.main.get_command(app))
        for parameter in command.params
        for option in getattr(parameter, "opts", [])
        if option not in _OPTIONS_OF_PUBLIC_KEYS and any(word in option.lower() for word in _CREDENTIAL_WORDS)
    ]
    assert offenders == []


def test_no_option_falls_back_to_a_credential_variable() -> None:
    """An option that read a credential's variable would show that credential as an option's value."""
    offenders = [
        f"{path}: {variable}"
        for path, command in _commands(typer.main.get_command(app))
        for parameter in command.params
        for variable in _variables(getattr(parameter, "envvar", None))
        if any(word in variable.lower() for word in _CREDENTIAL_WORDS)
    ]
    assert offenders == []


def _variables(envvar: str | list[str] | None) -> list[str]:
    if envvar is None:
        return []
    return [envvar] if isinstance(envvar, str) else list(envvar)


def test_every_option_and_argument_has_been_reviewed() -> None:
    """A new option or argument must be reviewed for credentials, and added to ``REVIEWED``, before it ships."""
    found = {
        path: tuple(
            sorted(
                option if option.startswith("-") else parameter.name
                for parameter in command.params
                for option in getattr(parameter, "opts", [])[:1]
            )
        )
        for path, command in _commands(typer.main.get_command(app))
    }
    assert found == {path: tuple(sorted(names)) for path, names in REVIEWED.items()}
