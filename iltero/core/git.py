"""Attribution: which commit and branch the evaluated tree is at, and which repository it comes from.

Only ``git rev-parse`` and ``git config --get remote.origin.url``, with fixed
arguments, are ever run: neither reads the index (so no file monitor runs),
their output is a pipe (so no pager runs), and a builtin cannot be shadowed
by an alias. The settings through which these commands could start a
program are also turned off on git's command line, which wins over the
repository's own configuration, and a missing object is never fetched. Both
read the repository's own configuration, with the files it includes, and
the system configuration. The command runs at the root of the repository
that holds the evaluated project, never the process working directory. It
runs with a minimal environment (no inherited ``GIT_DIR``, no user
configuration; the system configuration is the administrator's), and git may
not look above that root. The root is declared safe for exactly that path,
because a checkout made by another user (a container step) is the repository
the operator asked to attribute. A confidently wrong commit is worse evidence than a
missing one: anything that does not resolve cleanly is an attribution
failure, not a guess, and a branch that cannot be named says why.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from iltero.core.exceptions import EvaluatorError, SourceNotIdentifiedError, UsageError
from iltero.core.subprocess import SAFE_PATH, Completed, locate, minimal_env, run, sanitize_tool_output
from iltero.core.validation import validate_branch_name

logger = logging.getLogger(__name__)

_TIMEOUT_SECONDS = 5.0
_OUTPUT_CAP = 4 * 1024
_DETACHED = "HEAD"
_BRANCH_PREFIX = "refs/heads/"
# A full object id: SHA-1 (40) or SHA-256 (64) hex. rev-parse never abbreviates.
_FULL_OBJECT_ID = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
# The remote a repository is named after. A checkout made by cloning has it.
_ORIGIN_URL = "remote.origin.url"
# ``git config --get`` exits 1 when the key is not set.
_CONFIG_UNSET = 1
# A remote written as ``user@host:path``, with no scheme. The host has at least two characters, so ``C:`` stays
# a Windows drive. A host in brackets is an IPv6 address.
_SCP_LIKE = re.compile(r"^(?:[^@/\\]*@)?(?:\[[^\]]*\]|[^:/\\\[]{2,}):(?!//)(?P<path>.*)$")
# A remote that is a folder on this machine. Only the folder's own name is kept, never the path to it.
_FILE_SCHEME = "file://"
# A remote written as ``transport::address`` runs a helper program. It names no repository path.
_TRANSPORT = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*::")
# What a kept repository path may hold: plain names joined by slashes. Anything else is refused, never kept.
_REPOSITORY_PATH = re.compile(r"[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*")
_SEPARATORS = re.compile(r"[\\/]+")
# Where a remote address's query or fragment starts. Neither is part of the repository path.
_QUERY_OR_FRAGMENT = re.compile(r"[?#]")


def _git(repo: Path, scratch: Path, *args: str) -> Completed:
    if not repo.is_dir():
        raise SourceNotIdentifiedError(f"{repo} is not a folder, so the CLI cannot identify the commit it checks.")
    try:
        git = locate("git")
    except EvaluatorError as exc:
        raise SourceNotIdentifiedError(
            f"{exc.message} The CLI requires a system git to identify the commit it checks."
        ) from exc
    if git is None:
        raise SourceNotIdentifiedError(
            f"The CLI did not find git in {', '.join(SAFE_PATH)}, so it cannot identify the commit it checks."
        )
    root = repo.resolve()
    env = minimal_env(home=scratch, tmp=scratch)
    env["GIT_CEILING_DIRECTORIES"] = str(root.parent)
    # A partial clone fetches a missing object when it is read. The CLI reads only what the checkout holds.
    env["GIT_NO_LAZY_FETCH"] = "1"
    # A replacement object would make a commit read another commit's files. The CLI reads the commit as it is.
    env["GIT_NO_REPLACE_OBJECTS"] = "1"
    return run(
        [str(git), "-c", f"safe.directory={root}", *_NO_PROGRAMS, *args],
        env=env,
        cwd=root,
        timeout_seconds=_TIMEOUT_SECONDS,
        mem_bytes=None,
        max_stdout=_OUTPUT_CAP,
        max_stderr=_OUTPUT_CAP,
        expected_sha256=None,
    )


# Settings given on the command line win over the repository's own. These turn off, for this one command, the
# settings through which a read command could start a program: a file monitor, a pager, and a transport that would
# fetch a missing object. The commands the CLI runs reach none of them today.
_NO_PROGRAMS: tuple[str, ...] = tuple(
    part
    for setting in (
        "core.fsmonitor=false",
        "core.pager=cat",
        "protocol.allow=never",
        "protocol.file.allow=never",
        "protocol.ssh.allow=never",
        "protocol.ext.allow=never",
    )
    for part in ("-c", setting)
)

# What to do when git fails, for each command the CLI runs.
_REV_PARSE_HINT = (
    "The project folder (the folder that holds .iltero/config.yml, or the current folder) must be in a git "
    "repository with at least one commit. A checkout owned by another user is accepted for that repository only."
)
_CONFIG_HINT = "Check the repository's own git configuration."


def _ended_cleanly(result: Completed) -> bool:
    """Whether git finished within its time and its output was read whole."""
    return not result.timed_out and not result.overflowed


def _failed(result: Completed, command: str, repo: Path, hint: str) -> SourceNotIdentifiedError:
    detail = sanitize_tool_output(result.stderr.strip(), cap=200)
    return SourceNotIdentifiedError(f"git {command} failed in {repo.resolve()}: {detail or 'no output'}. {hint}")


def _rev_parse(repo: Path, scratch: Path, *args: str) -> str:
    result = _git(repo, scratch, "rev-parse", *args)
    if not _ended_cleanly(result) or result.returncode != 0:
        raise _failed(result, "rev-parse", repo, _REV_PARSE_HINT)
    return result.stdout.decode("utf-8", "replace").strip()


def head_commit(repo: Path, *, scratch: Path) -> str:
    """The full commit id the tree at ``repo`` is checked out at."""
    value = _rev_parse(repo, scratch, "--verify", "HEAD^{commit}").lower()
    if not _FULL_OBJECT_ID.fullmatch(value):
        raise SourceNotIdentifiedError(f"git did not return a full commit id for {repo}.")
    return value


def _object(repo: Path, scratch: Path, spec: str) -> str | None:
    """The full id of the object ``spec`` names, or ``None`` when the repository holds none."""
    result = _git(repo, scratch, "rev-parse", "--verify", "--quiet", spec)
    if not _ended_cleanly(result):
        raise _failed(result, "rev-parse", repo, _REV_PARSE_HINT)
    value = result.stdout.decode("utf-8", "replace").strip().lower()
    return value if result.returncode == 0 and _FULL_OBJECT_ID.fullmatch(value) else None


def folder_tree(repo: Path, commit: str, directory: str, *, scratch: Path) -> str | None:
    """The id of the tree of ``directory`` in ``commit``, or ``None`` when the commit holds no such folder.

    ``directory`` is relative to the repository's root ("." for the root), spelled exactly as git names it. A
    submodule's folder names a commit of another repository, not a tree, so it gives ``None`` too.
    """
    if not _FULL_OBJECT_ID.fullmatch(commit):
        raise SourceNotIdentifiedError(f"{commit!r} is not a full commit id.")
    found = _object(repo, scratch, f"{commit}^{{tree}}" if directory == "." else f"{commit}:{directory}/")
    if found is None:
        return None
    # A tree peels to itself. Any other object does not, or the repository does not hold it.
    return found if _object(repo, scratch, f"{found}^{{tree}}") == found else None


@dataclass(frozen=True)
class BranchRef:
    """The branch a tree is on, or why there is none."""

    name: str | None
    basis: Literal["named", "detached", "unnameable"]


def current_branch(repo: Path, *, scratch: Path) -> BranchRef:
    """The branch ``repo`` is on; ``detached`` for a bare commit checkout, ``unnameable`` for a name we refuse."""
    ref = _rev_parse(repo, scratch, "--symbolic-full-name", "HEAD")
    if ref == _DETACHED:
        return BranchRef(None, "detached")
    if not ref.startswith(_BRANCH_PREFIX):
        return BranchRef(None, "unnameable")
    try:
        return BranchRef(validate_branch_name(ref[len(_BRANCH_PREFIX) :], field="branch"), "named")
    except UsageError:
        logger.warning(
            "The CLI recorded the branch name of %s as unnameable, because it is not a plain identifier.", repo
        )
        return BranchRef(None, "unnameable")


def origin_repository(repo: Path, *, scratch: Path) -> str | None:
    """The repository ``repo`` was cloned from, as the path its ``origin`` remote names; ``None`` with no remote.

    Only the path is kept, such as ``owner/name``. The host and any user name or credential in the remote are not.
    """
    result = _git(repo, scratch, "config", "--get", _ORIGIN_URL)
    if _ended_cleanly(result) and result.returncode == _CONFIG_UNSET and not result.stdout.strip():
        return None
    if not _ended_cleanly(result) or result.returncode != 0:
        raise _failed(result, "config", repo, _CONFIG_HINT)
    return repository_path(result.stdout.decode("utf-8", "replace").strip())


def repository_path(url: str) -> str:
    """The path a remote names, such as ``owner/name``, without its host, credentials, query or ``.git`` ending.

    A remote that is a folder on this machine is named by the folder alone. A remote whose path holds anything but
    plain names is refused, so nothing else in it can reach a record.
    """
    if _TRANSPORT.match(url):
        raise SourceNotIdentifiedError("The origin remote uses a transport helper, so it names no repository path.")
    lowered = url.lower()
    # The query and fragment go first, so an ``@`` in them is never read as the end of a user name or password.
    address = _QUERY_OR_FRAGMENT.split(url, maxsplit=1)[0]
    if lowered.startswith(_FILE_SCHEME):
        path = _folder_name(url[len(_FILE_SCHEME) :])
    elif "://" in address:
        # The address is ``user:password@host:port/path``. The path starts at the first slash after the last ``@``.
        path = address.split("://", 1)[1].rsplit("@", 1)[-1].partition("/")[2]
    elif scp := _SCP_LIKE.match(address):
        path = scp["path"]
    else:
        path = _folder_name(url)
    path = path.split("?", 1)[0].split("#", 1)[0].strip("/").removesuffix(".git").strip("/")
    if not _REPOSITORY_PATH.fullmatch(path):
        raise SourceNotIdentifiedError(
            "The origin remote does not name a repository path of plain names. "
            "Set the origin remote to the repository's address."
        )
    return path


def _folder_name(path: str) -> str:
    """The name of a local folder, on any system. A ``.git`` folder is named by the folder it is in."""
    parts = [part for part in _SEPARATORS.split(path) if part]
    if parts and parts[-1] == ".git":
        parts.pop()
    return parts[-1] if parts else ""
