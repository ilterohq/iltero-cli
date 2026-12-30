"""Attribution through ``git rev-parse`` and the origin remote only, in the evaluated tree."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

from iltero.core import git as git_mod
from iltero.core.exceptions import SourceNotIdentifiedError


def _git(repo: Path, *args: str) -> str:
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    return subprocess.run(["git", *args], cwd=repo, env=env, capture_output=True, text=True, check=True).stdout.strip()


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.delenv("ILTERO_REFUSE_UNTRUSTED_PROGRAMS", raising=False)
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "--allow-empty", "-m", "one")
    return repo


def test_head_commit_is_the_full_sha(repo: Path, scratch: Path) -> None:
    assert git_mod.head_commit(repo, scratch=scratch) == _git(repo, "rev-parse", "HEAD")


def test_current_branch(repo: Path, scratch: Path) -> None:
    assert git_mod.current_branch(repo, scratch=scratch) == git_mod.BranchRef("main", "named")


def test_detached_head_has_no_branch_and_says_so(repo: Path, scratch: Path) -> None:
    _git(repo, "checkout", "-q", "--detach")
    assert git_mod.current_branch(repo, scratch=scratch) == git_mod.BranchRef(None, "detached")


def test_a_tag_sharing_the_branch_name_does_not_change_the_branch(repo: Path, scratch: Path) -> None:
    _git(repo, "tag", "main")
    assert git_mod.current_branch(repo, scratch=scratch).name == "main"


def test_an_unportable_branch_name_is_unnameable(repo: Path, scratch: Path, caplog: pytest.LogCaptureFixture) -> None:
    _git(repo, "checkout", "-q", "-b", "feature/ünicode")
    ref = git_mod.current_branch(repo, scratch=scratch)
    assert ref == git_mod.BranchRef(None, "unnameable")
    assert "ünicode" not in caplog.text


def test_head_commit_is_a_full_object_id(repo: Path, scratch: Path) -> None:
    value = git_mod.head_commit(repo, scratch=scratch)
    assert len(value) == 40 and value == value.lower()


def test_a_missing_tree_is_an_attribution_failure(tmp_path: Path, scratch: Path) -> None:
    with pytest.raises(SourceNotIdentifiedError, match="not a folder"):
        git_mod.head_commit(tmp_path / "gone", scratch=scratch)


def test_discovery_does_not_walk_above_the_given_tree(repo: Path, scratch: Path) -> None:
    """A plain directory inside a repository is not attributed to the repository above it."""
    inner = repo / "plain"
    inner.mkdir()
    with pytest.raises(SourceNotIdentifiedError):
        git_mod.head_commit(inner, scratch=scratch)


def test_attributes_the_given_tree_not_the_working_directory(
    repo: Path, scratch: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    other = tmp_path / "other"
    other.mkdir()
    _git(other, "init", "-q", "-b", "main")
    _git(other, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "--allow-empty", "-m", "x")
    monkeypatch.chdir(other)
    assert git_mod.head_commit(repo, scratch=scratch) == _git(repo, "rev-parse", "HEAD")


def test_inherited_git_dir_cannot_redirect_attribution(
    repo: Path, scratch: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    other = tmp_path / "other"
    other.mkdir()
    _git(other, "init", "-q", "-b", "main")
    _git(other, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "--allow-empty", "-m", "x")
    expected = _git(repo, "rev-parse", "HEAD")
    monkeypatch.setenv("GIT_DIR", str(other / ".git"))
    assert git_mod.head_commit(repo, scratch=scratch) == expected


def test_not_a_repository_is_an_attribution_failure(
    tmp_path: Path, scratch: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("ILTERO_REFUSE_UNTRUSTED_PROGRAMS", raising=False)
    plain = tmp_path / "plain"
    plain.mkdir()
    with pytest.raises(SourceNotIdentifiedError, match="rev-parse failed") as raised:
        git_mod.head_commit(plain, scratch=scratch)
    assert "?." not in raised.value.message and "at least one commit" in raised.value.message


def test_missing_git_is_an_attribution_failure(repo: Path, scratch: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(git_mod, "locate", lambda _name: None)
    with pytest.raises(SourceNotIdentifiedError, match="did not find git"):
        git_mod.head_commit(repo, scratch=scratch)


def test_only_rev_parse_is_ever_invoked(repo: Path, scratch: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []
    real_run = git_mod.run

    def spy(argv: list[str], **kwargs: object) -> object:
        seen.append(list(argv))
        return real_run(argv, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(git_mod, "run", spy)
    git_mod.head_commit(repo, scratch=scratch)
    git_mod.current_branch(repo, scratch=scratch)
    settings = ["-c", f"safe.directory={repo.resolve()}", *git_mod._NO_PROGRAMS]
    assert seen and all(argv[1:-3] == settings and argv[-3] == "rev-parse" for argv in seen)


def test_a_hostile_config_in_the_tree_does_not_run_code(repo: Path, scratch: Path) -> None:
    """A repository can point ``core.fsmonitor``/``core.pager`` at a command; ``rev-parse`` never consults them."""
    marker = scratch / "pwned"
    with (repo / ".git" / "config").open("a") as config:
        config.write(
            f'[core]\n\tfsmonitor = "touch {marker.as_posix()}"\n\tpager = "touch {marker.as_posix()}"\n'
            f'[alias]\n\trev-parse = "!touch {marker.as_posix()}"\n'
        )
    git_mod.head_commit(repo, scratch=scratch)
    git_mod.current_branch(repo, scratch=scratch)
    assert not marker.exists()


def test_a_checkout_with_no_origin_remote_names_no_repository(repo: Path, scratch: Path) -> None:
    assert git_mod.origin_repository(repo, scratch=scratch) is None


def test_the_repository_is_the_path_the_origin_remote_names(repo: Path, scratch: Path) -> None:
    _git(repo, "remote", "add", "origin", "https://git.example.test/acme/infra.git")
    assert git_mod.origin_repository(repo, scratch=scratch) == "acme/infra"


@pytest.mark.parametrize(
    ("url", "path"),
    [
        ("https://git.example.test/acme/infra.git", "acme/infra"),
        ("https://user:secret-value@git.example.test/acme/infra", "acme/infra"),
        ("https://user:pa/ss@git.example.test/acme/infra.git", "acme/infra"),
        ("ssh://git@git.example.test:22/acme/infra.git/", "acme/infra"),
        ("ssh://git@git.example.test:22/acme/infra", "acme/infra"),
        ("git@git.example.test:acme/infra.git", "acme/infra"),
        ("user:secret-value@git.example.test:acme/infra.git", "acme/infra"),
        ("git@[::1]:acme/infra.git", "acme/infra"),
        ("git.example.test:/srv/git/infra.git", "srv/git/infra"),
        ("https://git.example.test/group/sub/infra.git?x=1", "group/sub/infra"),
        ("https://git.example.test/acme/infra.git?token=user@example.test/secret-value", "acme/infra"),
        ("https://git.example.test/acme/infra.git?by=user@example.test", "acme/infra"),
        ("https://git.example.test/acme/infra.git#user@example.test/secret-value", "acme/infra"),
        ("git@git.example.test:acme/infra.git?t=user@host:secret-value", "acme/infra"),
        ("file:///srv/repos/infra.git", "infra"),
        ("FILE:///srv/someone/infra", "infra"),
        ("file:///srv/infra/.git", "infra"),
        ("/srv/repos/infra", "infra"),
        ("/srv/repos/infra/.git", "infra"),
        ("../infra.git", "infra"),
        ("C:\\Users\\someone\\infra", "infra"),
        ("C:\\Users\\someone\\infra\\.git", "infra"),
    ],
)
def test_a_remote_is_named_by_its_path_without_host_credentials_or_local_folders(url: str, path: str) -> None:
    assert git_mod.repository_path(url) == path


@pytest.mark.parametrize(
    "url",
    ["", "https://git.example.test/", "https://git.example.test/.git", "git@host:/", "https://h/o/r;tok=1", "a b"],
)
def test_a_remote_that_names_no_plain_path_is_an_attribution_error(url: str) -> None:
    with pytest.raises(SourceNotIdentifiedError, match="does not name a repository path of plain names"):
        git_mod.repository_path(url)


@pytest.mark.parametrize("url", ["ext::ssh -i key host %S /srv/repo", "codecommit::us-east-1://repo"])
def test_a_remote_through_a_transport_helper_is_an_attribution_error(url: str) -> None:
    with pytest.raises(SourceNotIdentifiedError, match="transport helper"):
        git_mod.repository_path(url)


def test_a_git_config_failure_is_an_attribution_error(repo: Path, scratch: Path) -> None:
    (repo / ".git" / "config").write_text('[remote "origin"\n', encoding="utf-8")
    with pytest.raises(SourceNotIdentifiedError, match="git config failed"):
        git_mod.origin_repository(repo, scratch=scratch)


def test_git_only_reads_the_commit_and_the_remote_s_address(
    repo: Path, scratch: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Git runs at the repository's root, which may hold other teams' code. The CLI never asks git to list or read
    their files. It runs only ``rev-parse``, and ``config`` to read the setting that names the remote."""
    commands: list[str] = []
    real_run = git_mod.run

    def recorded(argv: list[str], **options: Any) -> Any:
        rest = argv[1:]
        while rest[:1] == ["-c"]:
            rest = rest[2:]
        commands.append(rest[0])
        return real_run(argv, **options)

    monkeypatch.setattr(git_mod, "run", recorded)
    git_mod.head_commit(repo, scratch=scratch)
    git_mod.current_branch(repo, scratch=scratch)
    git_mod.origin_repository(repo, scratch=scratch)
    git_mod.folder_tree(repo, git_mod.head_commit(repo, scratch=scratch), ".", scratch=scratch)
    assert set(commands) == {"rev-parse", "config"}


def test_only_the_git_module_starts_git() -> None:
    """``doctor`` also finds git, to report where it is, and never starts it."""
    package = Path(git_mod.__file__).parent.parent
    starting = sorted(
        path.relative_to(package).as_posix()
        for path in package.rglob("*.py")
        if 'locate("git")' in path.read_text(encoding="utf-8")
    )
    assert starting == ["assurance/health.py", "core/git.py"]


def test_a_folder_s_tree_is_named_only_as_git_names_it(repo: Path, scratch: Path) -> None:
    (repo / "infra").mkdir()
    (repo / "infra" / "main.tf").write_text("", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "infra")
    commit = git_mod.head_commit(repo, scratch=scratch)
    assert git_mod.folder_tree(repo, commit, "infra", scratch=scratch) == _git(repo, "rev-parse", "HEAD:infra")
    assert git_mod.folder_tree(repo, commit, ".", scratch=scratch) == _git(repo, "rev-parse", "HEAD^{tree}")
    assert git_mod.folder_tree(repo, commit, "Infra", scratch=scratch) is None
    assert git_mod.folder_tree(repo, commit, "infra/main.tf", scratch=scratch) is None
    assert git_mod.folder_tree(repo, commit, "missing", scratch=scratch) is None
    # The tree is read at the commit named, never at whatever the checkout is at now.
    first = _git(repo, "rev-parse", "HEAD~1")
    assert git_mod.folder_tree(repo, first, "infra", scratch=scratch) is None


def test_a_submodule_s_folder_has_no_tree_in_its_parent(repo: Path, scratch: Path, tmp_path: Path) -> None:
    """The parent repository names a submodule by a commit of the other repository, never by a tree of its own."""
    other = tmp_path / "other"
    other.mkdir()
    _git(other, "init", "-q", "-b", "main")
    _git(other, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "--allow-empty", "-m", "o")
    _git(repo, "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(other), "vendored")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "submodule")
    commit = git_mod.head_commit(repo, scratch=scratch)
    assert git_mod.folder_tree(repo, commit, "vendored", scratch=scratch) is None


@pytest.mark.skipif(os.name == "nt", reason="creating a link needs a privilege on Windows")
def test_a_folder_git_stores_as_a_link_has_no_tree(repo: Path, scratch: Path) -> None:
    (repo / "real").mkdir()
    (repo / "real" / "main.tf").write_text("", encoding="utf-8")
    (repo / "linked").symlink_to("real")
    _git(repo, "add", "-A")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "link")
    assert git_mod.folder_tree(repo, git_mod.head_commit(repo, scratch=scratch), "linked", scratch=scratch) is None


def test_a_replacement_object_never_changes_the_tree_read(repo: Path, scratch: Path) -> None:
    """A commit's files are its own, even when the repository holds a replacement for it."""
    commit = git_mod.head_commit(repo, scratch=scratch)
    tree = git_mod.folder_tree(repo, commit, ".", scratch=scratch)
    (repo / "other.txt").write_text("x", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "other")
    _git(repo, "replace", commit, _git(repo, "rev-parse", "HEAD"))
    assert git_mod.folder_tree(repo, commit, ".", scratch=scratch) == tree
