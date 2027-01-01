"""Structural rules of the package, checked from the source, not from behaviour.

Layers import only downward: core ← config ← assurance ← cloud ← commands.
A few modules carry rules of their own: ``hmac`` lives only in the CI-context
adapter, ``httpx`` never in the record code, no direct file writes under
``assurance/``, and the console is the only place that prints. Rules about
tracked files (no policy file outside the fixtures, no internal references)
belong to the public-surface gate, which sees the tree as Git does.

The rules of the IaC change type live in ``test_iac_layering.py``. The rules between change types live in
``test_change_types.py``.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

from tests.source_rules import PACKAGE, ROOT, imports, module_exists, modules

LAYERS = ("core", "config", "assurance", "cloud", "commands")
# Only the standard library and these third parties may be imported by core/.
CORE_THIRD_PARTY = {"pydantic", "pydantic_settings", "rich", "httpx"}
# The one contract module core may import. It holds the words and value shapes of a credential and imports only the
# standard library. The message sanitiser in core/exceptions.py reads it, so error messages and log text hide the same
# credentials a record's redaction hides.
CORE_MAY_IMPORT_FROM_THE_CONTRACT = "iltero_schemas.redaction.common.credentials"
COMMAND_MODULE_MAX_LINES = 300
# The commands, relative to the package, and the modules of ``cloud/`` each may import: the named exceptions to the
# layering. Each check command opens or joins its run on the server, stores what it wrote in the run's storage,
# and uploads it. The image check's build and deployment do the last two through one module they share. The scanner
# install command downloads the pinned scanners. The image statement command asks the server for a build run's
# statement. It and the keys command download the signing keys file.
COMMANDS_MAY_IMPORT_FROM_CLOUD = {
    Path("commands/iac/check.py"): (
        "iltero.cloud.iac.session",
        "iltero.cloud.submit",
        "iltero.cloud.artifacts.store",
    ),
    # The runtime check is recorded only in a run on the server: it opens the run and sends each unit's record. Its
    # output module reads only what became of the upload.
    Path("commands/iac/runtime.py"): (
        "iltero.cloud.iac.runtime_session",
        "iltero.cloud.iac.runtime_inputs",
        "iltero.cloud.iac.runtime_upload",
    ),
    Path("commands/iac/runtime_output.py"): ("iltero.cloud.iac.runtime_answers",),
    Path("commands/image/build.py"): ("iltero.cloud.image.build_session",),
    Path("commands/image/statement.py"): ("iltero.cloud.image.build_statement", "iltero.cloud.signing_keys_file"),
    # The keys command downloads the server's signing keys file. It needs no token.
    Path("commands/keys.py"): ("iltero.cloud.signing_keys_file",),
    Path("commands/image/deploy.py"): ("iltero.cloud.image.deploy_session",),
    # The fetch command reads the organization's own storage, with the reader's own credentials.
    Path("commands/storage.py"): ("iltero.cloud.artifacts.registry",),
    # The install command downloads the pinned scanners. It needs no token and never talks to the server.
    Path("commands/scanners.py"): ("iltero.cloud.download", "iltero.cloud.scanner_install"),
    Path("commands/image/served.py"): (
        "iltero.cloud.session",
        "iltero.cloud.submit",
        "iltero.cloud.artifacts.store",
    ),
}
# The commands folder that talks to the server, so it may import ``cloud/`` freely.
SERVER_COMMANDS = Path("commands/platform")
FILE_MAX_LINES = 500
# The modules that may name a GitHub Actions variable in a string. The provider in core
# reads them. The list of secret names names a token's variable so that the logger masks
# its value. The cloud-side module asks the runner for the job's identity token.
GITHUB_VARIABLE_MODULES = {"core/ci/github.py", "core/logging.py", "cloud/identity/github.py"}
# The prefixes of GitHub Actions variable names.
GITHUB_VARIABLE_PREFIXES = ("GITHUB_", "ACTIONS_")


# The modules that apply redaction, where a tree enters the runner: the context builder's parts and the artifact
# writer.
REDACTION_INGRESSES = {
    "assurance/iac/context/plan.py",
    "assurance/context/server_reply.py",
    "assurance/iac/context/deployment.py",
    "assurance/iac/context/settling.py",
    "assurance/image/artifact_context.py",
    "assurance/image/deploy/context.py",
    "assurance/artifacts/writer.py",
}
# The one module that calls the contract's redaction, turning a tree it cannot report on into an input error.
REDACTION_WRAPPER = "assurance/redaction/refusing.py"


def _importers(module: str, name: str) -> set[str]:
    """The CLI's modules that import ``name`` from ``module``, or the whole module."""
    importers = set()
    for path, tree in modules():
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module == module:
                if any(alias.name == name for alias in node.names):
                    importers.add(path.relative_to(ROOT / "iltero").as_posix())
            if isinstance(node, ast.Import) and any(alias.name == module for alias in node.names):
                importers.add(path.relative_to(ROOT / "iltero").as_posix())
    return importers


def _from_the_allowed_contract_module(name: str) -> bool:
    """Whether ``name`` is the contract module core may import, or a name inside it."""
    return name == CORE_MAY_IMPORT_FROM_THE_CONTRACT or name.startswith(f"{CORE_MAY_IMPORT_FROM_THE_CONTRACT}.")


# The names of a change type's record code when it sits at the top of the change type's folder, not in ``car/``.
RECORD_CODE_NAMES = ("record_checks", "report", "vulnerability_notes")
# The modules the image change types share for their record code.
SHARED_RECORD_CODE = (
    Path("assurance/image/scan_notes.py"),
    Path("assurance/image/platform_index.py"),
    Path("assurance/image/vulnerability_notes.py"),
)
# The folder of each change type's domain code. ``tests/test_change_types.py`` holds the rules between them.
CHANGE_TYPE_FOLDERS = (
    Path("assurance/iac"),
    Path("assurance/image/build"),
    Path("assurance/image/deploy"),
    Path("assurance/image/scan"),
)
# The modules that open a connection (to the server, and to download a pinned scanner's files), the one that
# verifies a signature, and the one that prints.
CONNECTION_MODULES = (Path("cloud/transport.py"), Path("cloud/download.py"))
BUNDLE_TRUST_MODULE = Path("assurance/bundle/trust.py")
CONSOLE_MODULE = Path("core/console.py")
# The modules that may name the NO_MATCH alias: the two local queries, and the exit-code table.
NO_MATCH_MODULES = (Path("commands/environment.py"), Path("commands/record.py"), Path("core/exit_codes.py"))


def _is_record_code(path: Path) -> bool:
    """Whether a module writes, verifies or reports a record, in the shared ``car`` package or a change type's."""
    parts = path.relative_to(PACKAGE).parts
    in_car = parts[0] == "assurance" and "car" in parts[:-1]
    shared = Path(*parts) in SHARED_RECORD_CODE
    return in_car or shared or (Path(*parts[:-1]) in CHANGE_TYPE_FOLDERS and path.stem in RECORD_CODE_NAMES)


def _layer(path: Path) -> str | None:
    parts = path.relative_to(PACKAGE).parts
    return parts[0] if parts[0] in LAYERS else None


def _stdlib(name: str) -> bool:
    return name.split(".")[0] in sys.stdlib_module_names


class TestLayers:
    def test_each_layer_imports_only_lower_layers(self) -> None:
        offenders = []
        for path, tree in modules():
            layer = _layer(path)
            for name, _ in imports(tree, path):
                if not name.startswith("iltero."):
                    continue
                target = name.split(".")[1] if len(name.split(".")) > 1 else ""
                if target not in LAYERS:
                    continue
                if layer is None:
                    continue
                if LAYERS.index(target) > LAYERS.index(layer):
                    offenders.append(f"{path.relative_to(ROOT)} imports {name}")
        assert offenders == []

    def test_commands_import_cloud_only_from_the_named_exception(self) -> None:
        offenders = []
        for path, tree in modules():
            if _layer(path) != "commands" or path.relative_to(PACKAGE).is_relative_to(SERVER_COMMANDS):
                continue
            allowed = COMMANDS_MAY_IMPORT_FROM_CLOUD.get(path.relative_to(PACKAGE), ())
            for name, _ in imports(tree, path):
                named = any(name == m or name.startswith(f"{m}.") for m in allowed)
                if name.startswith("iltero.cloud") and not named:
                    offenders.append(f"{path.relative_to(ROOT)} imports {name}")
        assert offenders == []

    def test_assurance_never_imports_commands_or_cloud(self) -> None:
        offenders = [
            f"{path.relative_to(ROOT)} imports {name}"
            for path, tree in modules()
            if _layer(path) == "assurance"
            for name, _ in imports(tree, path)
            if name.startswith(("iltero.commands", "iltero.cloud"))
        ]
        assert offenders == []

    def test_bundle_never_imports_record_code(self) -> None:
        """The record code checks bundles, so the bundle code must not depend on it."""
        offenders = [
            f"{path.relative_to(ROOT)} imports {name}"
            for path, tree in modules()
            if path.relative_to(PACKAGE).is_relative_to(Path("assurance/bundle"))
            for name, _ in imports(tree, path)
            if name.startswith("iltero.assurance.car")
        ]
        assert offenders == []

    def test_core_imports_only_stdlib_and_the_allowed_third_parties(self) -> None:
        offenders = []
        for path, tree in modules():
            if _layer(path) != "core":
                continue
            for name, _ in imports(tree):
                top = name.split(".")[0]
                if top in ("iltero", "__future__") or _stdlib(name) or top in CORE_THIRD_PARTY:
                    continue
                if _from_the_allowed_contract_module(name):
                    continue
                offenders.append(f"{path.relative_to(ROOT)} imports {name}")
        assert offenders == []

    def test_core_imports_from_the_contract_only_its_credential_words(self) -> None:
        offenders = [
            f"{path.relative_to(ROOT)} imports {name}"
            for path, tree in modules()
            if _layer(path) == "core"
            for name, _ in imports(tree)
            if name.startswith("iltero_schemas") and not _from_the_allowed_contract_module(name)
        ]
        assert offenders == []

    def test_no_inline_imports(self) -> None:
        """Imports live at module level; the one tolerated shape is a platform guard at module level."""
        offenders = []
        for path, tree in modules():
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    for inner in ast.walk(node):
                        if isinstance(inner, (ast.Import, ast.ImportFrom)):
                            offenders.append(f"{path.relative_to(ROOT)}:{inner.lineno}")
        assert offenders == []


class TestModuleRules:
    def test_github_variables_are_named_only_by_the_allowed_modules(self) -> None:
        """The rest of the CLI asks the CI provider registry, so no string in it names a GitHub variable.

        The check reads string constants, so a comment or a docstring that
        mentions a variable does not count, and a name built in code does.
        """
        offenders = sorted(
            f"{path.relative_to(PACKAGE).as_posix()}:{node.lineno}"
            for path, tree in modules()
            if path.relative_to(PACKAGE).as_posix() not in GITHUB_VARIABLE_MODULES
            for node in ast.walk(tree)
            if isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and any(prefix in node.value for prefix in GITHUB_VARIABLE_PREFIXES)
        )
        assert offenders == []

    def test_hmac_only_in_the_ci_context_adapter(self) -> None:
        offenders = [
            str(path.relative_to(ROOT))
            for path, tree in modules()
            if any(name == "hmac" or name.startswith("hmac.") for name, _ in imports(tree))
            and path.relative_to(PACKAGE) != Path("assurance/adapters/ci_context.py")
        ]
        assert offenders == []

    def test_the_run_digest_key_is_read_only_by_the_server_client(self) -> None:
        """Only the server client builds a run's key and digests a plan with it. The rest of the CLI holds the rule."""
        keyed = ("RunDigestKey", "keyed_plan_digest", "keyed_digest", "keyed_given_file_digest")
        offenders = [
            str(path.relative_to(ROOT))
            for path, tree in modules()
            if any(name.rsplit(".", 1)[-1] in keyed for name, _ in imports(tree))
            and path.relative_to(PACKAGE).parts[0] != "cloud"
        ]
        assert offenders == []

    def test_no_module_reads_the_published_vector_key(self) -> None:
        """The vector key is for building and checking the contract's sample records. No run ever uses it."""
        offenders = [
            str(path.relative_to(ROOT))
            for path, tree in modules()
            if any(
                name.rsplit(".", 1)[-1] in ("for_vectors", "vector_run_digest_key")
                or name.startswith("iltero_schemas.vectors")
                for name, _ in imports(tree)
            )
            or any(isinstance(node, ast.Attribute) and node.attr == "for_vectors" for node in ast.walk(tree))
        ]
        assert offenders == []

    def test_httpx_only_in_the_connection_modules(self) -> None:
        """Only the two connection modules may import httpx, so every connection follows their rules."""
        offenders = [
            str(path.relative_to(ROOT))
            for path, tree in modules()
            if any(name == "httpx" or name.startswith("httpx.") for name, _ in imports(tree))
            and path.relative_to(PACKAGE) not in CONNECTION_MODULES
        ]
        assert offenders == []

    def test_cryptography_only_in_the_bundle_trust_check(self) -> None:
        """A bundle's signature is verified in one place, whether it was served or kept."""
        offenders = [
            str(path.relative_to(ROOT))
            for path, tree in modules()
            if any(name == "cryptography" or name.startswith("cryptography.") for name, _ in imports(tree))
            and path.relative_to(PACKAGE) != BUNDLE_TRUST_MODULE
        ]
        assert offenders == []

    def test_no_redirect_following_and_no_switched_off_certificate_check(self) -> None:
        offenders = sorted(
            f"{path.relative_to(PACKAGE).as_posix()}:{node.lineno}"
            for path, tree in modules()
            for node in ast.walk(tree)
            if isinstance(node, ast.keyword)
            and (node.arg, getattr(node.value, "value", None)) in (("follow_redirects", True), ("verify", False))
        )
        assert offenders == []

    def test_no_httpx_in_the_record_code(self) -> None:
        offenders = [
            str(path.relative_to(ROOT))
            for path, tree in modules()
            if _is_record_code(path) and any(name.startswith("httpx") for name, _ in imports(tree))
        ]
        assert offenders == []

    def test_no_direct_writes_under_assurance(self) -> None:
        """Every write goes through core.fs; ``write_text``/``write_bytes``/``open(..., "w")`` are forbidden there."""
        offenders = []
        for path, tree in modules():
            if _layer(path) != "assurance":
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    func = node.func
                    attr = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
                    if attr in ("write_text", "write_bytes"):
                        offenders.append(f"{path.relative_to(ROOT)}:{node.lineno}")
                    modes = [*node.args[1:2], *(kw.value for kw in node.keywords if kw.arg == "mode")]
                    if attr == "open" and any(
                        isinstance(m, ast.Constant) and isinstance(m.value, str) and set(m.value) & set("wax+")
                        for m in modes
                    ):
                        offenders.append(f"{path.relative_to(ROOT)}:{node.lineno}")
        assert offenders == []

    def test_redaction_is_applied_only_where_a_tree_enters_the_runner(self) -> None:
        """The CLI's ``redact_or_refuse`` is imported only where a tree enters the runner, and the contract's
        ``redact`` only by it.

        The context builder (the plan, the facts at pre-deploy, the deployment part at post-deploy, the values after
        the apply that a postponed check reads at post-verify, an image build's image and reports, and an image
        deployment's parts) and the artifact writer.
        """
        assert _importers("iltero.assurance.redaction.refusing", "redact_or_refuse") == REDACTION_INGRESSES
        assert _importers("iltero_schemas.redaction.common.apply", "redact") == {REDACTION_WRAPPER}

    def test_only_the_console_module_prints(self) -> None:
        """Every string shown to a user passes through core.console."""
        offenders = []
        for path, tree in modules():
            if path.relative_to(PACKAGE) == CONSOLE_MODULE:
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    func = node.func
                    if isinstance(func, ast.Name) and func.id == "print":
                        offenders.append(f"{path.relative_to(ROOT)}:{node.lineno} print()")
                    if isinstance(func, ast.Attribute) and func.attr == "write":
                        value = func.value
                        if isinstance(value, ast.Attribute) and value.attr in ("stdout", "stderr"):
                            offenders.append(f"{path.relative_to(ROOT)}:{node.lineno} sys.{value.attr}.write")
                    if isinstance(func, ast.Attribute) and func.attr == "echo":
                        offenders.append(f"{path.relative_to(ROOT)}:{node.lineno} echo")
                if isinstance(node, ast.Call) and (
                    (isinstance(node.func, ast.Name) and node.func.id == "Console")
                    or (isinstance(node.func, ast.Attribute) and node.func.attr == "Console")
                ):
                    offenders.append(f"{path.relative_to(ROOT)}:{node.lineno} Console()")
        assert offenders == []

    def test_no_match_alias_is_used_only_by_the_two_local_queries(self) -> None:
        offenders = [
            str(path.relative_to(ROOT))
            for path, _ in modules()
            if "NO_MATCH" in path.read_text(encoding="utf-8") and path.relative_to(PACKAGE) not in NO_MATCH_MODULES
        ]
        assert offenders == []

    def test_logging_never_imports_exceptions(self) -> None:
        tree = ast.parse((PACKAGE / "core" / "logging.py").read_text(encoding="utf-8"))
        assert not any(name.startswith("iltero.core.exceptions") for name, _ in imports(tree))


def _lines(path: Path) -> int:
    return len(path.read_text(encoding="utf-8").splitlines())


class TestSizes:
    def test_every_file_is_under_the_limit(self) -> None:
        big = [f"{path.relative_to(ROOT)}: {_lines(path)}" for path, _ in modules() if _lines(path) > FILE_MAX_LINES]
        assert big == []

    def test_command_modules_are_thin(self) -> None:
        big = [
            f"{path.relative_to(ROOT)}: {_lines(path)}"
            for path, _ in modules()
            if _layer(path) == "commands" and _lines(path) > COMMAND_MODULE_MAX_LINES
        ]
        assert big == []


class TestTrackedFiles:
    def test_no_vendored_binary_in_the_source_tree(self) -> None:
        assert not (PACKAGE / "_vendor").exists() or not any((PACKAGE / "_vendor").iterdir())


class TestNamedPathsExist:
    """Every path and module the rules name exists, so that no rule passes because it checks nothing."""

    def test_every_named_path_exists(self) -> None:
        named = {
            SERVER_COMMANDS.as_posix(),
            *GITHUB_VARIABLE_MODULES,
            *REDACTION_INGRESSES,
            *(folder.as_posix() for folder in CHANGE_TYPE_FOLDERS),
            *(path.as_posix() for path in COMMANDS_MAY_IMPORT_FROM_CLOUD),
            *(path.as_posix() for path in CONNECTION_MODULES),
            *(path.as_posix() for path in (BUNDLE_TRUST_MODULE, CONSOLE_MODULE, *NO_MATCH_MODULES)),
        }
        assert sorted(path for path in named if not (PACKAGE / path).exists()) == []

    def test_every_named_module_exists(self) -> None:
        named = {
            *(module for modules in COMMANDS_MAY_IMPORT_FROM_CLOUD.values() for module in modules),
        }
        assert sorted(module for module in named if not module_exists(module)) == []

    def test_the_image_notes_both_change_types_share_are_record_code(self) -> None:
        record_code = {path.relative_to(PACKAGE) for path, _ in modules() if _is_record_code(path)}
        assert set(SHARED_RECORD_CODE) <= record_code
        assert Path("assurance/image/vulnerability_notes.py") in record_code
        assert Path("assurance/image/deploy/vulnerability_notes.py") in record_code

    def test_the_record_code_rule_covers_every_change_type(self) -> None:
        record_code = {path.relative_to(PACKAGE).parts[:2] for path, _ in modules() if _is_record_code(path)}
        assert {("assurance", "car"), ("assurance", "iac"), ("assurance", "image")} <= record_code
        top_level = {path.stem for path, _ in modules() if path.relative_to(PACKAGE).parent in CHANGE_TYPE_FOLDERS}
        assert set(RECORD_CODE_NAMES) <= top_level


class TestSelf:
    def test_relative_imports_are_resolved(self) -> None:
        tree = ast.parse("from ..cloud import runs\nfrom . import x\nfrom iltero.core import fs\n")
        names = [name for name, _ in imports(tree, PACKAGE / "commands" / "iac.py")]
        assert names == ["iltero.cloud.runs", "iltero.commands.x", "iltero.core.fs"]
