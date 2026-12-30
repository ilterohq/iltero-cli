"""Structural rules of the IaC change type, checked from the source.

They say how its readings, adapters, tool registry and identity code may depend on each other.
"""

from __future__ import annotations

import ast
from pathlib import Path

from tests.source_rules import PACKAGE, ROOT, dotted, imports, module_exists, modules, names_module

# The IaC tool registry. It imports each tool's adapter, so it is the one module outside the adapters that may.
IAC_TOOL_REGISTRY = "assurance/iac/tools.py"
# The module the IaC tool protocol is imported from, and the one the cloud resolver protocol is imported from.
IAC_TOOL_PROTOCOL = "iltero.assurance.iac.tool.IacTool"
CLOUD_RESOLVER_PROTOCOL = "iltero.assurance.iac.identity.resolver.CloudResolver"
# The modules that build a unit's identity record. No Terraform adapter may import them.
IDENTITY_RECORD_BUILDERS = ("iltero.assurance.iac.unit_identity", "iltero.assurance.iac.identity.record")
# The cloud resolver registry. It imports each cloud's resolver module, so it is the one module that may.
CLOUD_RESOLVER_REGISTRY = "assurance/iac/identity/resolvers.py"
# The package that decides identity, and its modules that name no cloud. Every other module in it is
# a cloud's module, which only the cloud resolver registry may import.
IDENTITY_PACKAGE = "assurance/iac/identity"
CLOUD_NEUTRAL_IDENTITY_MODULES = {"__init__", "resolver", "resolvers", "candidates", "record"}
# The modules that hold the IaC readings and the protocol each IaC tool implements. They name no tool.
IAC_READINGS_MODULES = {
    "assurance/iac/__init__.py",
    "assurance/iac/readings.py",
    "assurance/iac/options.py",
    "assurance/iac/tool.py",
}
# The folder of every IaC adapter, and the folder of the Terraform adapter inside it.
IAC_ADAPTERS = Path("assurance/iac/adapters")
TERRAFORM_ADAPTER = IAC_ADAPTERS / "terraform"
# The modules under ``assurance/`` that may import the registry. The commands choose a tool from it
# and pass it in. These modules need it for another reason: each finds the tool that a record or a
# state names.
IAC_TOOL_REGISTRY_IMPORTERS = {
    "assurance/iac/car/binding.py",
    "assurance/car/scope.py",
    "assurance/iac/run/retained.py",
    "assurance/iac/unit_identity.py",
}


def _is_adapter(name: str) -> bool:
    """Whether an imported name is in an ``adapters`` folder: an adapter, or the adapters' shared helpers."""
    return "adapters" in name.split(".")[:-1] or name.split(".")[-1] == "adapters"


class TestIacRules:
    def test_identity_never_imports_the_readers(self) -> None:
        """The resolver decides from candidates alone, so it can never know which tool read them."""
        offenders = []
        for path, tree in modules():
            parts = path.relative_to(PACKAGE).parts
            if not Path(*parts).is_relative_to(IDENTITY_PACKAGE):
                continue
            for name, _ in imports(tree, path):
                if _is_adapter(name):
                    offenders.append(f"{path.relative_to(ROOT)} imports {name}")
        assert offenders == []

    def test_the_iac_readings_never_import_an_adapter(self) -> None:
        """The readings name no tool, so the rest of the CLI can depend on them alone."""
        offenders = [
            f"{path.relative_to(ROOT)} imports {name}"
            for path, tree in modules()
            if path.relative_to(PACKAGE).as_posix() in IAC_READINGS_MODULES
            for name, _ in imports(tree, path)
            if _is_adapter(name)
        ]
        assert offenders == []

    def test_only_the_adapters_and_the_registry_import_a_terraform_adapter(self) -> None:
        """The rest of the CLI takes Terraform's output only through the ``IacTool`` it is handed."""
        offenders = sorted(
            f"{path.relative_to(ROOT)} imports {name}"
            for path, tree in modules()
            if not path.relative_to(PACKAGE).is_relative_to(IAC_ADAPTERS)
            and path.relative_to(PACKAGE).as_posix() != IAC_TOOL_REGISTRY
            for name, _ in imports(tree, path)
            if names_module(name, dotted(TERRAFORM_ADAPTER))
        )
        assert offenders == []

    def test_the_terraform_adapters_never_import_the_identity_record_builders(self) -> None:
        """A reader holds the tool's files to each other. Building the identity record is the domain's job."""
        offenders = sorted(
            f"{path.relative_to(ROOT)} imports {name}"
            for path, tree in modules()
            if path.relative_to(PACKAGE).is_relative_to(TERRAFORM_ADAPTER)
            for name, _ in imports(tree, path)
            if name.startswith(IDENTITY_RECORD_BUILDERS)
        )
        assert offenders == []

    def test_only_the_named_modules_under_assurance_import_the_iac_tool_registry(self) -> None:
        """Every other module is handed its tool, so no module picks one on its own."""
        importers = {
            path.relative_to(PACKAGE).as_posix()
            for path, tree in modules()
            if path.relative_to(PACKAGE).parts[0] == "assurance"
            and any(names_module(name, dotted(Path(IAC_TOOL_REGISTRY))) for name, _ in imports(tree, path))
        }
        assert importers == IAC_TOOL_REGISTRY_IMPORTERS

    def test_the_iac_tool_registry_imports_only_the_tool_modules_of_the_adapters(self) -> None:
        """The registry joins whole tools. A tool's parts stay behind the ``tool`` module of its folder."""
        tree = ast.parse((PACKAGE / IAC_TOOL_REGISTRY).read_text(encoding="utf-8"))
        adapters = [
            name.removeprefix(dotted(IAC_ADAPTERS) + ".").split(".")[:2]
            for name, _ in imports(tree, PACKAGE / IAC_TOOL_REGISTRY)
            if name.startswith(dotted(IAC_ADAPTERS) + ".")
        ]
        assert adapters
        assert all(parts[-1] == "tool" for parts in adapters)

    def test_the_iac_tool_protocol_is_imported_from_its_own_module(self) -> None:
        offenders = sorted(
            path.relative_to(PACKAGE).as_posix()
            for path, tree in modules()
            if any(name == dotted(Path(IAC_TOOL_REGISTRY)) + ".IacTool" for name, _ in imports(tree, path))
        )
        assert offenders == []

    def test_the_cloud_neutral_identity_modules_exist(self) -> None:
        """The named set stays true to the package: a module renamed or removed fails here."""
        present = {path.stem for path in (PACKAGE / IDENTITY_PACKAGE).glob("*.py")}
        assert CLOUD_NEUTRAL_IDENTITY_MODULES <= present

    def test_only_the_resolver_registry_imports_a_cloud_module(self) -> None:
        """The rest of the CLI asks ``RESOLVERS`` for a cloud's resolver, so no other module names a cloud.

        Every folder under the identity package is a cloud's, and so is every module not named cloud-neutral.
        """
        package = "iltero." + IDENTITY_PACKAGE.replace("/", ".")
        clouds = {
            f"{package}.{path.stem}"
            for path in (PACKAGE / IDENTITY_PACKAGE).glob("*.py")
            if path.stem not in CLOUD_NEUTRAL_IDENTITY_MODULES
        } | {f"{package}.{path.parent.name}" for path in (PACKAGE / IDENTITY_PACKAGE).glob("*/__init__.py")}
        assert clouds
        importers = {
            path.relative_to(PACKAGE).as_posix()
            for path, tree in modules()
            if any(name == cloud or name.startswith(f"{cloud}.") for name, _ in imports(tree, path) for cloud in clouds)
        }
        assert importers == {CLOUD_RESOLVER_REGISTRY}

    def test_the_cloud_resolver_protocol_is_imported_from_its_own_module(self) -> None:
        offenders = sorted(
            path.relative_to(PACKAGE).as_posix()
            for path, tree in modules()
            if any(name == dotted(Path(CLOUD_RESOLVER_REGISTRY)) + ".CloudResolver" for name, _ in imports(tree, path))
        )
        assert offenders == []

    def test_the_protocols_are_defined_where_the_rules_say(self) -> None:
        for name in (IAC_TOOL_PROTOCOL, CLOUD_RESOLVER_PROTOCOL):
            module, protocol = name.rsplit(".", 1)
            source = (PACKAGE / Path(*module.split(".")[1:])).with_suffix(".py").read_text(encoding="utf-8")
            assert f"class {protocol}(" in source, name

    def test_every_named_path_and_module_exists(self) -> None:
        """A rule that names a path or a module that does not exist would check nothing."""
        paths = {
            IAC_TOOL_REGISTRY,
            CLOUD_RESOLVER_REGISTRY,
            IDENTITY_PACKAGE,
            TERRAFORM_ADAPTER.as_posix(),
            *IAC_READINGS_MODULES,
            *IAC_TOOL_REGISTRY_IMPORTERS,
        }
        modules = {
            *IDENTITY_RECORD_BUILDERS,
            *(name.rsplit(".", 1)[0] for name in (IAC_TOOL_PROTOCOL, CLOUD_RESOLVER_PROTOCOL)),
        }
        assert sorted(path for path in paths if not (PACKAGE / path).exists()) == []
        assert sorted(module for module in modules if not module_exists(module)) == []

    def test_the_identity_rule_covers_files(self) -> None:
        assert [path for path, _ in modules() if path.is_relative_to(PACKAGE / IDENTITY_PACKAGE)]
