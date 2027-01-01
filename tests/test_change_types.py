"""Each change type's code stands apart from the others.

No change type imports another's code, in any layer. Shared code reaches a change type's code only where the list
below names it. Everything else that two change types both need lives outside their folders.
"""

from __future__ import annotations

from pathlib import Path

from tests.source_rules import PACKAGE, ROOT, dotted, imports, module_exists, modules, names_module
from tests.test_layering import CHANGE_TYPE_FOLDERS

# The folders of the IaC change, and of the image changes, in every layer that has one.
IAC_FOLDERS = (Path("assurance/iac"), Path("commands/iac"), Path("cloud/iac"))
IMAGE_FOLDERS = (Path("assurance/image"), Path("commands/image"), Path("cloud/image"))
# The folders of the three image change types: the build, the deployment and the scan of an external image.
IMAGE_CHANGE_TYPE_FOLDERS = (
    Path("assurance/image/build"),
    Path("assurance/image/deploy"),
    Path("assurance/image/scan"),
)
# The shared modules that still import a change type's code, and what each imports. Shared code should reach a
# change type only through a registry, so each entry is a known exception. A new import fails the test below, and
# so does an entry whose import has gone: remove it then.
SHARED_MODULES_THAT_IMPORT_A_CHANGE_TYPE = {
    "assurance/car/build.py": {"assurance.iac.context.plan"},
    "assurance/car/coverage.py": {"assurance.iac.context.plan"},
    "assurance/car/kept_files.py": {"assurance.iac.runtime.kept_files"},
    "assurance/car/claims.py": {
        "assurance.iac.car.binding",
        "assurance.iac.car.drift",
        "assurance.iac.runtime.reading",
        "assurance.image.build.record_checks",
        "assurance.image.deploy.record_checks",
        "assurance.image.scan.record_checks",
    },
    "assurance/car/report/activities/registry.py": {
        "assurance.iac.car.report",
        "assurance.iac.runtime.report",
        "assurance.image.build.report",
        "assurance.image.deploy.report",
        "assurance.image.scan.report",
    },
    "assurance/car/report/location.py": {"assurance.iac.tool"},
    "assurance/car/scope.py": {
        "assurance.iac.context.plan",
        "assurance.iac.readings",
        "assurance.iac.runtime.subjects",
        "assurance.iac.tools",
    },
    "assurance/car/stage_inputs.py": {"assurance.image.deploy.context"},
    "assurance/car/verify.py": {
        "assurance.iac.car.binding",
        "assurance.iac.runtime.identities_limit",
        "assurance.image.build.record_checks",
        "assurance.image.deploy.record_checks",
        "assurance.image.scan.record_checks",
    },
    "assurance/context/builder.py": {"assurance.iac.context.plan", "assurance.iac.readings"},
    "assurance/run/prior.py": {"assurance.iac.context.plan", "assurance.iac.readings", "assurance.iac.run.retained"},
    "assurance/run/record.py": {"assurance.iac.readings"},
    "cli.py": {
        "commands.iac.check",
        "commands.iac.evidence",
        "commands.iac.identity",
        "commands.iac.runtime",
        "commands.iac.state",
        "commands.image.check",
    },
    "cloud/routes.py": {"cloud.iac.applied_identities", "cloud.iac.runtime_routes"},
    "cloud/submit.py": {"assurance.iac.identity_extract"},
}


def _module_of(name: str) -> str | None:
    """The CLI module an imported name belongs to: the name itself, or its longest prefix that is a module.

    ``None`` for a name outside the CLI's package.
    """
    if not name.startswith("iltero."):
        return None
    parts = name.split(".")
    for end in range(len(parts), 1, -1):
        if module_exists(".".join(parts[:end])):
            return ".".join(parts[:end])
    return None


def _crossings(own: tuple[Path, ...], others: tuple[Path, ...]) -> list[str]:
    """Every import from a module in one of ``own`` into one of ``others``."""
    return sorted(
        f"{path.relative_to(ROOT)} imports {name}"
        for path, tree in modules()
        if any(path.relative_to(PACKAGE).is_relative_to(folder) for folder in own)
        for name, _ in imports(tree, path)
        if any(names_module(name, dotted(folder)) for folder in others)
    )


class TestChangeTypes:
    def test_the_iac_code_and_the_image_code_never_import_each_other(self) -> None:
        assert _crossings(IAC_FOLDERS, IMAGE_FOLDERS) == []
        assert _crossings(IMAGE_FOLDERS, IAC_FOLDERS) == []

    def test_no_change_type_imports_the_domain_code_of_another(self) -> None:
        """The image build, the image deployment and the scan of an external image are change types too, and stand apart
        like the IaC change."""
        offenders = [
            crossing
            for own in CHANGE_TYPE_FOLDERS
            for crossing in _crossings((own,), tuple(other for other in CHANGE_TYPE_FOLDERS if other != own))
        ]
        assert offenders == []

    def test_the_shared_image_modules_never_import_an_image_change_type(self) -> None:
        """A module under ``assurance/image`` outside the build, deployment and scan folders is shared, so it never
        imports any of those folders."""
        image = Path("assurance/image")
        shared = tuple(
            path.relative_to(PACKAGE)
            for path, _ in modules()
            if path.relative_to(PACKAGE).is_relative_to(image)
            and not any(path.relative_to(PACKAGE).is_relative_to(folder) for folder in IMAGE_CHANGE_TYPE_FOLDERS)
        )
        assert shared != ()
        assert _crossings(shared, IMAGE_CHANGE_TYPE_FOLDERS) == []

    def test_only_the_named_shared_modules_import_a_change_type(self) -> None:
        """Shared code reaches a change type's code only where ``SHARED_MODULES_THAT_IMPORT_A_CHANGE_TYPE`` says so."""
        folders = (*IAC_FOLDERS, *IMAGE_FOLDERS)
        found: dict[str, set[str]] = {}
        for path, tree in modules():
            relative = path.relative_to(PACKAGE)
            if any(relative.is_relative_to(folder) for folder in folders):
                continue
            for name, _ in imports(tree, path):
                module = _module_of(name)
                if module is not None and any(names_module(module, dotted(folder)) for folder in folders):
                    found.setdefault(relative.as_posix(), set()).add(module.removeprefix("iltero."))
        assert found == SHARED_MODULES_THAT_IMPORT_A_CHANGE_TYPE

    def test_every_named_folder_and_module_exists(self) -> None:
        """A rule over a folder that does not exist would check nothing."""
        named = [
            *IAC_FOLDERS,
            *IMAGE_FOLDERS,
            *CHANGE_TYPE_FOLDERS,
            *map(Path, SHARED_MODULES_THAT_IMPORT_A_CHANGE_TYPE),
        ]
        assert sorted(str(path) for path in named if not (PACKAGE / path).exists()) == []
