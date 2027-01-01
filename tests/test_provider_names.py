"""Products are named in code only in their own modules and in the registries that list them."""

from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

import iltero

PACKAGE = Path(iltero.__file__).parent
# A product's name in a text, or as part of a name in the code. The ``(?-i:...)`` parts find a name inside a joined one,
# such as ``AwsResolver``, ``AWSResolver`` or ``awsRegion``, and do not find "arn" in "Warning".
_PRODUCT = re.compile(
    r"github|gitlab|azure|(?<![a-z])(aws|arns?|gcp)(?![a-z])|(?-i:Aws|Arn|Gcp)|(?<![a-z0-9])s3(?![a-z0-9])|(?-i:S3)"
    r"|(?-i:(?<![A-Z])(AWS|ARN|GCP)(?=[A-Z][a-z]))|(?-i:(?<![a-z])(aws|arn|gcp)(?=[A-Z]))"
    r"|amazon|boto|google.?cloud|terraform|opentofu|prowler|buildx|buildkit(?!e)|junit|kubernetes|k8s"
    r"|trivy|grype|checkov",
    re.IGNORECASE,
)
# The modules of one product.
_PRODUCT_MODULES = (
    "assurance/iac/adapters/scanners/",
    "assurance/iac/adapters/terraform/",
    "assurance/iac/identity/aws/",
    "assurance/image/build/adapters/buildx/",
    "assurance/image/build/adapters/junit/",
    "assurance/image/deploy/adapters/kubernetes/",
    "assurance/image/vulnerability_databases/grype.py",
    "assurance/image/vulnerability_databases/trivy.py",
    "assurance/image/vulnerability_scanners/grype.py",
    "assurance/image/vulnerability_scanners/trivy.py",
    "assurance/scanners/pinned/checkov.py",
    "assurance/scanners/pinned/grype.py",
    "assurance/scanners/pinned/trivy.py",
    "cloud/artifacts/aws",
    "cloud/identity/github.py",
    "cloud/models/aws_artifact_store.py",
    "cloud/models/github_actions.py",
    "core/ci/github.py",
)
# The registries, which name each product to list it.
_REGISTRIES = (
    "assurance/iac/identity/resolvers.py",
    "assurance/iac/run/scanners.py",
    "assurance/iac/tools.py",
    "assurance/image/build/build_tools.py",
    "assurance/image/build/reports.py",
    "assurance/image/deploy/workload_readers.py",
    "assurance/image/vulnerability_databases/prepare.py",
    "assurance/image/vulnerability_scanners/registry.py",
    "assurance/scanners/pinned/registry.py",
    "cloud/artifacts/registry.py",
    "cloud/identity/registry.py",
    "core/ci/registry.py",
)
# For each kind of product, the one module that names its types, so that the rest of the code uses a neutral name.
_TYPES_OF_EVERY_PRODUCT = (
    "assurance/image/build/report_of_tests.py",
    "assurance/image/vulnerability_scanners/report.py",
    "cloud/models/artifact_store.py",
    "cloud/models/ci_identity.py",
)
# What a log or an error message must hide, for every product at once.
_HIDES_SECRETS = ("core/exceptions.py", "core/logging.py")
# The fixed list of programs the CLI may start, which no registration may widen.
_MAY_START_PROGRAMS = ("core/subprocess.py",)
_MAY_NAME_A_PRODUCT = (
    *_PRODUCT_MODULES,
    *_REGISTRIES,
    *_TYPES_OF_EVERY_PRODUCT,
    *_HIDES_SECRETS,
    *_MAY_START_PROGRAMS,
)


def _names_of(node: ast.AST) -> list[str]:
    """The names ``node`` writes in the code: a variable, attribute, argument, class, function or import."""
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, ast.Attribute):
        return [node.attr]
    if isinstance(node, ast.arg | ast.keyword):
        return [node.arg or ""]
    if isinstance(node, ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
        return [node.name]
    if isinstance(node, ast.alias):
        return [node.name, node.asname or ""]
    if isinstance(node, ast.ImportFrom):
        return [node.module or ""]
    return []


def _named_products(source: str) -> list[int]:
    """Each line of ``source`` that names a product in a text or a name. Docstrings and comments may name one as an
    example."""
    tree = ast.parse(source)
    documented = (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
    docstrings = {
        id(node.body[0].value)
        for node in ast.walk(tree)
        if isinstance(node, documented) and node.body and isinstance(node.body[0], ast.Expr)
    }
    found = set()
    for node in ast.walk(tree):
        texts = _names_of(node)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings:
            texts = [node.value]
        if any(_PRODUCT.search(text) for text in texts):
            found.add(node.lineno)  # type: ignore[attr-defined]
    return sorted(found)


def test_only_a_products_own_module_and_a_registry_name_it() -> None:
    found = []
    for path in sorted(PACKAGE.rglob("*.py")):
        name = path.relative_to(PACKAGE).as_posix()
        if not name.startswith(_MAY_NAME_A_PRODUCT):
            found += [f"{name}:{line}" for line in _named_products(path.read_text(encoding="utf-8"))]
    assert found == []


@pytest.mark.parametrize("name", _MAY_NAME_A_PRODUCT)
def test_every_listed_module_exists_and_names_a_product(name: str) -> None:
    folder, _, start = name.rpartition("/")
    files = [path for path in (PACKAGE / folder).rglob("*.py") if path.name.startswith(start)]
    assert any(_named_products(path.read_text(encoding="utf-8")) for path in files)


@pytest.mark.parametrize(
    "line",
    [
        'if provider == "aws":',
        'if key == "aws_arn":',
        'if key == "AWS_REGION":',
        "if reading.resource_arns:",
        "if isinstance(store, S3ArtifactStore):",
        "if isinstance(resolver, AWSResolver):",
        "if plan.awsRegion:",
        'if host.endswith("amazonaws.com"):',
        "if boto3.client:",
        "if isinstance(reading, ProwlerReading):",
        'if read(read_from="buildx_provenance"):',
    ],
)
def test_a_product_is_found_in_a_value_and_in_a_name(line: str) -> None:
    assert _named_products(f'"""Reads AWS."""\n{line}\n    pass\n') == [2]


def test_an_import_of_one_products_model_is_found() -> None:
    assert _named_products("from iltero_schemas.models.providers.aws import AwsAccounts") == [1]


def test_a_warning_names_no_product() -> None:
    assert _named_products("print_warning(WARNING, warnings, 'Warning: learn')") == []
