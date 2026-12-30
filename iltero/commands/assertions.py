"""``iltero assertions``: check, digest and compile assertion files, offline.

``validate`` reports every problem in every file; ``digest`` prints the
digests evidence will cite; ``compile`` writes the evaluator modules
under ``--out`` so they can be inspected. All three exit ``5`` when any file
is not a valid assertion, after reporting each problem.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from iltero.assurance.assertions.loader import LoadResult, load_assertions
from iltero.assurance.assertions.validate import check_set
from iltero.assurance.evaluation.compile import compile_all, write_compiled
from iltero.assurance.run.explain import plural
from iltero.commands._params import FORMAT, Format, root_options
from iltero.core.console import console, create_table, format_cell_value, print_error, print_info, print_json
from iltero.core.exceptions import InvalidInputError, sanitize_error_message
from iltero.core.fs import chosen_scratch_dir, resolve_out_dir
from iltero.core.settings import IlteroSettings

app = typer.Typer(
    no_args_is_help=True, help="Validate, digest and compile assertion files, the rules that checks evaluate."
)

# The loader owns every condition on a path (missing, unreadable, a link), so one code covers each.
_PATHS = typer.Argument(help="Assertion files or folders (*.yaml, *.yml).", show_default=False, readable=False)
_OUT = typer.Option("--out", help="Folder to write the compiled modules under.", show_default=False)


def _load(paths: list[Path], output_format: Format) -> LoadResult:
    """Load and check the set; report every problem (as text, or as JSON) and stop when there is one."""
    result = check_set(load_assertions(paths))
    if result.problems and output_format is Format.JSON:
        problems = [{"file": str(p.file), "key": p.key, "message": p.message} for p in result.problems]
        print_json({"valid": False, "problems": problems})
    for problem in result.problems:
        print_error(sanitize_error_message(str(problem)))
    if not result.ok:
        raise InvalidInputError(
            f"Found {plural(len(result.problems), 'problem', 'problems')} in the assertion files. "
            "Fix each one and run the command again."
        )
    if not result.assertions:
        raise InvalidInputError(
            "The CLI found no assertion files under the given paths. Assertion files end in .yaml or .yml."
        )
    return result


@app.command("validate")
def validate(paths: Annotated[list[Path], _PATHS], output_format: Annotated[Format, FORMAT] = Format.TEXT) -> None:
    """Check that every file is a valid assertion, and list every problem found."""
    result = _load(paths, output_format)
    if output_format is Format.JSON:
        print_json(
            {
                "valid": True,
                "assertions": [
                    _summary(item.assertion.id, item.assertion.version, item.file) for item in result.assertions
                ],
            }
        )
        return
    print_info(f"{plural(len(result.assertions), 'assertion is', 'assertions are')} valid.")


@app.command("digest")
def digest(paths: Annotated[list[Path], _PATHS], output_format: Annotated[Format, FORMAT] = Format.TEXT) -> None:
    """Print two digests of each assertion: one of its logic and one of the whole document."""
    result = _load(paths, output_format)
    rows = [
        {
            **_summary(item.assertion.id, item.assertion.version, item.file),
            "source_digest": item.source_digest,
            "document_digest": item.document_digest,
        }
        for item in result.assertions
    ]
    if output_format is Format.JSON:
        print_json({"assertions": rows})
        return
    table = create_table("Assertion", "Version", "Source digest", "Document digest")
    for row in rows:
        table.add_row(*(format_cell_value(row[key]) for key in ("id", "version", "source_digest", "document_digest")))
    console.print(table)


@app.command("compile")
def compile_(
    ctx: typer.Context,
    paths: Annotated[list[Path], _PATHS],
    out: Annotated[Path, _OUT],
    output_format: Annotated[Format, FORMAT] = Format.TEXT,
) -> None:
    """Compile each assertion to a Rego module under --out/assertions. If a file is invalid, the command writes nothing.

    The command compiles only the assertion files you give it. Custom policy is Rego code already, so nothing
    compiles it.
    """
    options = root_options(ctx)
    out_dir = resolve_out_dir(out, scratch_dir=chosen_scratch_dir(options.scratch_dir, IlteroSettings().scratch_dir))
    result = _load(paths, output_format)
    compiled = compile_all(result.assertions, (), ())  # no stage record is written, so none lists what it leaves out
    written = write_compiled(compiled, out_dir)
    if output_format is Format.JSON:
        print_json({**compiled.as_dict(), "out": str(out_dir), "written": [str(path) for path in written]})
        return
    table = create_table("Assertion", "Version", "Compiled digest")
    for item in compiled.assertions:
        table.add_row(*(format_cell_value(v) for v in (item.id, item.version, item.module.digest)))
    console.print(table)
    print_info(f"Wrote {plural(len(compiled.assertions), 'module', 'modules')} under {out_dir}.")


def _summary(assertion_id: str, version: str, file: Path) -> dict[str, str]:
    return {"id": assertion_id, "version": version, "file": str(file)}
