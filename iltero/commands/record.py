"""``iltero record``: assemble a record into a self-contained record package, and check one.

``build`` gathers a unit's record and every file it cites into one
directory that can be copied or handed on; ``verify`` checks a record — a
record package, a unit directory or a ``car.json`` — against the files it names and
against itself, and says in as many words how far that goes without a
signature. ``report`` verifies a record the same way and writes what it
says for a person to read, as Markdown or HTML, or its findings as SARIF.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from iltero_schemas.canonical import now_rfc3339_milliseconds
from iltero_schemas.models.common.assertion import Stage

from iltero.assurance.bundle.signing_keys import SigningKeysSource
from iltero.assurance.car.completeness import check_record_of_run, stage_in_scope
from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.not_given import scope_refusal
from iltero.assurance.car.other_accepted_records import with_not_compared_note
from iltero.assurance.car.pack import build_record_package
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.render import render_json, render_replay_json, render_replay_text, render_text
from iltero.assurance.car.report.collect import build_report, check_out_dir
from iltero.assurance.car.report.formats import (
    REPORT_FILES,
    SUMMARY_FILE,
    ReportFormat,
    check_summary_format,
    needs_location,
    render_report,
)
from iltero.assurance.car.report.location import unit_location
from iltero.assurance.car.report.rechecked import record_exit_code
from iltero.assurance.car.report.summary import render_summary
from iltero.assurance.car.run_statement_file import statement_bytes as read_statement
from iltero.assurance.car.session import replay_record
from iltero.assurance.car.verified import verify_record
from iltero.assurance.car.verify import check_record
from iltero.assurance.car.vulnerability_notes import vulnerability_notes
from iltero.assurance.run.explain import plural
from iltero.commands._params import (
    CONFIG,
    FORMAT,
    REPORT_STATEMENT,
    SIGNING_KEYS_FILE,
    STATEMENT,
    Format,
    root_options,
    run_statement_path,
    signing_keys_source,
    validated,
)
from iltero.commands._shown import shown
from iltero.config.sources import loaded_config
from iltero.config.units import check_unit
from iltero.core.console import check_document, print_document, print_info, print_json, print_warning
from iltero.core.exit_codes import ExitCode
from iltero.core.fs import atomic_write_private, ensure_output_dir
from iltero.core.validation import DEFAULT_UNIT, validate_run_id, validate_unit_name

app = typer.Typer(
    no_args_is_help=True, help="Package, verify and report on Change Assurance Records, which say what was checked."
)


_REPORT_FORMAT = typer.Option(
    "--format",
    help="Report format: markdown, html for one web page, or sarif (Static Analysis Results Interchange Format) for "
    "code scanning.",
)

_OUT = typer.Option("--out", help="The --out folder that iac check or image check wrote.", show_default=False)
_UNIT = typer.Option(
    "--unit",
    help="The unit whose record to package, as `iltero units list` prints it.",
    callback=validated(validate_unit_name, "--unit"),
)
_PARTIAL = typer.Option("--allow-missing-stages", help="Build the package even when some expected stages have not run.")
_TARGET = typer.Argument(help="A record package folder, a unit folder or a car.json.", show_default=False)
_REPORT_OUT = typer.Option(
    "--out", help="Write the report into this folder instead of printing it.", show_default=False
)
_SUMMARY = typer.Option(
    "--summary",
    help="Write a short Markdown summary, for a CI job summary or a pull request comment, instead of the report.",
)
_EXIT_WITH_RECORD = typer.Option(
    "--exit-with-record",
    help=(
        "Also fail when the record's own result fails, or when the record did not re-check everything. A failed "
        "verification fails the command with or without this option."
    ),
)
_STAGE = typer.Option("--stage", help="The stage to ask about.", show_default=False)
_RUN_ID = typer.Option(
    "--run-id",
    help="Fail unless the record belongs to this run.",
    callback=validated(validate_run_id, "--run-id"),
    show_default=False,
)
_ALLOW_DIFFERENT_EVALUATOR = typer.Option(
    "--allow-different-evaluator",
    help="Allow a replay with a different evaluator than the record names. The output says so.",
)


def _given_signing_keys(path: Path | None, target: Path, record_root: Path) -> SigningKeysSource:
    """The signing keys file a command that reads a record was given. It is read whenever one was given, and one that
    has expired is said to have, without changing the result."""
    source = signing_keys_source(path, target, record_root)
    file = source.file()
    if file is not None and file.has_expired(now_rfc3339_milliseconds()):
        print_warning(source.expired_words(file))
    return source


@app.command("build")
def build(
    out: Annotated[Path, _OUT],
    unit: Annotated[str, _UNIT] = DEFAULT_UNIT,
    partial: Annotated[bool, _PARTIAL] = False,
) -> None:
    """Gather a unit's record and everything it cites into <out>/units/<unit>/car-<uuid>/.

    That folder is a record package, which you can copy or give to someone.
    """
    check_unit(loaded_config(None), unit)
    package = build_record_package(out, unit, partial=partial)
    # The manifest lists every other file of the package, and is written last.
    written = plural(len(package.files) + 1, "file", "files")
    print_info(f"Wrote {written} to {package.directory}, including MANIFEST.json.")


@app.command("verify")
def verify(
    target: Annotated[Path, _TARGET],
    output_format: Annotated[Format, FORMAT] = Format.TEXT,
    signing_keys_file: Annotated[Path | None, SIGNING_KEYS_FILE] = None,
    statement: Annotated[Path | None, STATEMENT] = None,
) -> None:
    """Check a record against the files it cites and against itself.

    With --format json, print the verification report. It gives one state for each property of the record.
    """
    record = load_record(target)
    statement_file = run_statement_path(statement, record, pick_up=True)
    source = signing_keys_source(signing_keys_file, target, record.root, statement_file)
    statement_bytes = None if statement_file is None else read_statement(statement_file)
    report = with_not_compared_note(
        verify_record(
            record,
            source,
            statement_bytes,
            cited_files_hold=True,
            compare_with=NO_RECORDS_TO_COMPARE,
        ),
        record,
        statement_bytes,
    )

    def show() -> None:
        if output_format is Format.JSON:
            render_json(report)
        else:
            render_text(report, vulnerability_notes(record, report))

    raise typer.Exit(int(shown(report.exit_code, show)))


@app.command("report")
def report(
    target: Annotated[Path, _TARGET],
    output_format: Annotated[ReportFormat, _REPORT_FORMAT] = ReportFormat.MARKDOWN,
    out: Annotated[Path | None, _REPORT_OUT] = None,
    config: Annotated[Path | None, CONFIG] = None,
    summary: Annotated[bool, _SUMMARY] = False,
    exit_with_record: Annotated[bool, _EXIT_WITH_RECORD] = False,
    signing_keys_file: Annotated[Path | None, SIGNING_KEYS_FILE] = None,
    statement: Annotated[Path | None, REPORT_STATEMENT] = None,
) -> None:
    """Verify a record, then write a report of it for a person to read, as Markdown or HTML, or as SARIF.

    The report says what change was evaluated, what was checked, what happened, whether the evidence matches and
    what remains uncertain. SARIF lists the evaluations that did not pass at the line of code that declares each
    resource, or at the unit's folder. The project's configuration names that folder, so run the command inside
    the project or name the configuration with --config.
    The command fails when verification fails, as verify does. With --exit-with-record, it also fails when the
    record's own result fails, or when the record did not re-check everything.
    With --summary, the output is a short Markdown summary instead: the verification state, the verdict, the counts
    of checks and the checks that did not pass. It works with Markdown only.
    """
    if summary:
        check_summary_format(output_format)
    record = load_record(target)
    if out is not None:
        check_out_dir(out, record)
    location = unit_location(loaded_config(config), record.car) if needs_location(output_format) else None
    statement_file = run_statement_path(statement, record, pick_up=False)
    source = signing_keys_source(signing_keys_file, target, record.root, statement_file, out, config_file=config)
    statement_bytes = None if statement_file is None else read_statement(statement_file)
    verified = with_not_compared_note(
        verify_record(
            record,
            source,
            statement_bytes,
            cited_files_hold=True,
            compare_with=NO_RECORDS_TO_COMPARE,
        ),
        record,
        statement_bytes,
    )
    built = build_report(record, verified, list_names=out is not None and not summary)
    if summary or output_format is ReportFormat.SARIF:
        # Neither shows the notes, so they are said beside it.
        for note in (*verified.notes, *verified.signing_keys_notes):
            print_warning(note)
    if summary:
        document = render_summary(built, record)
    else:
        document = render_report(built, record.car, output_format, location)
    code = record_exit_code(verified.exit_code, record.car) if exit_with_record else verified.exit_code
    if out is None:
        code = shown(code, lambda: print_document(document))
    else:
        path = ensure_output_dir(out.expanduser().resolve(strict=False)) / (
            SUMMARY_FILE if summary else REPORT_FILES[output_format]
        )
        what = "summary" if summary else "report"
        replaced = path.exists()
        atomic_write_private(path, check_document(document), durable=True)
        done = f"Replaced the {what} at" if replaced else f"Wrote the {what} to"
        code = shown(code, lambda: print_info(f"{done} {path}."))
    raise typer.Exit(int(code))


@app.command("scope")
def scope(
    target: Annotated[Path, _TARGET],
    stage: Annotated[Stage, _STAGE],
    run_id: Annotated[str | None, _RUN_ID] = None,
    output_format: Annotated[Format, FORMAT] = Format.TEXT,
    signing_keys_file: Annotated[Path | None, SIGNING_KEYS_FILE] = None,
) -> None:
    """Check whether a record expects a stage: exit 0 if it does, and 3 if the stage is out of scope.

    The command verifies the record first. It exits 5 when there is no record to read, and 9 when the
    record does not verify or --run-id names another run than the record's. It never exits 0 or 3 on an error.
    """
    record = load_record(target)
    source = _given_signing_keys(signing_keys_file, target, record.root)
    problems = check_record(record, source).problems
    if problems:
        raise scope_refusal(target, problems, record.car, source)
    if run_id is not None:
        check_record_of_run(record.car, run_id)
    expected, sentence = stage_in_scope(record.car, stage)
    if output_format is Format.JSON:
        car = record.car
        print_json({"unit": car.unit, "run_id": car.run.id, "stage": stage.value, "in_scope": expected})
    else:
        print_info(sentence)
    raise typer.Exit(int(ExitCode.OK if expected else ExitCode.NO_MATCH))


@app.command("replay")
def replay(
    ctx: typer.Context,
    target: Annotated[Path, _TARGET],
    output_format: Annotated[Format, FORMAT] = Format.TEXT,
    allow_different_evaluator: Annotated[bool, _ALLOW_DIFFERENT_EVALUATOR] = False,
    signing_keys_file: Annotated[Path | None, SIGNING_KEYS_FILE] = None,
) -> None:
    """Evaluate a record's checks again, using only the record, and compare each verdict with the recorded one."""
    options = root_options(ctx)
    report = replay_record(
        target,
        scratch_dir=options.scratch_dir,
        allow_scratch_in_working_tree=options.allow_scratch_in_working_tree,
        allow_different_evaluator=allow_different_evaluator,
        # The record is read here only to learn where its files are, which the signing keys file is kept apart from.
        signing_keys_source=_given_signing_keys(signing_keys_file, target, load_record(target).root),
    )
    render = render_replay_json if output_format is Format.JSON else render_replay_text
    raise typer.Exit(int(shown(report.exit_code, lambda: render(report))))
