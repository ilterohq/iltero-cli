"""Console output: every string shown to a user passes through here.

Untrusted text — assertion ids, resource names, file paths, tool output, a
server's refusal message — reaches the console on a fork PR carrying
attacker-influenced content. Three consequences are closed in this module and
nowhere else:

* Rich markup is never interpreted on a path that carries untrusted text: a
  ``[link=…]`` or ``[bold red]`` in a message would restyle or hyperlink the
  log, and an unbalanced ``[/tag]`` would raise inside an error handler and
  collapse a deliberate exit code into a bare traceback.
* Control characters, newlines and invisible Unicode — a line beginning ``::``
  is a GitHub Actions workflow command (``::error::``, ``::add-mask::``), so an
  embedded newline lets untrusted text forge one; a bidirectional override or
  a zero-width character lets two different strings read the same.
* Runaway length, which would bury the surrounding diagnostics.

Every printer sanitises what it is given, so a caller cannot forget.
Diagnostics (``print_error``/``print_warning``) go to **stderr** so a runner can
capture the last line, and are best-effort: a closed stream loses them
silently. Machine output (``print_json``/``print_info``) goes to stdout without
styling so ``FORCE_COLOR`` in the job environment cannot corrupt it, and a
closed stdout is reported as evidence not persisted, never as a verdict.
"""

from __future__ import annotations

import io
import json
import os
import re
import sys
from typing import Any

from rich import box
from rich.console import Console
from rich.table import Table
from rich.text import Text

from iltero.core.exceptions import InvalidInputError, RecordNotSavedError, sanitize_error_message

# Cap on a single untrusted console line, so one message cannot bury the rest.
_MAX_CONSOLE_TEXT = 500
# Cap on one log text, such as a traceback, before it is split into lines.
_MAX_LOG_TEXT = 16 * 1024

# A GitHub Actions workflow command is ``::name::value`` at the start of a line.
# Matched as a run so no residual pair survives the substitution.
_COLON_RUN = re.compile(r":{2,}")
# The older command forms a CI system reads anywhere in a line: ``##[name]`` and ``##vso[name]``.
_HASH_COMMAND = re.compile(r"##(?=(?:vso)?\[)", re.IGNORECASE)
# A line of a whole document that starts, after any spaces, with the workflow-command sigil.
_LINE_COMMAND = re.compile(r"^(\s*):{2,}")

# C0 and C1 controls, DEL, zero-width and bidirectional formatting characters,
# line/paragraph separators and the byte-order mark. Terminal escape sequences
# start with ESC (\x1b) or the 8-bit CSI (\x9b), which no amount of whitespace
# collapsing removes; the Unicode ranges cover the "Trojan Source" class where
# what a reader sees is not what the string contains. Unicode tag characters,
# and the other invisible characters the shared contract refuses in its text
# fields (such as the soft hyphen and the Hangul fillers), are removed for the
# same reason.
_CONTROL_CHARS = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u00ad\u034f\u061c\u115f\u1160\u180e\u200b-\u200f\u2028-\u202e\u2060-\u2064"
    r"\u2066-\u2069\u3164\ufeff\uffa0\ufff9-\ufffb\U000e0000-\U000e007f]"
)

# Minimum total length below which a token is masked to "***" rather than
# partially revealed. Short strings would leak too much relative to their
# length if the prefix/suffix were shown.
_MIN_MASKABLE_LEN = 14

# The width tables are drawn at when the output is not a terminal, wide enough for a digest beside a path.
_WIDTH_WITHOUT_A_TERMINAL = 200

# Room either side of a table's title, so the title is never wrapped.
_TITLE_MARGIN = 4

# How an error and a warning start on stderr.
ERROR_LABEL = "Error: "
WARNING_LABEL = "Warning: "
NOTE_LABEL = "Note: "

# What a printer says when stdout closed before it could write.
_STDOUT_CLOSED = "The output stream closed before the CLI wrote the result."


def _silence(stream: Any) -> None:
    """Point ``stream`` at the null device, so the interpreter's last flush at exit cannot fail and change the code."""
    try:
        descriptor = stream.fileno()
    except (AttributeError, OSError, ValueError):
        return
    null = os.open(os.devnull, os.O_WRONLY)
    try:
        os.dup2(null, descriptor)
    finally:
        os.close(null)


def silence_stdout() -> None:
    """Stop writing to a stdout that cannot be written."""
    _silence(sys.stdout)


def silence_stderr() -> None:
    """Stop writing to a stderr that closed. Diagnostics are best-effort, so the exit code stays as it was."""
    _silence(sys.stderr)


def _stdout_closed(what: str = _STDOUT_CLOSED) -> RecordNotSavedError:
    """The error for a stdout that closed: the result was not saved (exit 7). Stdout is silenced first."""
    _silence(sys.stdout)
    return RecordNotSavedError(what)


def on_a_terminal(console: Console) -> bool:
    """Whether ``console`` writes to a terminal a person is watching, whatever ``FORCE_COLOR`` says."""
    try:
        return console.file.isatty()
    except (AttributeError, OSError, ValueError):
        return False


class _Console(Console):
    """A console that prints plain text when asked, and reports a closed stream in the CLI's own terms."""

    def __init__(self, *, stderr: bool) -> None:
        super().__init__(stderr=stderr, emoji=False, highlight=False)
        if self.no_color:
            self.go_plain()
        # Without a terminal, such as in a CI log, Rich would use 80 columns and fold every digest and path. Rich
        # counts FORCE_COLOR as a terminal, so the stream itself is asked.
        if not on_a_terminal(self) and os.environ.get("COLUMNS") is None:
            self.width = _WIDTH_WITHOUT_A_TERMINAL

    def go_plain(self) -> None:
        """Print no colour and no style at all, such as bold or dim, even when ``FORCE_COLOR`` is set."""
        self.no_color = True
        self._color_system = None

    def on_broken_pipe(self) -> None:
        # Rich would exit 1 here, which is the code of a failed assertion.
        self.quiet = True
        if self.stderr:
            silence_stderr()
            return
        raise _stdout_closed()


# ``emoji=False`` / ``highlight=False``: a ``:skull:`` in a resource name or a
# number in a message must render as typed. Markup is disabled per call so that
# a caller cannot forget.
console = _Console(stderr=False)

# Diagnostics go to stderr so a runner can capture the last line. They are best-effort: a closed stderr loses them.
_diagnostic_console = _Console(stderr=True)


def mask_token(token: str | None, visible_prefix: int = 6, visible_suffix: int = 4) -> str:
    """Return a display-safe elision of a credential-bearing string.

    Preserves a short prefix (to help an operator identify *which* token the
    log line references) and a short suffix. Short inputs collapse to
    ``"***"`` to avoid leaking a meaningful fraction of the value.
    """
    if not token or len(token) < _MIN_MASKABLE_LEN:
        return "***"
    return f"{token[:visible_prefix]}…{token[-visible_suffix:]}"


def sanitize_console_text(text: str) -> str:
    """Flatten untrusted text and disarm the workflow-command sigil.

    The sigil is defanged everywhere, not only at position 0: console width can
    move any ``::`` to the start of a wrapped or folded line, so its position
    here does not bound where it lands at render time. Matched as a *run*
    because a pairwise replacement is non-overlapping — ``":::x"`` would
    re-form ``"::"`` out of the colon it skipped.
    """
    safe = _HASH_COMMAND.sub("# #", _COLON_RUN.sub(": :", flatten_text(text, cap=None))).lstrip(":")
    return _capped(safe, _MAX_CONSOLE_TEXT)


def flatten_text(text: str, *, cap: int | None = _MAX_CONSOLE_TEXT) -> str:
    """Untrusted text on one line, with no control or invisible character, cut at ``cap`` characters.

    This is the cleaning for text a file keeps, such as a report or a summary. The text is otherwise kept as it was
    written: a file has its own escaping, and a CI system does not read it as commands.
    """
    # Control characters first: ``str.split`` only collapses whitespace, and
    # ESC is not whitespace. Left in, ``\x1b[2J`` clears the reader's screen and
    # ``\x1b[8m`` conceals whatever follows.
    collapsed = " ".join(_CONTROL_CHARS.sub(" ", text).split())
    return collapsed if cap is None else _capped(collapsed, cap)


def _capped(text: str, cap: int) -> str:
    return text[:cap] + "…" if len(text) > cap else text


def disarm_document(document: str) -> str:
    """A document as a CI log may show it: no line starts a workflow command, and no ``##[`` command is left whole.

    A document printed whole keeps its own line breaks, so only a line that starts with ``::`` can be a command.
    """
    lines = [_LINE_COMMAND.sub(r"\1: :", line) for line in document.split("\n")]
    return _HASH_COMMAND.sub("# #", "\n".join(lines))


def clean_log_text(text: str) -> list[str]:
    """A log text's lines, cleaned as an error message is: secrets and home folders hidden, then each made safe.

    Secrets are hidden in the whole text first, so a private key that spans lines is hidden whole.
    """
    hidden = sanitize_error_message(text, max_length=_MAX_LOG_TEXT)
    return [sanitize_console_text(line) for line in hidden.splitlines() if line.strip()]


def safe_cell(value: Any) -> Text:
    """Render an untrusted value as an inert table cell.

    ``Text`` is never parsed for markup, and a column with ``overflow="fold"``
    puts a continuation chunk at the start of its own line, which is where a
    workflow command has to be to be parsed.
    """
    return Text(sanitize_console_text(str(value)))


def _empty_cell() -> Text:
    """The mark for an empty cell: a dash the terminal's encoding can show."""
    return Text("—" if symbols_supported() else "-", style="dim")


def format_cell_value(value: Any) -> Text:
    """Format a cell value for table display; every container shape is defanged."""
    if value is None:
        return _empty_cell()
    if isinstance(value, bool):
        return Text("Yes" if value else "No")
    if isinstance(value, list):
        return safe_cell(", ".join(str(v) for v in value)) if value else _empty_cell()
    if isinstance(value, dict):
        return safe_cell(json.dumps(value, default=str))
    return safe_cell(value)


def create_table(*columns: str, title: str | None = None, show_lines: bool = False) -> Table:
    """Create a consistently styled table whose columns fold rather than truncate."""
    table = Table(
        title=Text(title, style="bold") if title else None,
        box=box.SIMPLE,
        show_header=True,
        header_style="bold",
        border_style="dim",
        pad_edge=True,
        padding=(0, 1),
        # A table fills a terminal. Without one it is as wide as its content, and its title, so a CI log has no
        # padding lines.
        expand=on_a_terminal(console),
        min_width=len(title) + _TITLE_MARGIN if title else None,
        show_lines=show_lines,
    )
    for column in columns:
        table.add_column(column, overflow="fold", no_wrap=False)
    return table


def set_no_color(no_color: bool) -> None:
    """Print plain text on both consoles, with no colour and no style (``NO_COLOR`` is honoured the same way)."""
    if no_color:
        console.go_plain()
        _diagnostic_console.go_plain()


def replace_what_stdout_cannot_show() -> None:
    """Make stdout show a character its encoding lacks as ``?``, instead of stopping the command.

    A terminal or a CI log may use an encoding such as Latin-1, which has no em dash and no non-Latin letters.
    A record, a JSON answer and a line for the CI system are not affected: they are written as UTF-8 or as ASCII.
    Python already writes such a character to stderr as an escape, such as ``\\u2014``, so stderr keeps that.
    """
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(errors="replace")


def print_json(data: Any) -> None:
    """Write data as JSON to stdout, unstyled, so it is always parseable.

    ``json.dumps`` escapes every character beyond ASCII, so a stream with a narrow encoding changes nothing. A ``#``
    can appear only inside a string, so it is written as its escape: a CI system that reads a command anywhere in a
    line then finds none, and the document's values are unchanged.
    """
    try:
        sys.stdout.write(json.dumps(data, indent=2, default=str).replace("#", "\\u0023") + "\n")
        sys.stdout.flush()
    except BrokenPipeError as exc:
        raise _stdout_closed() from exc


def _print_diagnostic(message: str, style: str) -> None:
    """Render a diagnostic as literal, sanitised text in one colour.

    ``markup=False`` so nothing in the message is interpreted; ``soft_wrap``
    because Rich word-wraps at 80 columns whenever the stream is not a tty —
    i.e. every CI run — and a wrap inserts a real newline into the single line
    ``sanitize_console_text`` flattened the text into. That reinstates the
    leading-``::`` position a workflow command needs.
    """
    _diagnostic_console.print(sanitize_console_text(message), style=style, markup=False, soft_wrap=True)


def print_error(message: str) -> None:
    """Print an error diagnostic to stderr, labelled ``Error:``, so it reads as one without colour too."""
    _print_diagnostic(f"{ERROR_LABEL}{message}", "red")


def print_error_detail(line: str) -> None:
    """Print one more line of an error already printed, such as a traceback line, on stderr and with no label."""
    _print_diagnostic(line, "red")


def print_warning(message: str) -> None:
    """Print a warning diagnostic to stderr, labelled ``Warning:``, so it reads as one without colour too."""
    _print_diagnostic(f"{WARNING_LABEL}{message}", "yellow")


def print_note(message: str) -> None:
    """Print a note to stderr, labelled ``Note:``: something a person should know that is not the command's result."""
    _print_diagnostic(f"{NOTE_LABEL}{message}", "")


def print_info(message: str) -> None:
    """Print a line to stdout as literal, sanitised text, unwrapped."""
    # A closed stdout reaches ``_Console.on_broken_pipe``, which raises the CLI's own error.
    console.print(sanitize_console_text(message), markup=False, soft_wrap=True)


def print_ci_line(line: str) -> None:
    """Write one line for the CI system or a script to read, on stdout, exactly as given.

    The CI system's module builds the line, such as a command that hides a
    value in the job's log. The line is not sanitised or redacted: the CI
    system must read it whole, and a value to hide that was printed redacted
    would hide nothing. So the line may hold no control character. A line
    break in it would start a second line, which could be a second command.
    """
    if not line or _CONTROL_CHARS.search(line):
        raise InvalidInputError("A line for the CI system cannot hold a control character.")
    try:
        _write_utf8(f"{line}\n".encode())
    except BrokenPipeError as exc:
        raise _stdout_closed("The output stream closed before the CLI wrote the line for the CI system.") from exc


def print_styled(message: str, style: str = "", indent: int = 0) -> None:
    """Print one line to stdout as literal, sanitised text, in a style and indented by ``indent`` spaces."""
    console.print(Text(" " * indent + sanitize_console_text(message), style=style), soft_wrap=True)


def check_document(document: str) -> bytes:
    """A whole document as UTF-8, such as a report already escaped for its format.

    The document may hold line breaks, and no other control or invisible character. A document that is not
    valid Unicode text is refused too.
    """
    if _CONTROL_CHARS.search(document.replace("\n", "")):
        raise InvalidInputError("A document holds a control character other than a line break.")
    try:
        return document.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise InvalidInputError("A document is not valid Unicode text.") from exc


def _write_utf8(data: bytes) -> None:
    """Write UTF-8 bytes to stdout as they are, after what was printed before, whatever the stream's encoding."""
    sys.stdout.flush()
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()


def print_document(document: str) -> None:
    """Write a whole document to stdout as UTF-8, whatever the terminal's own encoding, disarmed for a CI log."""
    data = check_document(disarm_document(document))
    try:
        _write_utf8(data)
    except BrokenPipeError as exc:
        raise _stdout_closed("The output stream closed before the CLI wrote the document.") from exc


def symbols_supported() -> bool:
    """Whether the terminal's encoding can show symbols beyond ASCII, such as a cross mark."""
    return console.encoding.lower().replace("-", "").startswith("utf")


def print_detail(label: str, value: Any) -> None:
    """Print a label-value pair; both halves are rendered inert."""
    console.print(Text(f"  {label}: ", style="bold"), format_cell_value(value), sep="", soft_wrap=True)
