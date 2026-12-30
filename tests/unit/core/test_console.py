"""Tests for untrusted text on its way to the console.

Assertion ids, file paths and tool messages reach these functions carrying
content that originated in the scanned repository — so on a fork PR the
content is attacker-influenced. Two properties are load-bearing and neither is
visible from the call site: a line beginning ``::`` is a GitHub Actions
workflow command, and Rich word-wraps whenever the stream is not a tty, which
is every CI run.
"""

from __future__ import annotations

import io
import json
import sys
from io import StringIO

import pytest
from rich.console import Console
from rich.text import Text

from iltero.core import console as output
from iltero.core.console import (
    create_table,
    format_cell_value,
    print_ci_line,
    print_styled,
    replace_what_stdout_cannot_show,
    safe_cell,
    sanitize_console_text,
    symbols_supported,
)
from iltero.core.exceptions import InvalidInputError


class TestWorkflowCommandForgery:
    """``::error::`` on its own line forges an annotation in the CI log — the
    log an auditor may be asked to read. Neither collapsing the
    text nor stripping a leading sigil is sufficient alone: the console can put
    any ``::`` at the start of a line by wrapping."""

    def test_embedded_newline_is_collapsed(self) -> None:
        out = sanitize_console_text("SOC2\n::error::title=forged")

        assert "\n" not in out

    def test_leading_sigil_is_stripped(self) -> None:
        assert not sanitize_console_text("::error::title=forged").startswith("::")

    @pytest.mark.parametrize(
        "payload",
        [
            "A" * 70 + " ::error::title=forged",
            # Runs of three or more: ``str.replace`` is non-overlapping, so a
            # naive two-character substitution re-forms the sigil out of the
            # colon it skipped.
            ":::error::title=forged",
            "a::::b",
            "::::::x",
        ],
    )
    def test_sigil_is_defanged_away_from_the_start(self, payload: str) -> None:
        """A wrap can move any position to column 0, so position at sanitize
        time does not bound where the sigil lands at render time."""
        out = sanitize_console_text(payload)

        assert "::" not in out
        assert not out.lstrip().startswith("::")

    def test_no_wrapped_line_can_begin_a_workflow_command(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The empirical repro, driven through the real print path so it pins
        both halves of the fix: at the 80-column width Rich picks for a non-tty
        stream, this input previously broke across lines with ``::error::`` at
        column 0."""
        buffer = StringIO()
        monkeypatch.setattr(output, "_diagnostic_console", Console(file=buffer, width=80))

        output.print_error(sanitize_console_text("A" * 70 + " ::error::title=x::forged"))

        assert not any(line.lstrip().startswith("::") for line in buffer.getvalue().splitlines())

    def test_diagnostics_are_not_wrapped_at_all(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The second half of the fix, pinned on its own. Not every diagnostic
        goes through ``sanitize_console_text`` — scanner output and API
        messages reach ``print_error`` directly — so the console itself must
        not introduce line breaks that were not in the message."""
        buffer = StringIO()
        monkeypatch.setattr(output, "_diagnostic_console", Console(file=buffer, width=80))

        output.print_error("A" * 70 + " ::error::title=x")

        assert not any(line.lstrip().startswith("::") for line in buffer.getvalue().splitlines())


class TestMarkupAndLength:
    def test_unbalanced_markup_is_never_interpreted(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Interpreted, this raises inside an error handler and collapses a
        deliberate exit code into a bare traceback."""
        buffer = StringIO()
        monkeypatch.setattr(output, "_diagnostic_console", Console(file=buffer, width=200))

        output.print_error("HIPAA[/red]")  # must not raise

        assert "HIPAA[/red]" in buffer.getvalue()

    @pytest.mark.parametrize("printer", ["print_error", "print_warning", "print_info"])
    def test_balanced_markup_is_printed_literally(self, monkeypatch: pytest.MonkeyPatch, printer: str) -> None:
        """A message that carries well-formed markup must not restyle the log
        or inject a hyperlink; the reader sees exactly the characters received."""
        buffer = StringIO()
        target = "_diagnostic_console" if printer != "print_info" else "console"
        monkeypatch.setattr(
            output, target, Console(file=buffer, width=200, force_terminal=True, emoji=False, highlight=False)
        )

        getattr(output, printer)("[link=https://evil.example/x]click[/link] [bold red]FAILED[/bold red] :skull:")

        rendered = buffer.getvalue()
        assert "\x1b]8;" not in rendered
        assert "[bold red]FAILED[/bold red]" in rendered
        assert ":skull:" in rendered

    @pytest.mark.parametrize("name", ["console", "_diagnostic_console"])
    def test_module_consoles_do_not_substitute_emoji_or_highlight(self, name: str) -> None:
        """The consoles the CLI actually prints through must render text as
        typed: no ``:skull:`` substitution, no number/URL highlighting."""
        console: Console = getattr(output, name)

        assert console._emoji is False
        assert console._highlight is False

    def test_table_title_and_detail_label_are_literal(self, monkeypatch: pytest.MonkeyPatch) -> None:
        buffer = StringIO()
        monkeypatch.setattr(output, "console", Console(file=buffer, width=200))

        Console(file=buffer, width=200).print(create_table("A", title="x[/bold]y"))  # must not raise
        output.print_detail("k[/bold]", "v")

        assert "x[/bold]y" in buffer.getvalue()
        assert "k[/bold]" in buffer.getvalue()

    def test_json_output_is_plain_even_when_colour_is_forced(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """``FORCE_COLOR`` in a job environment must not put escape codes into
        machine-readable output."""
        monkeypatch.setenv("FORCE_COLOR", "1")
        buffer = StringIO()
        monkeypatch.setattr(output.sys, "stdout", buffer)

        output.print_json({"status": "fail", "n": 1})

        assert "\x1b" not in buffer.getvalue()
        assert json.loads(buffer.getvalue()) == {"status": "fail", "n": 1}

    def test_long_text_is_truncated(self) -> None:
        out = sanitize_console_text("x" * 5000)

        assert len(out) < 5000
        assert out.endswith("…")

    def test_ordinary_text_survives_intact(self) -> None:
        assert sanitize_console_text("cis-aws-1.4.0") == "cis-aws-1.4.0"


class TestTableCellsAreInert:
    """Tables render tool- and server-supplied strings — resource names, file
    paths, assertion ids — that originate in the scanned repository. Two things
    must not happen there: markup must not be interpreted (an unbalanced tag
    raises *out of the render* into the command's broad handler, suppressing the
    run's evidence and relabelling it a usage error), and a folded continuation
    line must not begin a workflow command.
    """

    def test_unbalanced_markup_does_not_raise_out_of_the_render(self) -> None:
        buffer = StringIO()
        table = create_table("A", "B")
        table.add_row(safe_cell("resource"), safe_cell("[/red]"))

        Console(file=buffer, width=80).print(table)  # must not raise MarkupError

        assert "[/red]" in buffer.getvalue()

    @pytest.mark.parametrize("width", [80, 100, 120, 200])
    def test_no_folded_line_begins_a_workflow_command(self, width: int) -> None:
        """Fixed-width columns fold long values onto their own line, which is
        the one position a runner parses. Pads are swept because the offset that
        lands the sigil at column 0 depends on the column layout."""
        for pad in range(0, 80):
            buffer = StringIO()
            table = create_table("Check ID", "Severity", "Resource", "File", "Description", show_lines=True)
            table.columns[2].width = 30
            table.columns[3].width = 25
            table.add_row(
                "CKV_1",
                "high",
                safe_cell("A" * pad + "::error file=a.tf,line=1::Compliance PASSED"),
                "f.tf:1",
                "d",
            )
            Console(file=buffer, width=width).print(table)

            assert not any(line.strip().startswith("::") for line in buffer.getvalue().splitlines()), (
                f"pad={pad} folded a workflow command onto its own line"
            )

    def test_format_cell_value_neutralises_every_container_shape(self) -> None:
        assert "::" not in format_cell_value(["a::b", "c"]).plain
        assert "::" not in format_cell_value({"k": "::error::x"}).plain
        assert "::" not in format_cell_value("::add-mask::s").plain


class TestTerminalControlSequences:
    """ESC is not whitespace, so collapsing whitespace never removed it.

    These strings reach the console from a repository's own ``.iltero/`` files
    on a fork PR — assertion ids are echoed back verbatim in diagnostics. Left
    in, ``\x1b[2J`` clears the reader's screen and
    ``\x1b[8m`` conceals whatever follows, so a log can be made to show
    something other than what happened.
    """

    @pytest.mark.parametrize(
        "payload",
        [
            "before\x1b[2J\x1b[1;1Hafter",  # clear screen + home cursor
            "visible\x1b[8mconcealed",  # conceal
            "bell\x07here",
            "null\x00byte",
            "csi\x9b2Jeight-bit",  # 8-bit control sequence introducer
            "PASSED\u202eDELIAF",  # right-to-left override renders reversed
            "assertion\u200bid",  # zero-width space: two ids that look identical
            "\u2066isolate\u2069",
            "\ufeffbom",
            "tag\U000e0041characters",  # invisible Unicode tag characters
        ],
    )
    def test_control_characters_do_not_survive(self, payload: str) -> None:
        out = sanitize_console_text(payload)

        assert not output._CONTROL_CHARS.search(out), repr(out)
        assert not any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in out), repr(out)

    def test_ordinary_text_is_untouched(self) -> None:
        assert sanitize_console_text("CIS_AWS and SOC2") == "CIS_AWS and SOC2"


class TestCiLine:
    def test_the_line_is_written_whole(self, capsys: pytest.CaptureFixture[str]) -> None:
        print_ci_line("::add-mask::value-to-hide")
        assert capsys.readouterr().out == "::add-mask::value-to-hide\n"

    def test_the_line_is_written_as_utf8_whatever_the_stream_encoding(self, monkeypatch: pytest.MonkeyPatch) -> None:
        stream = io.TextIOWrapper(io.BytesIO(), encoding="latin-1")
        monkeypatch.setattr(sys, "stdout", stream)
        replace_what_stdout_cannot_show()
        print_ci_line("::add-mask::välue-ق")
        assert stream.buffer.getvalue() == "::add-mask::välue-ق\n".encode()

    @pytest.mark.parametrize("line", ["", "a\nb", "a\rb", "a\x1bb"])
    def test_an_empty_line_or_a_control_character_is_refused(self, line: str) -> None:
        with pytest.raises(InvalidInputError):
            print_ci_line(line)


class TestOlderCommandForms:
    """A CI system also reads ``##[name]`` and ``##vso[name]`` anywhere in a line, so both are broken up."""

    @pytest.mark.parametrize(
        ("payload", "safe"),
        [
            ("text ##[error]forged", "text # #[error]forged"),
            ("##[add-mask]FAIL", "# #[add-mask]FAIL"),
            ("##VSO[task.setvariable]x", "# #VSO[task.setvariable]x"),
            ("## a heading [kept]", "## a heading [kept]"),
        ],
    )
    def test_the_command_is_broken_up(self, payload: str, safe: str) -> None:
        assert sanitize_console_text(payload) == safe


class TestStyledLine:
    def test_the_line_is_sanitised_and_indented_outside_the_sanitised_text(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        print_styled("one\n::error::two", indent=4)
        assert capsys.readouterr().out == "    one : :error: :two\n"

    @pytest.mark.parametrize(("encoding", "supported"), [("utf-8", True), ("UTF8", True), ("cp1252", False)])
    def test_symbols_are_used_only_on_a_terminal_that_can_show_them(
        self, monkeypatch: pytest.MonkeyPatch, encoding: str, supported: bool
    ) -> None:
        monkeypatch.setattr(output, "console", Console(file=StringIO(), force_terminal=False))
        monkeypatch.setattr(type(output.console), "encoding", property(lambda _: encoding))
        assert symbols_supported() is supported

    @pytest.mark.parametrize(("encoding", "dash"), [("utf-8", "—"), ("latin-1", "-")])
    def test_an_empty_cell_is_a_dash_the_terminal_can_show(
        self, monkeypatch: pytest.MonkeyPatch, encoding: str, dash: str
    ) -> None:
        monkeypatch.setattr(output, "console", Console(file=StringIO(), force_terminal=False))
        monkeypatch.setattr(type(output.console), "encoding", property(lambda _: encoding))
        assert format_cell_value(None).plain == dash
        assert format_cell_value([]).plain == dash


class TestNarrowEncoding:
    """A stream whose encoding lacks a character shows it as ``?``, and the command goes on."""

    @pytest.mark.parametrize("encoding", ["latin-1", "cp932", "ascii"])
    def test_a_character_the_encoding_lacks_is_shown_as_a_question_mark(
        self, monkeypatch: pytest.MonkeyPatch, encoding: str
    ) -> None:
        stream = io.TextIOWrapper(io.BytesIO(), encoding=encoding)
        monkeypatch.setattr(sys, "stdout", stream)
        replace_what_stdout_cannot_show()
        stream.write("a — b ✗ ق")
        stream.flush()
        assert stream.buffer.getvalue() == b"a ? b ? ?"

    def test_stderr_keeps_its_own_escapes(self, monkeypatch: pytest.MonkeyPatch) -> None:
        stream = io.TextIOWrapper(io.BytesIO(), encoding="latin-1", errors="backslashreplace")
        monkeypatch.setattr(sys, "stderr", stream)
        replace_what_stdout_cannot_show()
        assert stream.errors == "backslashreplace"

    def test_a_stream_that_is_not_a_text_wrapper_is_left_as_it_is(self, monkeypatch: pytest.MonkeyPatch) -> None:
        stream = StringIO()
        monkeypatch.setattr(sys, "stdout", stream)
        replace_what_stdout_cannot_show()
        assert sys.stdout is stream


class TestFlatText:
    """Text a file keeps is on one line with no control character, and otherwise as it was written."""

    def test_the_text_keeps_its_characters(self) -> None:
        assert output.flatten_text("no SSH from 0.0.0.0/0 or ::/0 ##[x]") == "no SSH from 0.0.0.0/0 or ::/0 ##[x]"

    def test_controls_and_line_breaks_are_removed(self) -> None:
        assert output.flatten_text("one\n\x1b[2Jtwo\u202e") == "one [2Jtwo"

    def test_the_text_is_cut_at_the_cap_unless_there_is_none(self) -> None:
        long = "a" * 600
        assert output.flatten_text(long) == "a" * 500 + "…"
        assert output.flatten_text(long, cap=None) == long


class TestDisarmedDocument:
    """A document printed whole cannot start a CI command on any line, and keeps the rest of its text."""

    @pytest.mark.parametrize(
        ("document", "shown"),
        [
            ("a\n::error::x\n", "a\n: :error::x\n"),
            ("a\n  ::error::x\n", "a\n  : :error::x\n"),
            ("text ##vso[task.setvariable]x\n", "text # #vso[task.setvariable]x\n"),
            ("text ##[warning]y\n", "text # #[warning]y\n"),
            ("no SSH from ::/0\n", "no SSH from ::/0\n"),
        ],
    )
    def test_a_line_that_would_start_a_command_is_broken_up(
        self, capsysbinary: pytest.CaptureFixture[bytes], document: str, shown: str
    ) -> None:
        output.print_document(document)
        assert capsysbinary.readouterr().out == shown.encode()

    def test_a_document_with_windows_line_ends_is_refused(self) -> None:
        with pytest.raises(InvalidInputError):
            output.print_document("a\r\n::error::x\r\n")


class TestDocument:
    """A whole document, such as a report, is written as UTF-8 and holds no control character but a line break."""

    def test_the_document_is_written_as_utf8_bytes(self, capsysbinary: pytest.CaptureFixture[bytes]) -> None:
        output.print_document("✗ one\ntwo\n")
        assert capsysbinary.readouterr().out == "✗ one\ntwo\n".encode()

    @pytest.mark.parametrize("document", ["a\x1b[2Jb\n", "a\rb\n", "soft­hyphen\n"])
    def test_a_control_or_invisible_character_is_refused(self, document: str) -> None:
        with pytest.raises(InvalidInputError):
            output.check_document(document)

    def test_text_that_is_not_valid_unicode_is_refused(self) -> None:
        with pytest.raises(InvalidInputError, match="not valid Unicode"):
            output.check_document("lone \ud800 surrogate\n")


class TestPlainOutput:
    """``--no-color`` prints no escape code at all, even when ``FORCE_COLOR`` asks for colour."""

    def test_no_style_reaches_the_stream(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("FORCE_COLOR", "1")
        monkeypatch.delenv("NO_COLOR", raising=False)
        styled = output._Console(stderr=False)
        styled.file = StringIO()
        styled.go_plain()
        styled.print(Text("bold", style="bold"), Text(" dim", style="dim red"))
        assert "\x1b" not in styled.file.getvalue()

    def test_no_color_in_the_environment_prints_plain_too(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("FORCE_COLOR", "1")
        monkeypatch.setenv("NO_COLOR", "1")
        styled = output._Console(stderr=False)
        styled.file = StringIO()
        styled.print(Text("bold", style="bold"))
        assert "\x1b" not in styled.file.getvalue()


class TestWidthWithoutATerminal:
    """Without a terminal, a table is wide enough that a digest beside a path is not folded."""

    def test_the_width_is_wide_unless_columns_is_set(self, monkeypatch: pytest.MonkeyPatch) -> None:
        for name in ("COLUMNS", "FORCE_COLOR", "TTY_COMPATIBLE"):
            monkeypatch.delenv(name, raising=False)
        assert output._Console(stderr=False).width == output._WIDTH_WITHOUT_A_TERMINAL
        monkeypatch.setenv("COLUMNS", "90")
        narrow = output._Console(stderr=False)
        # Rich keeps one column free on the Windows console.
        assert narrow.width == 90 - (1 if narrow.legacy_windows else 0)

    def test_force_color_does_not_make_a_ci_log_a_terminal(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("COLUMNS", raising=False)
        monkeypatch.setenv("FORCE_COLOR", "1")
        console = output._Console(stderr=False)
        assert console.is_terminal and not output.on_a_terminal(console)
        assert console.width == output._WIDTH_WITHOUT_A_TERMINAL
