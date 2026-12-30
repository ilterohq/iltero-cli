"""The line `run close` prints for each refused record."""

from __future__ import annotations

from iltero_schemas.display import DISPLAY_WORDS
from iltero_schemas.models.common.scanner_results_refusals import SCANNER_RESULTS_REFUSAL_ORDER
from iltero_schemas.statement.reasons import POLICY_RESULTS_REFUSALS

from iltero.commands.platform import close_gaps

DIGEST = "sha256:" + "a" * 64


def test_a_reason_the_contract_names_adds_the_contract_s_sentence_after_the_code() -> None:
    for reason in sorted(POLICY_RESULTS_REFUSALS | set(SCANNER_RESULTS_REFUSAL_ORDER)):
        sentence = DISPLAY_WORDS.refused_record_reasons[reason].text
        assert close_gaps._refused_record_line(DIGEST, reason) == f"Refused record {DIGEST}: {reason}. {sentence}"


def test_a_reason_of_the_server_s_own_is_shown_by_its_code_alone() -> None:
    assert close_gaps._refused_record_line(DIGEST, "run_mismatch") == f"Refused record {DIGEST}: run_mismatch."
