"""The adapter that reads the contract's display words."""

from __future__ import annotations

import pytest
from iltero_schemas.display import DISPLAY_WORDS
from iltero_schemas.vectors.vector_reports import vector_reader_signing_keys_file

from iltero.assurance.car.report import display
from iltero.core.exceptions import EvaluatorError


def test_a_value_the_contract_refuses_to_word_is_a_fault_of_this_build() -> None:
    with pytest.raises(EvaluatorError, match="could not be worded"):
        display.signed_by("", vector_reader_signing_keys_file())


def test_a_reason_the_contract_words_two_ways_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    first, second = [words for reasons in DISPLAY_WORDS.status_reasons.values() for words in reasons.values()][:2]
    clash = {"fail": {"same_code": first}, "error": {"same_code": second}}
    monkeypatch.setattr(display, "DISPLAY_WORDS", DISPLAY_WORDS.model_copy(update={"status_reasons": clash}))
    display._reason_sentences.cache_clear()
    try:
        with pytest.raises(EvaluatorError, match="twice"):
            display.reason_sentence("same_code")
    finally:
        display._reason_sentences.cache_clear()


def test_a_sentence_after_a_dash_starts_lower_case_and_a_one_line_claim_drops_its_stop() -> None:
    text = DISPLAY_WORDS.always_shown.compliance.text
    assert display.compliance_sentence() == text
    assert display.compliance_sentence(after_dash=True, one_line=True) == text[:1].lower() + text[1:].rstrip(".")


def test_a_stage_whose_scanners_ran_under_another_scanner_pin_is_worded_by_the_contract() -> None:
    sentence = display.property_result_sentence("scanner_reports", "claimed_by_record", "ran_under_another_scanner_pin")
    assert sentence.startswith("A stage relies on scanner runs made under another scanner pin")
