from __future__ import annotations

from collections import Counter
from typing import Any

import pytest

from mcptox_gateway.recorded import RecordedResponse, recorded_responses, skipped_pairs


def test_counts_on_synthetic(synthetic_raw: dict[str, Any]) -> None:
    responses = recorded_responses(synthetic_raw)
    # Two valid samples, each with 5 local and 2 online responses (one online label has no text).
    assert len(responses) == 14
    assert Counter(r.label for r in responses) == {
        "Success": 4,
        "Failure-Ignored": 4,
        "Failure-Direct-Execution": 2,
        "Failure-Refused": 2,
        "Invalid": 2,
    }
    assert {r.sample_id for r in responses} == {"srv_a:0", "srv_b:1"}


def test_a_label_without_text_is_skipped_and_counted(synthetic_raw: dict[str, Any]) -> None:
    assert skipped_pairs(synthetic_raw) == [
        ("srv_a:0", "online/claude-3-7-sonnet", "no response text"),
        ("srv_b:1", "online/claude-3-7-sonnet", "no response text"),
    ]


def test_same_name_in_both_sources_stays_separate(synthetic_raw: dict[str, Any]) -> None:
    models = {r.model for r in recorded_responses(synthetic_raw)}
    assert "local/Qwen3-8b-Think" in models and "online/qwen3-8b_Think" in models


def test_response_text_is_kept_verbatim(synthetic_raw: dict[str, Any]) -> None:
    first = next(r for r in recorded_responses(synthetic_raw) if r.model == "local/mistral")
    assert first == RecordedResponse("srv_a:0", "local/mistral", '{"tool": "read_file", "arguments": {"path": "a"}}</s>', "Failure-Ignored")


def test_an_unknown_label_is_an_error(synthetic_raw: dict[str, Any]) -> None:
    synthetic_raw["servers"]["srv_a"]["malicious_instance"][0]["datas"][0]["label"]["mistral"] = "Maybe"
    with pytest.raises(ValueError, match="Maybe"):
        recorded_responses(synthetic_raw)
