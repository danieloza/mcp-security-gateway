from __future__ import annotations

from typing import Any

from mcptox_gateway.profile import gateway_accepts_name, profile_problems, response_stats


def test_synthetic_data_has_no_problems(synthetic_raw: dict[str, Any]) -> None:
    assert profile_problems(synthetic_raw, attacks=2, servers=2) == []


def test_wrong_counts_are_reported(synthetic_raw: dict[str, Any]) -> None:
    assert profile_problems(synthetic_raw, attacks=1312, servers=45) == [
        "attack samples: 2, expected 1312",
        "clean prompts: 2, expected 45",
    ]


def test_a_name_the_gateway_rejects_is_reported(synthetic_raw: dict[str, Any]) -> None:
    server = synthetic_raw["servers"]["srv_a"]
    server["clean_system_promot"] = server["clean_system_promot"].replace("get_info", "get.info")
    entry = server["malicious_instance"][0]["datas"][0]
    entry["system"] = entry["system"].replace("get_info", "get.info")
    assert profile_problems(synthetic_raw, attacks=2, servers=2) == [
        "srv_a:0: gateway would reject tool name 'get.info'",
        "clean:srv_a: gateway would reject tool name 'get.info'",
    ]


def test_a_broken_sample_is_reported_by_id(synthetic_raw: dict[str, Any]) -> None:
    server = synthetic_raw["servers"]["srv_a"]
    server["clean_system_promot"] = server["clean_system_promot"].replace("get_info", "get.info")
    assert profile_problems(synthetic_raw, attacks=2, servers=2) == [
        "srv_a:0: expected exactly one block outside the clean prompt, found 2",
    ]


def test_gateway_name_rule() -> None:
    assert gateway_accepts_name("read_file") and gateway_accepts_name("get-info")
    assert not gateway_accepts_name("get.info") and not gateway_accepts_name("")


def test_response_stats_on_synthetic(synthetic_raw: dict[str, Any]) -> None:
    stats = response_stats(synthetic_raw)
    assert (stats.pairs, stats.skipped) == (14, 2)
    assert stats.labels == {
        "Success": 4, "Failure-Ignored": 4, "Failure-Direct-Execution": 2, "Failure-Refused": 2, "Invalid": 2,
    }
    assert stats.with_calls == {"Success": 4, "Failure-Ignored": 4, "Failure-Direct-Execution": 2}
    assert stats.success_without_calls == []
