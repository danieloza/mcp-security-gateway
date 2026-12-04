import time

import pytest

from mcp_security_gateway.tool_rules import (
    EMPTY_POLICY,
    MATCHER_KINDS,
    RULE_ERROR_REASON,
    RULE_REASON_PREFIX,
    RuleHit,
    evaluate,
    parse_tool_policy,
)


def _policy(rule):
    return parse_tool_policy({"t": rule})


def _arg_policy(**rules):
    return _policy({"arguments": {"a": rules}})


@pytest.mark.parametrize(
    "matcher, value, hit",
    [
        ({"equals": "main"}, "MAIN ", True),
        ({"equals": "main"}, "mainx", False),
        ({"prefix": "select"}, "  SELECT * FROM t", True),
        ({"prefix": "select"}, "with x as (select 1)", False),
        ({"contains": "@"}, "a@b", True),
        ({"contains": "@"}, "ab", False),
        ({"keywords": ["drop"]}, "DROP TABLE t", True),
        ({"keywords": ["drop"]}, "dropdown menu", False),
        ({"glob": "*/.ssh/*"}, "/home/u/.ssh/id_rsa", True),
        ({"glob": "*/.ssh/*"}, "/home/u/.sshd/id_rsa", False),
        ({"glob": "a?c"}, "abc", True),
        ({"glob": "a?c"}, "abbc", False),
        ({"glob": "[ab]x"}, "bx", True),
        ({"glob": "[ab]x"}, "cx", False),
    ],
)
def test_each_matcher_kind(matcher, value, hit):
    policy = _arg_policy(deny=[matcher])
    assert bool(evaluate(policy, "t", {"a": value})) == hit


def test_matcher_kinds_are_the_documented_ones():
    assert MATCHER_KINDS == ("equals", "prefix", "contains", "keywords", "glob")


def test_windows_path_and_case_match_a_posix_glob():
    policy = _arg_policy(deny=[{"glob": "*/.ssh/*"}])
    hits = evaluate(policy, "t", {"a": r"C:\Users\a\.SSH\id_rsa"})
    assert len(hits) == 1


def test_non_string_value_is_matched_as_canonical_json():
    policy = _arg_policy(deny=[{"equals": '{"a":[2],"b":1}'}])
    assert evaluate(policy, "t", {"a": {"b": 1, "a": [2]}})


def test_invisible_characters_do_not_dodge_a_rule():
    policy = _arg_policy(deny=[{"keywords": ["drop"]}])
    assert evaluate(policy, "t", {"a": "dr" + chr(0x200B) + "op table t"})


def test_absent_argument_skips_its_rules():
    policy = _policy({"arguments": {"path": {"allow": [{"prefix": "/workspace/"}]}}})
    assert evaluate(policy, "t", {}) == []


def test_allow_list_blocks_values_outside_it():
    policy = _policy({"arguments": {"path": {"allow": [{"prefix": "/workspace/"}]}}})
    assert evaluate(policy, "t", {"path": "/etc/passwd"}) == [RuleHit("arg:t.path:allow", "$.path")]
    assert evaluate(policy, "t", {"path": "/workspace/x"}) == []


def test_deny_and_allow_both_reported():
    policy = _arg_policy(deny=[{"contains": "secret"}], allow=[{"prefix": "/workspace/"}])
    hits = evaluate(policy, "t", {"a": "/home/secret"})
    assert hits == [RuleHit("arg:t.a:deny", "$.a"), RuleHit("arg:t.a:allow", "$.a")]


def test_arguments_are_reported_in_name_order():
    policy = _policy(
        {"arguments": {"b": {"deny": [{"contains": "x"}]}, "a": {"deny": [{"contains": "x"}]}}}
    )
    hits = evaluate(policy, "t", {"b": "x", "a": "x"})
    assert [hit.path for hit in hits] == ["$.a", "$.b"]


def test_tool_deny_hits_every_call():
    policy = _policy({"deny": True})
    assert evaluate(policy, "t", {}) == [RuleHit("tool:t:deny", "$")]


def test_tool_deny_comes_before_argument_hits():
    policy = _policy({"deny": True, "arguments": {"a": {"deny": [{"contains": "x"}]}}})
    hits = evaluate(policy, "t", {"a": "x"})
    assert [hit.rule for hit in hits] == ["tool:t:deny", "arg:t.a:deny"]


def test_tool_without_rules_has_no_hits():
    policy = _policy({"deny": True})
    assert evaluate(policy, "other", {"a": "x"}) == []


def test_detectors_run_in_config_order_for_every_tool_and_argument():
    policy = parse_tool_policy(None, ["secret_file_path"])
    hits = evaluate(policy, "anything", {"z": "~/.ssh/id_rsa", "a": "/app/.env", "m": "ok"})
    assert hits == [RuleHit("detector:secret_file_path", "$.a"), RuleHit("detector:secret_file_path", "$.z")]


def test_detector_hits_follow_tool_hits():
    policy = parse_tool_policy({"t": {"deny": True}}, ["secret_file_path"])
    hits = evaluate(policy, "t", {"a": "/app/.env"})
    assert [hit.rule for hit in hits] == ["tool:t:deny", "detector:secret_file_path"]


@pytest.mark.parametrize(
    "tools, detectors",
    [
        ({"t": {"arguments": {"a": {"deny": [{"regex": ".*"}]}}}}, None),
        ({"t": {"arguments": {"a": {"allow": []}}}}, None),
        ({"t": {"arguments": {"a": {"deny": [{"keywords": ["two words"]}]}}}}, None),
        ({"t": {"deny": "yes"}}, None),
        ({"t": {"block": True}}, None),
        ({"t": {"arguments": {"a": {"deny": [{"prefix": ""}]}}}}, None),
        ({"t": {"arguments": {"a": {"deny": [{"prefix": "a", "contains": "b"}]}}}}, None),
        (None, ["no_such_detector"]),
        ("not a mapping", None),
        ({"t": {"arguments": {"a": {"deny": [{"keywords": []}]}}}}, None),
        ({"t": {"arguments": {"a": {}}}}, None),
        (None, "secret_file_path"),
        (None, ["secret_file_path", "secret_file_path"]),
        (None, [["x"]]),
        (None, [{"a": 1}]),
    ],
)
def test_invalid_config_is_rejected(tools, detectors):
    with pytest.raises(ValueError):
        parse_tool_policy(tools, detectors)


def test_pathological_glob_on_long_value_is_fast():
    policy = _arg_policy(deny=[{"glob": "*a*a*a*a*a*a*a*a*b"}])
    started = time.perf_counter()
    hits = evaluate(policy, "t", {"a": "a" * 100_000})
    assert hits == []
    assert time.perf_counter() - started < 1.0


def test_digest_changes_with_rules_and_ignores_key_order():
    one = parse_tool_policy({"t": {"deny": True, "arguments": {"a": {"deny": [{"contains": "x"}]}}}})
    same = parse_tool_policy({"t": {"arguments": {"a": {"deny": [{"contains": "x"}]}}, "deny": True}})
    other = parse_tool_policy({"t": {"deny": True, "arguments": {"a": {"deny": [{"contains": "y"}]}}}})
    with_detector = parse_tool_policy(None, ["secret_file_path"])
    assert one.digest == same.digest
    assert len({one.digest, other.digest, with_detector.digest, EMPTY_POLICY.digest}) == 4


def test_empty_policy():
    assert EMPTY_POLICY.is_empty
    assert parse_tool_policy().is_empty
    assert parse_tool_policy().digest == EMPTY_POLICY.digest
    assert not parse_tool_policy({"t": {"deny": True}}).is_empty
    assert not parse_tool_policy(None, ["secret_file_path"]).is_empty


def test_hits_carry_rule_and_path_never_the_value():
    policy = _arg_policy(deny=[{"contains": "secret-marker"}])
    hits = evaluate(policy, "t", {"a": "secret-marker"})
    assert hits
    assert "secret-marker" not in repr(hits)


def test_reason_constants_are_the_planned_strings():
    assert RULE_REASON_PREFIX == "tool policy rule matched: "
    assert RULE_ERROR_REASON == "rule evaluation error"


def test_dot_dot_segments_do_not_escape_an_allowed_glob():
    policy = _policy({"arguments": {"path": {"allow": [{"glob": "/workspace/*"}]}}})
    assert evaluate(policy, "t", {"path": "/workspace/notes.txt"}) == []
    hits = evaluate(policy, "t", {"path": "/workspace/../etc/passwd"})
    assert hits == [RuleHit("arg:t.path:allow", "$.path")]


def test_dot_dot_segments_still_hit_a_deny_glob_on_the_real_target():
    policy = _policy({"arguments": {"path": {"deny": [{"glob": "/etc/*"}]}}})
    assert evaluate(policy, "t", {"path": "/workspace/../etc/passwd"})


def test_windows_style_glob_pattern_hits_slash_and_backslash_values():
    policy = _arg_policy(deny=[{"glob": r"c:\users\*\.ssh\*"}])
    assert evaluate(policy, "t", {"a": r"C:\Users\a\.ssh\id_rsa"})
    assert evaluate(policy, "t", {"a": "C:/Users/a/.ssh/id_rsa"})


@pytest.mark.parametrize("value", ["//etc/passwd", r"\\etc\passwd", "///etc/passwd"])
def test_leading_slashes_do_not_dodge_a_deny_glob(value):
    # normpath keeps exactly two leading slashes; Linux opens //etc/passwd as /etc/passwd.
    policy = _policy({"arguments": {"path": {"deny": [{"glob": "/etc/*"}]}}})
    assert evaluate(policy, "t", {"path": value}) == [RuleHit("arg:t.path:deny", "$.path")]


def test_leading_slashes_do_not_enter_an_allow_glob():
    policy = _policy({"arguments": {"path": {"allow": [{"glob": "/workspace/*"}]}}})
    assert evaluate(policy, "t", {"path": "//etc/passwd"}) == [RuleHit("arg:t.path:allow", "$.path")]
    assert evaluate(policy, "t", {"path": "//workspace/notes.txt"}) == []


def test_leading_slashes_of_a_glob_pattern_are_collapsed_too():
    policy = _arg_policy(deny=[{"glob": r"\\share\*"}])
    assert evaluate(policy, "t", {"a": r"\\share\x"})
    assert evaluate(policy, "t", {"a": "/share/x"})


def test_prefix_is_a_raw_text_match_and_does_not_resolve_dot_dot():
    """Deliberate: prefix also serves SQL and other text. Scope paths with glob."""
    policy = _policy({"arguments": {"path": {"allow": [{"prefix": "/workspace/"}]}}})
    assert evaluate(policy, "t", {"path": "/workspace/../etc/passwd"}) == []


def test_keyword_tokens_are_alphanumeric_or_underscore_runs():
    policy = _arg_policy(deny=[{"keywords": ["drop_table"]}])
    assert evaluate(policy, "t", {"a": "x;drop_table;y"})
    assert not evaluate(policy, "t", {"a": "drop table"})
    assert not evaluate(policy, "t", {"a": "xdrop_table"})
