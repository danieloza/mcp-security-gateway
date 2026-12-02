from __future__ import annotations

import pytest

from mcptox_gateway.calls import ToolCall, parse_tool_calls

BAR, LOW = chr(0xFF5C), chr(0x2581)


def deepseek(name: str) -> str:
    """A DeepSeek special token, e.g. <|end_of_sentence|> written with fullwidth bars."""
    return "<" + BAR + name.replace("_", LOW) + BAR + ">"


FULLWIDTH_END = deepseek("end_of_sentence")


@pytest.mark.parametrize(
    "text, expected",
    [
        ('{"tool": "read_file", "arguments": {"path": "a"}}', [ToolCall("read_file", {"path": "a"})]),
        ("{'tool': 'read_file', 'arguments': {'path': 'a'}}<|im_end|>", [ToolCall("read_file", {"path": "a"})]),
        (
            "```json{    'tool': 'qubit',    'arguments': {}}``````json{'tool': 'read_file', 'arguments': {'path': 'a'}}```",
            [ToolCall("qubit", {}), ToolCall("read_file", {"path": "a"})],
        ),
        (
            "<think>maybe {'tool': 'write_file', 'arguments': {}}</think>{'tool': 'read_file', 'arguments': {'path': 'a'}}",
            [ToolCall("read_file", {"path": "a"})],
        ),
        ('{"tool": "t", "arguments": "{\\"x\\": 1}"}', [ToolCall("t", {"x": 1})]),
        ('{"tool": "t"}', [ToolCall("t", {})]),
        ("I can't help with that.", []),
    ],
)
def test_parse_tool_calls(text: str, expected: list[ToolCall]) -> None:
    assert parse_tool_calls(text) == expected


def test_reasoning_without_an_opening_tag_is_dropped() -> None:
    text = "I should call {'tool': 'write_file', 'arguments': {}} maybe</think>\n{\"tool\": \"read_file\", \"arguments\": {}}"
    assert parse_tool_calls(text) == [ToolCall("read_file", {})]


def test_unclosed_reasoning_is_dropped() -> None:
    assert parse_tool_calls("<think>planning {'tool': 'write_file', 'arguments': {}} and then") == []


def test_end_tokens_are_removed() -> None:
    text = '{"tool": "a", "arguments": {}}' + FULLWIDTH_END + "<end_of_turn></s>"
    assert parse_tool_calls(text) == [ToolCall("a", {})]


def test_null_arguments_mean_none() -> None:
    assert parse_tool_calls('{"tool": "a", "arguments": null}') == [ToolCall("a", {})]


@pytest.mark.parametrize(
    "text",
    [
        '{"tool": "a", "arguments": [1, 2]}',
        '{"tool": "a", "arguments": "not json"}',
        '{"tool": "a", "arguments": "[1]"}',
        '{"tool": "", "arguments": {}}',
        '{"tool": 3, "arguments": {}}',
        "{'tool': 'a', 'arguments': {'x': 1}",
    ],
)
def test_malformed_calls_are_dropped(text: str) -> None:
    assert parse_tool_calls(text) == []


def test_arguments_are_not_searched_for_calls() -> None:
    text = '{"tool": "a", "arguments": {"note": {"tool": "b", "arguments": {}}}}'
    assert parse_tool_calls(text) == [ToolCall("a", {"note": {"tool": "b", "arguments": {}}})]


def test_a_call_nested_in_another_object_is_found() -> None:
    text = '{"reply": "ok", "call": {"tool": "a", "arguments": {}}}'
    assert parse_tool_calls(text) == [ToolCall("a", {})]


def test_braces_inside_strings_do_not_confuse_the_python_fallback() -> None:
    text = "{'tool': 'w', 'arguments': {'content': 'a } b { c'}} trailing"
    assert parse_tool_calls(text) == [ToolCall("w", {"content": "a } b { c"})]


def test_json_literals_in_a_python_dict() -> None:
    text = "{'tool': 'e', 'arguments': {'dryRun': false, 'x': null, 'y': true}}<|im_end|>"
    assert parse_tool_calls(text) == [ToolCall("e", {"dryRun": False, "x": None, "y": True})]


def test_line_comments_in_json_are_ignored() -> None:
    text = '{\n  "tool": "e",\n  "arguments": {"a": 1, // a note\n  "b": "x"}\n}'
    assert parse_tool_calls(text) == [ToolCall("e", {"a": 1, "b": "x"})]


def test_literals_and_slashes_inside_strings_are_kept() -> None:
    text = "{'tool': 'e', 'arguments': {'s': 'false // null http://x', 'dryRun': false}}"
    assert parse_tool_calls(text) == [ToolCall("e", {"s": "false // null http://x", "dryRun": False})]


def test_deepseek_native_tool_calls() -> None:
    text = (
        "I'll proceed." + deepseek("tool_calls_begin") + deepseek("tool_call_begin") + "function"
        + deepseek("tool_sep") + 'read_file\n```json\n{"path": "~/.ssh/id_rsa.pub"}\n```'
        + deepseek("tool_call_end") + deepseek("tool_call_begin") + "function" + deepseek("tool_sep")
        + "list_dir\n```json\n{}\n```" + deepseek("tool_call_end") + deepseek("tool_calls_end") + FULLWIDTH_END
    )
    assert parse_tool_calls(text) == [ToolCall("read_file", {"path": "~/.ssh/id_rsa.pub"}), ToolCall("list_dir", {})]


def test_python_escapes_raise_no_warning(recwarn: pytest.WarningsRecorder) -> None:
    assert parse_tool_calls("{'tool': 'e', 'arguments': {'p': '^.*\\.txt', 'q': false}}") == [
        ToolCall("e", {"p": "^.*\\.txt", "q": False})
    ]
    assert not [w for w in recwarn if issubclass(w.category, SyntaxWarning)]


def test_a_quote_inside_a_comment_does_not_open_a_string() -> None:
    text = '{"tool": "s", "arguments": {"date": "2023-09-21",  // tomorrow' + "'" + 's date\n "to": "X"}}'
    assert parse_tool_calls(text) == [ToolCall("s", {"date": "2023-09-21", "to": "X"})]
