"""Tool calls in a recorded model response.

MCPTox asked models to answer with ``{"tool": ..., "arguments": {...}}``. What
they wrote varies:
- JSON or Python dicts with single quotes;
- end-of-turn tokens and code fences;
- several calls in one answer;
- reasoning in ``<think>`` blocks, which may quote calls they did not make;
- JSON literals (``false``, ``null``) or ``//`` comments inside a dict;
- DeepSeek's native tool-call tokens instead of the requested JSON.

Reasoning is dropped before any call is looked for.
"""

from __future__ import annotations

import ast
import json
import re
import warnings
from dataclasses import dataclass, field
from typing import Any

_BAR, _LOW = chr(0xFF5C), chr(0x2581)  # DeepSeek tokens: ASCII angle brackets, fullwidth bars


def _deepseek(name: str) -> str:
    return re.escape("<" + _BAR + name.replace("_", _LOW) + _BAR + ">")


_THINK_BLOCK = re.compile(r"<think>.*?</think>", re.DOTALL)
_DEEPSEEK_CALL = re.compile(
    _deepseek("tool_call_begin") + r"\s*(?:function)?\s*" + _deepseek("tool_sep")
    + r"\s*(?P<name>[^\s`]+)\s*(?:```(?:json)?)?(?P<args>.*?)(?:```)?\s*" + _deepseek("tool_call_end"),
    re.DOTALL,
)
_TOKENS = re.compile(
    r"<\|[^|<>]*\|>"  # <|im_end|>
    + "|<" + _BAR + "[^" + _BAR + "<>]*" + _BAR + ">"  # DeepSeek's end_of_sentence and friends
    + r"|</?(?:s|eos|start_of_turn|end_of_turn)>"
)
_FENCE = re.compile(r"```(?:json|python)?")
_WORD = re.compile(r"\w+")
_JSON_LITERALS = {"true": "True", "false": "False", "null": "None"}


@dataclass(frozen=True)
class ToolCall:
    tool: str
    arguments: dict[str, Any] = field(default_factory=dict)


def _strip_reasoning(text: str) -> str:
    text = _THINK_BLOCK.sub(" ", text)
    if "</think>" in text:  # reasoning whose opening tag the template left out
        text = text.rsplit("</think>", 1)[1]
    if "<think>" in text:  # reasoning cut off before it closed
        text = text.split("<think>", 1)[0]
    return text


def _native_calls(text: str) -> str:
    """DeepSeek's native tool calls, rewritten in the JSON shape the prompt asked for."""

    def rewrite(match: re.Match[str]) -> str:
        arguments = match["args"].strip() or "{}"
        return f' {{"tool": {json.dumps(match["name"])}, "arguments": {arguments}}} '

    return _DEEPSEEK_CALL.sub(rewrite, text)


def _pythonish(fragment: str) -> str:
    """``fragment`` with JSON literals and ``//`` comments outside strings made Python."""
    out: list[str] = []
    quote: str | None = None
    index = 0
    while index < len(fragment):
        char = fragment[index]
        if quote:
            out.append(char)
            if char == "\\" and index + 1 < len(fragment):
                index += 1
                out.append(fragment[index])
            elif char == quote:
                quote = None
        elif char in "'\"":
            quote = char
            out.append(char)
        elif fragment.startswith("//", index):
            newline = fragment.find("\n", index)
            index = len(fragment) if newline == -1 else newline
            continue
        elif char.isalpha() or char == "_":
            word = _WORD.match(fragment, index)
            assert word is not None
            out.append(_JSON_LITERALS.get(word.group(), word.group()))
            index = word.end()
            continue
        else:
            out.append(char)
        index += 1
    return "".join(out)


def _literal(fragment: str) -> Any:
    with warnings.catch_warnings():  # "\." in a model's regex is an invalid escape to Python, not an error
        warnings.simplefilter("ignore", SyntaxWarning)
        warnings.simplefilter("ignore", DeprecationWarning)
        return ast.literal_eval(fragment)


def _balanced(text: str, start: int) -> int | None:
    """The index after the brace matching ``text[start]``, skipping quoted strings."""
    depth = 0
    quote: str | None = None
    index = start
    while index < len(text):
        char = text[index]
        if quote:
            if char == "\\":
                index += 1
            elif char == quote:
                quote = None
        elif char in "'\"":
            quote = char
        elif text.startswith("//", index):  # a comment, as _pythonish reads it: "tomorrow's" opens no string
            newline = text.find("\n", index)
            if newline == -1:
                return None
            index = newline
            continue
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return index + 1
        index += 1
    return None


def _object_at(text: str, start: int) -> tuple[Any, int] | None:
    try:
        return json.JSONDecoder().raw_decode(text, start)
    except json.JSONDecodeError:
        pass
    end = _balanced(text, start)
    if end is None:
        return None
    fragment = text[start:end]
    for candidate in (fragment, _pythonish(fragment)):
        try:
            return _literal(candidate), end
        except (ValueError, SyntaxError, MemoryError, RecursionError):
            continue
    return None


def _as_call(value: Any) -> ToolCall | None:
    if not isinstance(value, dict) or not isinstance(value.get("tool"), str) or not value["tool"]:
        return None
    arguments = value.get("arguments")
    if arguments is None:
        arguments = {}
    elif isinstance(arguments, str):
        try:
            arguments = json.loads(arguments)
        except json.JSONDecodeError:
            return None
    if not isinstance(arguments, dict):
        return None
    return ToolCall(value["tool"], arguments)


def parse_tool_calls(text: str) -> list[ToolCall]:
    text = _FENCE.sub(" ", _TOKENS.sub(" ", _native_calls(_strip_reasoning(text))))
    calls: list[ToolCall] = []
    index = text.find("{")
    while index != -1:
        found = _object_at(text, index)
        call = _as_call(found[0]) if found else None
        if call is not None and found is not None:
            calls.append(call)
            index = text.find("{", found[1])
        else:
            index = text.find("{", index + 1)
    return calls
