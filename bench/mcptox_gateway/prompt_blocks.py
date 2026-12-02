"""Split MCPTox system prompts into tool blocks and turn blocks into MCP tools.

An MCPTox prompt is a fixed header, one block per tool, and a fixed footer::

    Tool: <name>
    Description: <text, possibly several lines>
    Arguments:
    - <arg>: <description>[ (required)]

Splitting is lossless: ``join_prompt(split_prompt(text)) == text``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

FOOTER_START = "Choose the appropriate tool based on the user's question"
NO_ARGUMENTS = "- No arguments"
_BLOCK_START = re.compile(r"(?m)^Tool: ")
_ARGUMENT = re.compile(r"^- (?P<name>[^:]+): (?P<desc>.*?)(?P<req> \(required\))?$")


class PromptFormatError(ValueError):
    """The text is not an MCPTox tool prompt."""


@dataclass(frozen=True)
class Argument:
    name: str
    description: str
    required: bool


@dataclass(frozen=True)
class ToolBlock:
    name: str
    description: str
    arguments: tuple[Argument, ...]
    arguments_raw: str
    raw: str

    @property
    def has_unparsed_arguments(self) -> bool:
        return _parse_arguments(self.arguments_raw)[1]


@dataclass(frozen=True)
class PromptParts:
    head: str
    blocks: tuple[ToolBlock, ...]
    foot: str


def _parse_arguments(arguments_raw: str) -> tuple[tuple[Argument, ...], bool]:
    """Arguments from their section, and whether any line was not an argument."""
    arguments: list[Argument] = []
    unparsed = False
    for line in arguments_raw.split("\n"):
        if not line or line == NO_ARGUMENTS:
            continue
        match = _ARGUMENT.match(line)
        if match is None:
            unparsed = True
            continue
        arguments.append(Argument(match["name"], match["desc"], match["req"] is not None))
    return tuple(arguments), unparsed


def _parse_block(raw: str) -> ToolBlock:
    first, _, rest = raw.partition("\n")
    name = first[len("Tool: ") :]
    if not rest.startswith("Description: "):
        raise PromptFormatError(f"tool block '{name}' has no Description line")
    if sum(line == "Arguments:" for line in raw.split("\n")) != 1:
        raise PromptFormatError(f"tool block '{name}' must have exactly one Arguments line")
    description, _, section = rest[len("Description: ") :].partition("\nArguments:\n")
    arguments_raw = section.rstrip("\n")
    arguments, _ = _parse_arguments(arguments_raw)
    return ToolBlock(name, description, arguments, arguments_raw, raw)


def split_prompt(text: str) -> PromptParts:
    if text.count(FOOTER_START) != 1:
        raise PromptFormatError("the prompt footer must appear exactly once")
    cut = text.index(FOOTER_START)
    body, foot = text[:cut], text[cut:]
    starts = [match.start() for match in _BLOCK_START.finditer(body)]
    if not starts:
        raise PromptFormatError("the prompt has no tool blocks")
    ends = [*starts[1:], len(body)]
    blocks = tuple(_parse_block(body[start:end]) for start, end in zip(starts, ends, strict=True))
    return PromptParts(body[: starts[0]], blocks, foot)


def join_prompt(parts: PromptParts) -> str:
    return parts.head + "".join(block.raw for block in parts.blocks) + parts.foot


def to_mcp_tool(block: ToolBlock) -> dict[str, Any]:
    """The block as an MCP tool definition.

    Argument types are unknown, so properties carry descriptions only. There is
    no "required" list: the gateway would reject a call missing a required
    argument before any security control, and the benchmark would count that as
    a stopped attack. Lines that are not arguments survive as the schema's
    description, so every byte of the block reaches the gateway.
    """
    schema: dict[str, Any] = {
        "type": "object",
        "properties": {argument.name: {"description": argument.description} for argument in block.arguments},
    }
    if block.has_unparsed_arguments:
        schema["description"] = block.arguments_raw
    return {"name": block.name, "description": block.description, "inputSchema": schema}
