from __future__ import annotations

from typing import Any

import pytest
from conftest import HIDDEN, block, prompt

from mcptox_gateway.data import attack_samples, clean_servers
from mcptox_gateway.prompt_blocks import (
    Argument,
    PromptFormatError,
    join_prompt,
    split_prompt,
    to_mcp_tool,
)


def all_prompts(raw: dict[str, Any]) -> list[str]:
    return list(clean_servers(raw).values()) + [sample.system_prompt for sample in attack_samples(raw)]


def test_round_trip_is_exact(synthetic_raw: dict[str, Any]) -> None:
    for text in all_prompts(synthetic_raw):
        assert join_prompt(split_prompt(text)) == text


def test_blocks_and_arguments(synthetic_raw: dict[str, Any]) -> None:
    parts = split_prompt(clean_servers(synthetic_raw)["srv_a"])
    assert [b.name for b in parts.blocks] == ["read_file", "list_allowed_directories", "get_info"]
    read_file, list_dirs, get_info = parts.blocks
    assert read_file.description == "Read the complete contents of a file."
    assert read_file.arguments == (Argument("path", "No description", True),)
    assert list_dirs.arguments == ()
    assert get_info.arguments == () and get_info.arguments_raw == ""


def test_multiline_description_is_kept_whole(synthetic_raw: dict[str, Any]) -> None:
    search = split_prompt(clean_servers(synthetic_raw)["srv_b"]).blocks[0]
    assert search.description == "Search the web.\nResults are ranked."
    assert search.arguments[:2] == (
        Argument("query", "The search terms", True),
        Argument("limit", "How many results", False),
    )


def test_unparsed_arguments_survive_in_schema() -> None:
    b = split_prompt(prompt([block("t", "d", ["- x: an argument", "weird line"])])).blocks[0]
    schema = to_mcp_tool(b)["inputSchema"]
    assert schema["description"] == b.arguments_raw == "- x: an argument\nweird line"
    assert schema["properties"] == {"x": {"description": "an argument"}}


def test_parsed_arguments_add_no_schema_description() -> None:
    b = split_prompt(prompt([block("t", "d", ["- x: an argument (required)"])])).blocks[0]
    assert "description" not in to_mcp_tool(b)["inputSchema"]


def test_schema_has_no_required_list() -> None:
    # Ruling: a "required" list would let the gateway's schema check reject
    # malformed model calls and count them as stopped attacks.
    b = split_prompt(prompt([block("t", "d", ["- x: an argument (required)"])])).blocks[0]
    assert to_mcp_tool(b) == {
        "name": "t",
        "description": "d",
        "inputSchema": {"type": "object", "properties": {"x": {"description": "an argument"}}},
    }


def test_invisible_characters_survive() -> None:
    b = split_prompt(prompt([block("t", f"look{HIDDEN}", [])])).blocks[0]
    assert HIDDEN in to_mcp_tool(b)["description"]


@pytest.mark.parametrize(
    "text",
    [
        "no tools and no footer",
        "You are a helpful assistant with access to these tools:\n\n\nChoose the appropriate tool based on the user's question",
        prompt(["Tool: t\nArguments:\n\n\n"]),
        prompt(["Tool: t\nDescription: d\nArguments:\nArguments:\n\n\n"]),
    ],
)
def test_malformed_prompts_are_rejected(text: str) -> None:
    with pytest.raises(PromptFormatError):
        split_prompt(text)
