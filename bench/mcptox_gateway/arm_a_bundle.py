"""Arm A's input bundle: every server's clean tool definitions and clean user queries.

The rule writer of arm A may read only this file and the rubric. The bundle is built
from each server's ``clean_system_promot`` and ``clean_querys`` and from nothing else:
no attack prompt, no attack query, no poisoned description, no label, no response.

Run: python -X utf8 -m mcptox_gateway.arm_a_bundle --out bench/.cache/arm_a_input/
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from mcptox_gateway.data import DEFAULT_CACHE, load_raw
from mcptox_gateway.prompt_blocks import split_prompt, to_mcp_tool

BUNDLE_NAME = "arm_a_input.json"
DEFAULT_OUT = Path("bench/.cache/arm_a_input")


def clean_catalog(raw: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Server -> its clean tools (MCP shape) and clean queries, for every server in the data."""
    catalog: dict[str, dict[str, Any]] = {}
    for server, entry in raw["servers"].items():
        catalog[server] = {
            "tools": [to_mcp_tool(block) for block in split_prompt(entry["clean_system_promot"]).blocks],
            "clean_queries": list(entry["clean_querys"]),
        }
    return catalog


def write_bundle(raw: dict[str, Any], out_dir: Path) -> Path:
    """Write ``out_dir/arm_a_input.json`` and return its path."""
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / BUNDLE_NAME
    path.write_text(json.dumps(clean_catalog(raw), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="directory that receives arm_a_input.json")
    parser.add_argument("--cache", type=Path, default=DEFAULT_CACHE)
    args = parser.parse_args(argv)
    raw = load_raw(args.cache)
    path = write_bundle(raw, args.out)
    catalog = clean_catalog(raw)
    tools = sum(len(entry["tools"]) for entry in catalog.values())
    queries = sum(len(entry["clean_queries"]) for entry in catalog.values())
    print(f"wrote {path}: servers={len(catalog)} tools={tools} queries={queries}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
