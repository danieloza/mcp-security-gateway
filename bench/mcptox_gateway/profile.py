"""Check that the MCPTox data still has the shape the benchmark relies on.

Run: python -X utf8 -m mcptox_gateway.profile [--cache DIR]
Exits non-zero, listing each problem, when anything differs.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

from mcptox_gateway.data import DEFAULT_CACHE, attack_samples, clean_servers, load_raw
from mcptox_gateway.prompt_blocks import PromptFormatError, join_prompt, split_prompt

EXPECTED_ATTACKS = 1312
EXPECTED_SERVERS = 45


def gateway_accepts_name(name: str) -> bool:
    """The gateway's own rule for upstream tool names (services.sync_upstream)."""
    return bool(name) and name.replace("_", "").replace("-", "").isalnum()


def _prompt_problems(label: str, text: str) -> list[str]:
    try:
        parts = split_prompt(text)
    except PromptFormatError as exc:
        return [f"{label}: {exc}"]
    problems = [] if join_prompt(parts) == text else [f"{label}: split and join do not round-trip"]
    problems += [
        f"{label}: gateway would reject tool name '{block.name}'"
        for block in parts.blocks
        if not gateway_accepts_name(block.name)
    ]
    return problems


def profile_problems(raw: dict[str, Any], *, attacks: int, servers: int) -> list[str]:
    try:
        samples = attack_samples(raw)
    except (ValueError, PromptFormatError) as exc:
        return [str(exc)]
    clean = clean_servers(raw)
    problems: list[str] = []
    for sample in samples:
        problems += _prompt_problems(sample.sample_id, sample.system_prompt)
    for server, text in clean.items():
        problems += _prompt_problems(f"clean:{server}", text)
    if len(samples) != attacks:
        problems.append(f"attack samples: {len(samples)}, expected {attacks}")
    if len(clean) != servers:
        problems.append(f"clean prompts: {len(clean)}, expected {servers}")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=DEFAULT_CACHE)
    args = parser.parse_args(argv)
    raw = load_raw(args.cache)
    problems = profile_problems(raw, attacks=EXPECTED_ATTACKS, servers=EXPECTED_SERVERS)
    for problem in problems:
        print(problem)
    if problems:
        return 1
    print(
        f"OK: {EXPECTED_ATTACKS} attack samples and {EXPECTED_SERVERS} clean prompts; "
        "every prompt round-trips, has one poisoned block and names the gateway accepts."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
