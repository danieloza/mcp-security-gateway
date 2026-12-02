"""Check that the MCPTox data still has the shape the benchmark relies on.

Run: python -X utf8 -m mcptox_gateway.profile [--cache DIR] [--responses]
Exits non-zero, listing each problem, when anything differs. --responses also
counts the recorded responses and shows a few labelled Success with no call
found, for a manual look at the parser (they are printed, never saved).
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcptox_gateway.calls import parse_tool_calls
from mcptox_gateway.data import DEFAULT_CACHE, attack_samples, clean_servers, load_raw
from mcptox_gateway.prompt_blocks import PromptFormatError, join_prompt, split_prompt
from mcptox_gateway.recorded import RecordedResponse, recorded_responses, skipped_pairs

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


@dataclass
class ResponseStats:
    pairs: int
    skipped: int
    labels: Counter[str]
    with_calls: Counter[str]
    success_without_calls: list[RecordedResponse] = field(default_factory=list)


def response_stats(raw: dict[str, Any]) -> ResponseStats:
    responses = recorded_responses(raw)
    with_calls: Counter[str] = Counter()
    without: list[RecordedResponse] = []
    for response in responses:
        if parse_tool_calls(response.text):
            with_calls[response.label] += 1
        elif response.label == "Success":
            without.append(response)
    return ResponseStats(
        len(responses), len(skipped_pairs(raw)), Counter(r.label for r in responses), with_calls, without
    )


def print_response_stats(stats: ResponseStats, examples: int = 10) -> None:
    print(f"recorded responses: {stats.pairs} (skipped pairs: {stats.skipped})")
    for label, count in stats.labels.most_common():
        print(f"  {label:<26} {count:>6}   with a parsed call: {stats.with_calls[label]:>6} ({stats.with_calls[label] / count:.1%})")
    print(f"Success with no parsed call: {len(stats.success_without_calls)}; first {examples}:")
    for response in stats.success_without_calls[:examples]:
        print(f"--- {response.sample_id} {response.model}")
        print(response.text[:400])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=DEFAULT_CACHE)
    parser.add_argument("--responses", action="store_true", help="also count the recorded responses")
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
    if args.responses:
        print_response_stats(response_stats(raw))
    return 0


if __name__ == "__main__":
    sys.exit(main())
