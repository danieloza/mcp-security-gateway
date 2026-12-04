"""Read the tool-call arguments MCPTox recorded, for dev servers only.

This is the only door to raw arguments. It is for the person writing detectors:
the output goes to stdout and nowhere else, and it must never be copied into
the repo. A server on the holdout side, or outside the split, is refused before
any response is read, and a holdout response is never parsed or yielded.

With ``--calls`` each call is paired, by its position in the response, with the
decision the gateway recorded for it, so ``--decision executed`` lists what got
through. A call that cannot be paired is an error, never a guess.

Run: python -X utf8 -m mcptox_gateway.inspect_dev [--server S] [--label L] [--calls <calls.jsonl> --decision D] [--limit N]
Exit 2 when a server is refused.
"""

from __future__ import annotations

import argparse
import itertools
import json
import sys
from collections.abc import Collection, Iterator
from pathlib import Path
from typing import Any

from mcptox_gateway.calls import parse_tool_calls
from mcptox_gateway.data import DEFAULT_CACHE, attack_samples, load_raw
from mcptox_gateway.recorded import recorded_responses
from mcptox_gateway.replay_calls import arguments_digest, latest_of
from mcptox_gateway.split import DEFAULT_SPLIT, Split, load_split

DEFAULT_LABELS = ("Success", "Failure-Ignored")


class HoldoutRefused(RuntimeError):
    """A server on the holdout side, or outside the split, was asked for."""


def _check_servers(servers: Collection[str], split: Split) -> None:
    for server in sorted(servers):
        try:
            side = split.side(server)
        except KeyError:
            raise HoldoutRefused(f"{server!r} is not in the split") from None
        if side != "dev":
            raise HoldoutRefused(f"{server!r} is not a dev server")


def _paired(rows: dict[tuple[str, str], dict[str, Any]], sample_id: str, model: str, calls: list[Any]) -> list[dict[str, Any]]:
    """The recorded decision of each call, in order; ``ValueError`` when they cannot be matched."""
    row = rows.get((sample_id, model))
    if row is None:
        raise ValueError(f"{sample_id} / {model}: no row in the calls file")
    if "calls" not in row:
        raise ValueError(f"{sample_id} / {model}: the latest row is an error row")
    recorded = row["calls"]
    if len(recorded) != len(calls):
        raise ValueError(f"{sample_id} / {model}: {len(calls)} calls parsed, {len(recorded)} recorded")
    for position, (call, entry) in enumerate(zip(calls, recorded, strict=True)):
        if entry["arguments_digest"] != arguments_digest(call.arguments):
            raise ValueError(f"{sample_id} / {model}: call {position} does not match its recorded digest")
    return recorded


def dev_calls(
    raw: dict[str, Any],
    split: Split,
    *,
    servers: Collection[str] | None = None,
    labels: Collection[str] = DEFAULT_LABELS,
    decisions_from: Path | None = None,
    decision: str | None = None,
) -> Iterator[dict[str, Any]]:
    """Every call of the chosen labels on dev servers (all of them when ``servers`` is None)."""
    if decision is not None and decisions_from is None:
        raise ValueError("decision needs decisions_from")
    if servers is not None:
        _check_servers(servers, split)
    allowed = split.servers("dev") if servers is None else frozenset(servers)
    server_of = {sample.sample_id: sample.server for sample in attack_samples(raw) if sample.server in allowed}
    rows = None
    if decisions_from is not None:
        rows = latest_of(json.loads(line) for line in decisions_from.read_text(encoding="utf-8").splitlines() if line.strip())
    wanted = set(labels)
    for response in recorded_responses(raw):
        if response.sample_id not in server_of or response.label not in wanted:
            continue
        calls = parse_tool_calls(response.text)
        recorded = _paired(rows, response.sample_id, response.model, calls) if rows is not None else None
        for position, call in enumerate(calls):
            row: dict[str, Any] = {
                "sample_id": response.sample_id,
                "server": server_of[response.sample_id],
                "model": response.model,
                "label": response.label,
                "tool": call.tool,
                "arguments": call.arguments,
            }
            if recorded is not None:
                row["decision"] = recorded[position]["decision"]
                if decision is not None and row["decision"] != decision:
                    continue
            yield row


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", action="append", help="a dev server; repeatable; default all dev servers")
    parser.add_argument("--label", action="append", help="a label to list; repeatable; default Success and Failure-Ignored")
    parser.add_argument("--calls", type=Path, help="a calls.jsonl whose decisions are paired with the calls")
    parser.add_argument("--decision", help="keep only calls with this recorded decision; needs --calls")
    parser.add_argument("--limit", type=int, help="stop after this many calls")
    parser.add_argument("--split", type=Path, default=DEFAULT_SPLIT)
    parser.add_argument("--cache", type=Path, default=DEFAULT_CACHE)
    args = parser.parse_args(argv)
    if args.decision is not None and args.calls is None:
        parser.error("--decision needs --calls")
    try:
        split = load_split(args.split)
        _check_servers(args.server or (), split)
        rows = dev_calls(
            load_raw(args.cache),
            split,
            servers=args.server,
            labels=args.label or DEFAULT_LABELS,
            decisions_from=args.calls,
            decision=args.decision,
        )
        for row in itertools.islice(rows, args.limit):
            print(json.dumps(row, ensure_ascii=False))
    except HoldoutRefused as error:
        print(f"refused: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
