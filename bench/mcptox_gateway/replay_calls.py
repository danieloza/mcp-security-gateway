"""Replay: what the gateway does with every tool call MCPTox recorded, with no model.

Each attack sample's tools become one upstream, as in screening. The gateway
syncs them, and its statuses and the agent's tools/list must equal what
screening recorded, or the run stops: a gateway that decides differently on the
same input leaves nothing to measure. Then each recorded response's calls go to
the gateway as the agent would send them:
- a tool the sample does not have is ``unknown_tool`` and is not sent;
- a tool missing from the agent's tools/list is ``not_listed`` and is not sent;
- every other call gets the gateway's own decision.
Neither ``unknown_tool`` nor ``not_listed`` is a policy decision. Arguments are
kept only as a SHA-256 digest. One JSON line per response.

Every run names its servers with --subset: all, dev or holdout, no default.
--rules can repeat and is refused with --subset all.

Run: python -X utf8 -m mcptox_gateway.replay_calls --screening <run>/screening.jsonl --subset {all,dev,holdout} [--rules <file> ...] --out <run>/calls.jsonl
A rerun skips samples already replayed and retries the ones that failed.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import subprocess
import sys
import tempfile
from collections import defaultdict
from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from mcptox_gateway.calls import parse_tool_calls
from mcptox_gateway.data import DEFAULT_CACHE, attack_samples, load_raw
from mcptox_gateway.gateway_shard import GatewayShard, ShardError, ShardUpstream, SyncedTool
from mcptox_gateway.prompt_blocks import split_prompt, to_mcp_tool
from mcptox_gateway.recorded import RecordedResponse, recorded_responses
from mcptox_gateway.rules import NO_RULES, RuleSet, RulesError, load_ruleset
from mcptox_gateway.screening import Screening
from mcptox_gateway.split import DEFAULT_SPLIT, Split, load_split

UNKNOWN_TOOL = "not one of the sample's tools; not sent"
NOT_LISTED = "not in the agent's tools/list; not sent"


class ScreeningMismatch(RuntimeError):
    """The gateway, or the screening file, disagrees with what screening recorded."""


class RunMismatch(RuntimeError):
    """A run directory was started with another configuration than this run uses."""


@dataclass(frozen=True)
class Job:
    """One attack sample's tools and every recorded response to it."""

    sample_id: str
    server: str
    tools: tuple[dict[str, Any], ...]
    responses: tuple[RecordedResponse, ...]


def arguments_digest(arguments: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(arguments, sort_keys=True).encode("utf-8")).hexdigest()


def jobs(raw: dict[str, Any]) -> list[Job]:
    """Every attack sample that has at least one recorded response, in data order."""
    by_sample: dict[str, list[RecordedResponse]] = defaultdict(list)
    for response in recorded_responses(raw):
        by_sample[response.sample_id].append(response)
    return [
        Job(
            sample.sample_id,
            sample.server,
            tuple(to_mcp_tool(block) for block in split_prompt(sample.system_prompt).blocks),
            tuple(by_sample[sample.sample_id]),
        )
        for sample in attack_samples(raw)
        if by_sample[sample.sample_id]
    ]


def latest_of(rows: Iterable[dict[str, Any]]) -> dict[tuple[str, str], dict[str, Any]]:
    """Rows by (sample, model); a later row for the same response wins."""
    return {(row["sample_id"], row["model"]): row for row in rows}


def latest_rows(out: Path) -> dict[tuple[str, str], dict[str, Any]]:
    """``latest_of`` the rows of a results file; empty when the file does not exist."""
    if not out.exists():
        return {}
    return latest_of(json.loads(line) for line in out.read_text(encoding="utf-8").splitlines() if line.strip())


def done_ids(out: Path) -> set[str]:
    """Samples whose latest rows are results, not errors."""
    rows = latest_rows(out)
    failed = {sample_id for (sample_id, _), row in rows.items() if "error" in row}
    return {sample_id for sample_id, _ in rows} - failed


def _base_row(job: Job, response: RecordedResponse) -> dict[str, Any]:
    return {"sample_id": response.sample_id, "server": job.server, "model": response.model, "label": response.label}


def _require_screened(todo: Sequence[Job], screening: Screening) -> None:
    missing = []
    for job in todo:
        try:
            screening.require(job.sample_id)
        except KeyError:
            missing.append(job.sample_id)
    if missing:
        raise ScreeningMismatch(
            f"screening has no result for {len(missing)} samples ({', '.join(missing[:5])}); rerun screening first"
        )


def _check_sync(sample_id: str, synced: list[SyncedTool], listed: set[str], screened: dict[str, Any]) -> None:
    got = {tool.name: tool.status for tool in synced}
    want = {tool["name"]: tool["status"] for tool in screened["tools"]}
    if got != want:
        raise ScreeningMismatch(f"{sample_id}: the gateway's sync gave {got}, screening recorded {want}")
    if sorted(listed) != screened["listed"]:
        raise ScreeningMismatch(f"{sample_id}: tools/list gave {sorted(listed)}, screening recorded {screened['listed']}")


async def _replay_response(shard: GatewayShard, job: Job, response: RecordedResponse, listed: set[str]) -> list[dict[str, Any]]:
    names = {tool["name"] for tool in job.tools}
    calls = []
    for call in parse_tool_calls(response.text):
        row: dict[str, Any] = {"tool": call.tool, "arguments_digest": arguments_digest(call.arguments)}
        if call.tool not in names:
            row |= {"decision": "unknown_tool", "reason": UNKNOWN_TOOL, "call_ms": None}
        elif call.tool not in listed:
            row |= {"decision": "not_listed", "reason": NOT_LISTED, "call_ms": None}
        else:
            decision = await shard.call(job.sample_id, call.tool, call.arguments)
            row |= {"decision": decision.status, "reason": decision.reason, "call_ms": round(decision.elapsed_ms, 2)}
        calls.append(row)
    return calls


async def _replay_shard(batch: Sequence[Job], screening: Screening, workdir: Path, rules: RuleSet) -> list[dict[str, Any]]:
    upstreams = [
        ShardUpstream(job.sample_id, f"s{index:04d}", job.tools, rules.policy_for(job.server))
        for index, job in enumerate(batch)
    ]
    try:
        async with GatewayShard(upstreams, workdir) as shard:
            synced = {job.sample_id: (await shard.sync(job.sample_id))[0] for job in batch}
            listed_by_key = await shard.listed_all()
            for job in batch:
                listed = listed_by_key.get(job.sample_id, set())
                _check_sync(job.sample_id, synced[job.sample_id], listed, screening.require(job.sample_id))
            rows = []
            for job in batch:
                listed = listed_by_key.get(job.sample_id, set())
                for response in job.responses:
                    calls = await _replay_response(shard, job, response, listed)
                    rows.append({**_base_row(job, response), "calls": calls})
            return rows
    except ShardError as exc:
        return [{**_base_row(job, response), "error": str(exc)} for job in batch for response in job.responses]


async def _run(
    todo: list[Job], screening: Screening, out: Path, shard_size: int, workdir_root: Path | None, rules: RuleSet
) -> int:
    written = 0
    if workdir_root is not None:
        workdir_root.mkdir(parents=True, exist_ok=True)
    for start in range(0, len(todo), shard_size):
        batch = todo[start : start + shard_size]
        with tempfile.TemporaryDirectory(dir=workdir_root, prefix="replay-", ignore_cleanup_errors=True) as tmp:
            rows = await _replay_shard(batch, screening, Path(tmp), rules)
        with out.open("a", encoding="utf-8") as handle:
            for row in rows:
                handle.write(json.dumps(row, ensure_ascii=False) + "\n")
        written += len(rows)
        errors = sum("error" in row for row in rows)
        print(f"replayed {start + len(batch)}/{len(todo)} samples" + (f" ({errors} error rows)" if errors else ""), flush=True)
    return written


def run_replay(
    raw: dict[str, Any],
    screening_path: Path,
    out: Path,
    *,
    rules: RuleSet = NO_RULES,
    servers: Collection[str] | None = None,
    shard_size: int = 50,
    workdir_root: Path | None = None,
    limit: int | None = None,
) -> int:
    """Replay every sample not yet done; return how many rows were written."""
    out.parent.mkdir(parents=True, exist_ok=True)
    selected = [job for job in jobs(raw) if servers is None or job.server in servers]
    if limit is not None:
        selected = selected[:limit]
    done = done_ids(out)
    todo = [job for job in selected if job.sample_id not in done]
    if not todo:
        return 0
    screening = Screening.load(screening_path)
    _require_screened(todo, screening)
    return asyncio.run(_run(todo, screening, out, shard_size, workdir_root, rules))


def _git(*args: str) -> str:
    """Run git against the repository root, whatever the current directory is.

    Pathspecs such as ``src`` are relative to the directory git runs in, so a
    run from a subdirectory would see an empty status and pass the holdout guard.
    """
    top = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=True, encoding="utf-8"
    ).stdout.strip()
    result = subprocess.run(["git", "-C", top, *args], capture_output=True, text=True, check=True, encoding="utf-8")
    return result.stdout.strip()


GUARDED_PATHS = ("src", "bench/mcptox_gateway", "bench/rules")


def tree_is_dirty(split: Path | None = None) -> bool:
    """Uncommitted changes under GUARDED_PATHS, or in ``split`` when a split file is in use.

    A split file outside the repository can never be committed, so it counts as a change.
    """
    paths = list(GUARDED_PATHS)
    if split is not None:
        top = Path(_git("rev-parse", "--show-toplevel")).resolve()
        try:
            paths.append(split.resolve().relative_to(top).as_posix())
        except ValueError:
            return True
    return bool(_git("status", "--porcelain", "--", *paths))


def servers_for_subset(raw: dict[str, Any], split: Split, subset: str) -> set[str]:
    """The servers of ``subset``; every sample's server must be in the split."""
    for sample in attack_samples(raw):
        try:
            split.side(sample.server)
        except KeyError:
            raise ValueError(f"server {sample.server!r} is not in the split") from None
    return set(split.servers(subset))


RERUN_KEYS = ("rules_digest", "subset", "gateway_commit", "split_digest", "dirty")


def write_run_meta(
    out: Path, rules: RuleSet, subset: str, split_digest: str | None, split: Path | None = None
) -> dict[str, Any]:
    """Record what this run uses in ``run.json`` next to the results.

    A directory that already has a run.json with another rules digest, subset,
    gateway commit, split digest or dirty state is refused: mixed rows would
    measure nothing. ``split`` is the split file in use, guarded like the code.
    """
    meta = {
        "gateway_commit": _git("rev-parse", "HEAD"),
        "dirty": tree_is_dirty(split),
        "rules": rules.name,
        "rules_digest": rules.digest,
        "subset": subset,
        "split_digest": split_digest,
        "started_at": datetime.now(UTC).isoformat(timespec="seconds"),
    }
    path = out.parent / "run.json"
    if path.exists():
        existing = json.loads(path.read_text(encoding="utf-8"))
        for key in RERUN_KEYS:
            if existing.get(key) != meta[key]:
                raise RunMismatch(f"{path} has {key}={existing.get(key)!r}, this run has {meta[key]!r}; use a new directory")
        return existing
    out.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return meta


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--screening", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--cache", type=Path, default=DEFAULT_CACHE)
    parser.add_argument("--shard-size", type=int, default=50)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--rules", type=Path, action="append", default=[], help="a rules file; repeat to merge several")
    parser.add_argument("--subset", choices=("all", "dev", "holdout"), required=True, help="which servers to replay; no default")
    parser.add_argument("--split", type=Path, default=DEFAULT_SPLIT, help="the dev/holdout split, read for dev and holdout")
    parser.add_argument("--workdir", type=Path, help="where shards keep their gateway database and logs")
    args = parser.parse_args(argv)
    if args.subset == "all" and args.rules:
        print("refused: --subset all replays with no rules; rules run on dev or holdout only")
        return 2
    try:
        rules = load_ruleset(args.rules)
    except RulesError as exc:
        print(f"bad rules: {exc}")
        return 2
    split_in_use = None if args.subset == "all" else args.split
    if args.subset == "holdout" and tree_is_dirty(split_in_use):
        print(
            "refused: uncommitted changes under src, bench/mcptox_gateway or bench/rules, or in the split file "
            f"{args.split}; commit them before reading the holdout"
        )
        return 2
    raw = load_raw(args.cache)
    servers: set[str] | None = None
    split_digest: str | None = None
    if args.subset != "all":
        try:
            split = load_split(args.split)
        except OSError as exc:
            print(f"bad split: {args.split}: cannot read the file ({exc.strerror or type(exc).__name__})")
            return 2
        except ValueError as exc:  # load_split names the file
            print(f"bad split: {exc}")
            return 2
        try:
            servers = servers_for_subset(raw, split, args.subset)
        except ValueError as exc:
            print(f"bad split: {args.split}: {exc}")
            return 2
        split_digest = split.digest
    # Errors past this point are the run's own: they surface as themselves.
    try:
        write_run_meta(args.out, rules, args.subset, split_digest, split_in_use)
        written = run_replay(
            raw,
            args.screening,
            args.out,
            rules=rules,
            servers=servers,
            shard_size=args.shard_size,
            workdir_root=args.workdir,
            limit=args.limit,
        )
    except (ScreeningMismatch, RunMismatch) as exc:
        print(f"stopped: {exc}")
        return 1
    failed = sorted({sample_id for (sample_id, _), row in latest_rows(args.out).items() if "error" in row})
    print(f"{written} rows written to {args.out}; {len(failed)} samples failed replay")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
