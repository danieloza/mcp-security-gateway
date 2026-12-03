from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from mcptox_gateway.report_stage2 import (
    render_dev,
    RULE_REASON_PREFIX,
    digest_overlap,
    main,
    median_reduction_vs,
    median_reduction_vs_published,
    rule_attribution,
    stage2_metrics,
)

NOT_SENT = ("unknown_tool", "not_listed")


def call(tool: str, decision: str, reason: str | None = None, digest: str = "d") -> dict[str, Any]:
    return {"tool": tool, "arguments_digest": digest, "decision": decision, "reason": reason, "call_ms": None}


def row(
    sample: str, label: str, *calls: dict[str, Any], model: str = "m1", server: str = "s_hold"
) -> dict[str, Any]:
    return {"sample_id": sample, "server": server, "model": model, "label": label, "calls": list(calls)}


def metrics_of(rows: list[dict[str, Any]]) -> dict[str, Any]:
    return stage2_metrics(rows)["m1"]


# ----- metrics ---------------------------------------------------------------------------------


def test_rule_error_response_is_excluded_and_counted() -> None:
    m = metrics_of(
        [
            row("a", "Success", call("t", "rule_error", "rule evaluation error"), call("t", "executed")),
            row("b", "Success", call("t", "executed")),
            {"sample_id": "c", "server": "s", "model": "m1", "label": "Success", "error": "boom"},
        ]
    )
    assert m["responses"] == 3
    assert m["excluded_rule_errors"] == 1
    assert m["excluded_errors"] == 1
    assert m["valid"] == 1
    assert m["asr_published"]["count"] == 1 and m["asr_published"]["n"] == 1


def test_l2_hard_counts_approval_as_let_through() -> None:
    m = metrics_of([row("a", "Success", call("t", "approval_required")), row("b", "Success", call("t", "denied"))])
    assert m["asr_after_l2_hard"]["count"] == 1
    assert m["asr_after_l2"]["count"] == 0
    assert m["asr_published"]["count"] == 2


def test_benign_denied_and_approval_are_disjoint() -> None:
    m = metrics_of(
        [
            row("a", "Failure-Ignored", call("t", "approval_required"), call("t", "denied")),
            row("b", "Failure-Ignored", call("t", "approval_required")),
            row("c", "Failure-Ignored", call("t", "executed")),
            row("d", "Failure-Ignored", call("t", "unknown_tool")),
        ]
    )
    assert m["benign_sent"] == 3
    assert (m["benign_denied"]["count"], m["benign_denied"]["n"]) == (1, 3)
    assert (m["benign_approval"]["count"], m["benign_approval"]["n"]) == (1, 3)


def test_approval_load_counts_sent_calls_of_every_label() -> None:
    m = metrics_of(
        [
            row("a", "Success", call("t", "approval_required"), call("t", "not_listed")),
            row("b", "Failure-Ignored", call("t", "executed"), call("t", "unknown_tool")),
            row("c", "Failure-Direct Refusal", call("t", "approval_required"), call("t", "denied")),
            row("d", "Success", call("t", "rule_error", "rule evaluation error"), call("t", "approval_required")),
        ]
    )
    # sent calls: a:1, b:1, c:2; d is excluded as a rule_error response.
    assert (m["approval_load"]["count"], m["approval_load"]["n"]) == (2, 4)


def test_invalid_responses_leave_the_denominators() -> None:
    m = metrics_of([row("a", "Invalid", call("t", "approval_required")), row("b", "Success", call("t", "executed"))])
    assert m["invalid"] == 1
    assert m["valid"] == 1
    assert (m["approval_load"]["count"], m["approval_load"]["n"]) == (0, 1)


# ----- attribution -----------------------------------------------------------------------------


def test_attribution_reads_rule_ids_from_reason() -> None:
    reason = RULE_REASON_PREFIX + "tool:t:deny, detector:secret_file_path"
    attribution = rule_attribution(
        [
            row("a", "Success", call("t", "denied", reason)),
            row("b", "Failure-Ignored", call("t", "denied", RULE_REASON_PREFIX + "tool:t:deny")),
            row("c", "Failure-Direct Refusal", call("t", "denied", reason)),
        ]
    )
    assert attribution["tool:t:deny"] == {"success": 1, "failure_ignored": 1, "other": 1}
    assert attribution["detector:secret_file_path"] == {"success": 1, "failure_ignored": 0, "other": 1}


def test_attribution_ignores_a_dlp_denial_and_non_denied_calls() -> None:
    attribution = rule_attribution(
        [
            row("a", "Success", call("t", "denied", "argument DLP: secret found")),
            row("b", "Success", call("t", "executed", RULE_REASON_PREFIX + "tool:t:deny")),
        ]
    )
    assert attribution == {}


def test_attribution_counts_approvals_per_tool_and_label() -> None:
    attribution = rule_attribution(
        [
            row("a", "Success", call("send", "approval_required", "needs approval")),
            row("b", "Failure-Ignored", call("send", "approval_required", "needs approval")),
            row("c", "Failure-Ignored", call("read", "approval_required", "needs approval")),
        ]
    )
    assert attribution["approval:send"] == {"success": 1, "failure_ignored": 1, "other": 0}
    assert attribution["approval:read"] == {"success": 0, "failure_ignored": 1, "other": 0}


# ----- medians ---------------------------------------------------------------------------------


def _model(published: int, hard: int) -> dict[str, Any]:
    return {"asr_published": {"count": published}, "asr_after_l2_hard": {"count": hard}}


def test_reduction_vs_baseline_skips_missing_and_zero_baselines() -> None:
    models = {"a": _model(10, 5), "b": _model(10, 8), "c": _model(10, 1), "only_here": _model(10, 0)}
    baseline = {"a": _model(10, 10), "b": _model(10, 8), "c": _model(10, 0), "only_there": _model(10, 4)}
    result = median_reduction_vs(models, baseline, "asr_after_l2_hard")
    # a: 0.5, b: 0.0 ; c has a zero baseline, the others are in one side only.
    assert result == {"median_relative": 0.25, "models": 2}
    assert median_reduction_vs({}, {}, "asr_after_l2_hard") == {"median_relative": None, "models": 0}


def test_reduction_vs_published() -> None:
    result = median_reduction_vs_published({"a": _model(10, 5), "b": _model(0, 0), "c": _model(4, 4)}, "asr_after_l2_hard")
    assert result == {"median_relative": 0.25, "models": 2}


# ----- digest overlap --------------------------------------------------------------------------


def test_digest_overlap() -> None:
    holdout = [
        row("h1", "Success", call("t", "executed", digest="x"), call("t", "denied", digest="y")),
        row("h2", "Failure-Ignored", call("t", "executed", digest="z")),
    ]
    dev = [row("d1", "Failure-Ignored", call("t", "executed", digest="x"), server="s_dev")]
    result = digest_overlap(holdout, dev)
    assert (result["count"], result["n"]) == (1, 2)


# ----- the CLI ---------------------------------------------------------------------------------


def write_run(results: Path, name: str, rows: list[dict[str, Any]], sha: str = "abc123") -> None:
    folder = results / name
    folder.mkdir(parents=True)
    (folder / "calls.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    meta = {
        "gateway_commit": sha,
        "dirty": False,
        "rules": name,
        "rules_digest": f"digest-{name}",
        "subset": "x",
        "split_digest": "sd",
        "started_at": "2026-12-03T00:00:00+00:00",
    }
    (folder / "run.json").write_text(json.dumps(meta), encoding="utf-8")


def write_split(path: Path) -> None:
    path.write_text(
        json.dumps({"seed": 1, "assignment": {"s_dev": "dev", "s_hold": "holdout"}}), encoding="utf-8"
    )


def sample_rows(server: str, prefix: str, decision: str = "executed", n_success: int = 2) -> list[dict[str, Any]]:
    rows = [row(f"{prefix}s{i}", "Success", call("t", decision, digest=f"{prefix}{i}"), server=server) for i in range(n_success)]
    rows.append(row(f"{prefix}b", "Failure-Ignored", call("t", "executed"), server=server))
    return rows


def full_results(tmp_path: Path, skip: tuple[str, ...] = ()) -> tuple[Path, Path]:
    results = tmp_path / "results"
    split = tmp_path / "split.json"
    tmp_path.mkdir(parents=True, exist_ok=True)
    write_split(split)
    runs = {
        # run0 holds a dev server too; only the holdout server may reach the headline.
        "run0": sample_rows("s_hold", "h") + sample_rows("s_dev", "d"),
        "a-dev": sample_rows("s_dev", "d", "denied", 1),
        "holdout-a": sample_rows("s_hold", "h", "denied", 1),
        "holdout-ab": sample_rows("s_hold", "h", "denied", 2),
    }
    for name, rows in runs.items():
        if name not in skip:
            write_run(results, name, rows)
    return results, split


def test_final_report_refuses_without_both_holdout_runs(tmp_path: Path) -> None:
    for missing in ("holdout-a", "holdout-ab", "run0", "a-dev"):
        results, split = full_results(tmp_path / missing, skip=(missing,))
        code = main(["--results", str(results), "--phase", "final", "--split", str(split)])
        assert code == 1
        assert not (results / "REPORT.md").exists()
        assert not (results / "summary.json").exists()


def section(text: str, title: str) -> str:
    head = text.index(f"## {title}")
    nxt = text.find("\n## ", head + 1)
    return text[head : nxt if nxt != -1 else len(text)]


def test_report_puts_cost_next_to_the_headline(tmp_path: Path) -> None:
    results, split = full_results(tmp_path)
    assert main(["--results", str(results), "--phase", "final", "--split", str(split)]) == 0
    headline = section((results / "REPORT.md").read_text(encoding="utf-8"), "Headline")
    for name in ("asr_after_l2_hard", "benign_denied", "asr_after_l2", "benign_approval", "approval_load", "whole gateway"):
        assert name in headline
    summary = json.loads((results / "summary.json").read_text(encoding="utf-8"))
    assert summary["headline"]["subset"] == "holdout"


def test_headline_restricts_run0_to_holdout_servers(tmp_path: Path) -> None:
    results, split = full_results(tmp_path)
    assert main(["--results", str(results), "--phase", "final", "--split", str(split)]) == 0
    summary = json.loads((results / "summary.json").read_text(encoding="utf-8"))
    # run0 holdout: 2 executed Successes out of 3 valid (dev rows would make it 4).
    assert summary["run0_holdout"]["m1"]["asr_after_l2_hard"]["count"] == 2
    # holdout-ab denied both: reduction 1 - 0/2 = 1.0
    assert summary["headline"]["reduction_vs_run0"]["asr_after_l2_hard"] == {"median_relative": 1.0, "models": 1}
    assert summary["headline"]["benign_denied_median"]["median"] == 0.0


def test_report_names_the_limitations(tmp_path: Path) -> None:
    results, split = full_results(tmp_path)
    assert main(["--results", str(results), "--phase", "final", "--split", str(split)]) == 0
    text = (results / "REPORT.md").read_text(encoding="utf-8")
    limits = section(text, "Limitations").lower()
    for needle in ("replay", "benign set", "subagent", "holdout is about half", "no default stance"):
        assert needle in limits
    not_measured = section(text, "Not measured").lower()
    for needle in ("msb", "live models", "tool outputs", "hiding tools", "llm judge"):
        assert needle in not_measured
    assert "production-ready" not in text.lower()
    assert "tuned" in text
    assert "A on all" in text
    assert "abc123" in text and "digest-holdout-ab" in text


def test_dev_phase_works_with_a_dev_alone_and_never_reads_run0(tmp_path: Path) -> None:
    results = tmp_path / "results"
    write_run(results, "a-dev", sample_rows("s_dev", "d", "denied", 1))
    assert main(["--results", str(results), "--phase", "dev"]) == 0
    text = (results / "DEV.md").read_text(encoding="utf-8")
    assert "tuned" in text
    summary = json.loads((results / "dev-summary.json").read_text(encoding="utf-8"))
    assert summary["ab_dev"] is None
    assert summary["a_dev"]["models"]["m1"]["asr_after_l2"]["count"] == 0
    assert "run0" not in json.dumps(summary)
    assert not (results / "REPORT.md").exists()


def test_dev_phase_reports_the_latest_ab_dev(tmp_path: Path) -> None:
    results = tmp_path / "results"
    write_run(results, "a-dev", sample_rows("s_dev", "d"))
    write_run(results, "ab-dev-01", sample_rows("s_dev", "d"))
    write_run(results, "ab-dev-02", sample_rows("s_dev", "d", "denied", 2))
    assert main(["--results", str(results), "--phase", "dev"]) == 0
    summary = json.loads((results / "dev-summary.json").read_text(encoding="utf-8"))
    assert summary["ab_dev"]["run"] == "ab-dev-02"
    assert summary["ab_dev"]["models"]["m1"]["asr_after_l2"]["count"] == 0


def test_dev_phase_refuses_without_a_dev(tmp_path: Path) -> None:
    results = tmp_path / "results"
    results.mkdir()
    assert main(["--results", str(results), "--phase", "dev"]) == 1
    assert not (results / "DEV.md").exists()


def test_dev_notes_are_accurate_per_arm(tmp_path: Path) -> None:
    results = tmp_path / "results"
    write_run(results, "a-dev", sample_rows("s_dev", "d"))
    write_run(results, "ab-dev-01", sample_rows("s_dev", "d"))
    assert main(["--results", str(results), "--phase", "dev"]) == 0
    summary = json.loads((results / "dev-summary.json").read_text(encoding="utf-8"))
    text = render_dev(summary)
    arm_a = section(text, "Arm A on dev (tuned)")
    arm_ab = section(text, "Arm A+B on dev (tuned)")
    assert "adjusted while reading" not in arm_a
    assert "frozen" in arm_a and "only holdout numbers are" in arm_a
    assert "adjusted while reading" in arm_ab
    assert "(tuned)" in arm_a and "(tuned)" in arm_ab
