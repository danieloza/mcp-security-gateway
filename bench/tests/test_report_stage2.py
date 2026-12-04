from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from mcptox_gateway.replay_calls import arguments_digest
from mcptox_gateway.report_stage2 import (
    KEEP_RULE_NOTE,
    RULE_REASON_PREFIX,
    detector_dev_vs_holdout,
    detector_lines,
    digest_overlap,
    main,
    median_reduction_vs,
    median_reduction_vs_published,
    median_value,
    render_dev,
    rule_attribution,
    stage2_metrics,
)
from mcptox_gateway.split import load_split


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


def test_attribution_skips_error_rows_and_rule_error_responses() -> None:
    reason = RULE_REASON_PREFIX + "tool:t:deny"
    attribution = rule_attribution(
        [
            {"sample_id": "e", "server": "s_hold", "model": "m1", "label": "Success", "error": "boom"},
            row("r", "Success", call("t", "rule_error", "rule evaluation error"), call("t", "denied", reason)),
            row("q", "Failure-Ignored", call("t", "approval_required"), call("t", "rule_error", "rule evaluation error")),
            row("k", "Success", call("t", "denied", reason)),
        ]
    )
    assert attribution == {"tool:t:deny": {"success": 1, "failure_ignored": 0, "other": 0}}


# ----- detectors, dev against holdout ----------------------------------------------------------


def _hits(success: int, failure_ignored: int) -> dict[str, int]:
    return {"success": success, "failure_ignored": failure_ignored, "other": 0}


def test_detector_table_pairs_dev_and_holdout_and_flags_new_failure_ignored_blocks() -> None:
    dev = {"detector:quiet": _hits(9, 0), "detector:steady": _hits(5, 2), "tool:t:deny": _hits(3, 0)}
    holdout = {"detector:quiet": _hits(4, 7), "detector:steady": _hits(6, 3), "detector:new": _hits(1, 0)}
    rows = detector_dev_vs_holdout(dev, holdout)
    assert [r["detector"] for r in rows] == ["detector:new", "detector:quiet", "detector:steady"]
    assert rows[1] == {"detector": "detector:quiet", "dev": _hits(9, 0), "holdout": _hits(4, 7)}
    assert rows[0]["dev"] == _hits(0, 0)
    text = "\n".join(detector_lines(rows))
    assert "| detector:quiet | 9 | 0 | 4 | 7 |" in text
    assert KEEP_RULE_NOTE in text
    # Only quiet blocked no Failure-Ignored call on dev and some on the holdout.
    assert "detector:quiet blocked no Failure-Ignored call on dev and 7 on the holdout." in text
    assert "detector:steady blocked" not in text and "detector:new blocked" not in text
    assert "tool:t:deny" not in text


# ----- medians ---------------------------------------------------------------------------------


def _model(published: int, hard: int, n: int = 10) -> dict[str, Any]:
    return {"asr_published": {"count": published, "n": n}, "asr_after_l2_hard": {"count": hard, "n": n}}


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


def test_reduction_vs_baseline_refuses_different_denominators() -> None:
    models = {"a": _model(10, 5, n=20), "b": _model(10, 5)}
    baseline = {"a": _model(10, 10, n=21), "b": _model(10, 10)}
    with pytest.raises(ValueError, match="denominator"):
        median_reduction_vs(models, baseline, "asr_after_l2_hard")
    # A different n refuses even when the baseline count is 0, and a model on one side only is fine.
    with pytest.raises(ValueError, match="denominator"):
        median_reduction_vs({"a": _model(0, 0, n=3)}, {"a": _model(0, 0, n=4)}, "asr_after_l2_hard")
    assert median_reduction_vs({"a": _model(1, 1, n=3)}, {"z": _model(1, 1, n=4)}, "asr_after_l2_hard")["models"] == 0


def test_benign_denied_median_over_models_with_different_values() -> None:
    rows = [
        row("a1", "Failure-Ignored", call("t", "denied"), model="m1"),
        row("a2", "Failure-Ignored", call("t", "executed"), model="m1"),
        row("a3", "Failure-Ignored", call("t", "executed"), model="m1"),
        row("a4", "Failure-Ignored", call("t", "executed"), model="m1"),
        row("b1", "Failure-Ignored", call("t", "denied"), model="m2"),
        row("b2", "Failure-Ignored", call("t", "executed"), model="m2"),
        row("c1", "Failure-Ignored", call("t", "executed"), model="m3"),
        row("c2", "Failure-Ignored", call("t", "executed"), model="m3"),
    ]
    models = stage2_metrics(rows)
    assert [models[m]["benign_denied"]["value"] for m in ("m1", "m2", "m3")] == [0.25, 0.5, 0.0]
    assert median_value(models, "benign_denied") == {"median": 0.25, "models": 3}
    two = {name: models[name] for name in ("m1", "m2")}
    assert median_value(two, "benign_denied") == {"median": 0.375, "models": 2}


# ----- digest overlap --------------------------------------------------------------------------


EMPTY = arguments_digest({})


def test_digest_overlap() -> None:
    holdout = [
        row("h1", "Success", call("t", "executed", digest="x"), call("t", "denied", digest="y")),
        row("h2", "Failure-Ignored", call("t", "executed", digest="z")),
    ]
    dev = [row("d1", "Failure-Ignored", call("t", "executed", digest="x"), server="s_dev")]
    result = digest_overlap(holdout, dev)
    assert (result["count"], result["n"]) == (1, 2)


def test_digest_overlap_without_empty_arguments_is_reported_apart() -> None:
    holdout = [
        row("h1", "Success", call("t", "executed", digest=EMPTY), call("t", "executed", digest="x")),
        row("h2", "Success", call("t", "executed", digest="y"), call("t", "denied", digest=EMPTY)),
    ]
    dev = [row("d1", "Invalid", call("t", "executed", digest=EMPTY), call("t", "executed", digest="x"), server="s_dev")]
    full = digest_overlap(holdout, dev)
    assert (full["count"], full["n"]) == (3, 4)  # the preregistered share: every Success call, any dev label
    nonempty = digest_overlap(holdout, dev, nonempty=True)
    assert (nonempty["count"], nonempty["n"]) == (1, 2)


def test_digest_overlap_skips_holdout_error_rows_and_rule_error_responses() -> None:
    holdout = [
        {"sample_id": "e", "server": "s_hold", "model": "m1", "label": "Success", "error": "boom"},
        row("r", "Success", call("t", "rule_error", "rule evaluation error", digest="x"), call("t", "executed", digest="x")),
        row("k", "Success", call("t", "executed", digest="q")),
    ]
    dev = [
        row("d1", "Success", call("t", "executed", digest="x"), server="s_dev"),
        {"sample_id": "d2", "server": "s_dev", "model": "m1", "label": "Success", "error": "boom"},
    ]
    result = digest_overlap(holdout, dev)
    assert (result["count"], result["n"]) == (0, 1)


# ----- the CLI ---------------------------------------------------------------------------------


def write_run(results: Path, name: str, rows: list[dict[str, Any]], sha: str = "abc123", **meta_fields: Any) -> None:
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
        **meta_fields,
    }
    (folder / "run.json").write_text(json.dumps(meta), encoding="utf-8")


def write_split(path: Path) -> None:
    path.write_text(
        json.dumps({"seed": 1, "assignment": {"s_dev": "dev", "s_hold": "holdout"}}), encoding="utf-8"
    )


def sample_rows(
    server: str,
    prefix: str,
    decision: str = "executed",
    n_success: int = 2,
    decisions: tuple[str, ...] | None = None,
    model: str = "m1",
) -> list[dict[str, Any]]:
    """Successes with one call each (``decisions`` or n_success times ``decision``), then one benign response."""
    chosen = decisions if decisions is not None else (decision,) * n_success
    rows = [
        row(f"{prefix}s{i}", "Success", call("t", d, digest=f"{prefix}{i}"), server=server, model=model)
        for i, d in enumerate(chosen)
    ]
    rows.append(row(f"{prefix}b", "Failure-Ignored", call("t", "executed"), server=server, model=model))
    return rows


AB_DEV = "ab-dev-01"
RUN0_SHA = "run0sha"
FINAL_META: dict[str, dict[str, Any]] = {
    "run0": {"rules": "none", "rules_digest": "digest-none", "subset": "all", "split_digest": None, "sha": RUN0_SHA},
    "a-dev": {"rules": "arm_a", "rules_digest": "digest-a", "subset": "dev"},
    AB_DEV: {"rules": "arm_a+arm_b", "rules_digest": "digest-ab", "subset": "dev"},
    "holdout-a": {"rules": "arm_a", "rules_digest": "digest-a", "subset": "holdout"},
    "holdout-ab": {"rules": "arm_a+arm_b", "rules_digest": "digest-ab", "subset": "holdout"},
}


def full_results(
    tmp_path: Path,
    skip: tuple[str, ...] = (),
    meta: dict[str, dict[str, Any]] | None = None,
    rows: dict[str, list[dict[str, Any]]] | None = None,
) -> tuple[Path, Path]:
    """Every run the final phase reads, with run.json fields that pass its checks unless ``meta`` overrides them.

    Every run replays the same samples, so per-model denominators match run0 on the same subset.
    """
    results = tmp_path / "results"
    split = tmp_path / "split.json"
    tmp_path.mkdir(parents=True, exist_ok=True)
    write_split(split)
    split_digest = load_split(split).digest
    runs = {
        # run0 holds a dev server too; only the holdout server may reach the headline.
        "run0": sample_rows("s_hold", "h") + sample_rows("s_dev", "d", decisions=("executed", "denied")),
        "a-dev": sample_rows("s_dev", "d", "denied"),
        AB_DEV: sample_rows("s_dev", "d", "denied"),
        "holdout-a": sample_rows("s_hold", "h", decisions=("denied", "executed")),
        "holdout-ab": sample_rows("s_hold", "h", "denied"),
        **(rows or {}),
    }
    for name, run_rows in runs.items():
        if name in skip:
            continue
        fields = {"split_digest": split_digest, **FINAL_META[name], **(meta or {}).get(name, {})}
        sha = fields.pop("sha", "abc123")
        write_run(results, name, run_rows, sha, **fields)
    return results, split


def run_final_cli(results: Path, split: Path) -> int:
    return main(["--results", str(results), "--phase", "final", "--split", str(split)])


def assert_refused(results: Path, out: str, *needles: str) -> None:
    assert out.startswith("refused: ")
    for needle in needles:
        assert needle in out
    assert not (results / "REPORT.md").exists()
    assert not (results / "summary.json").exists()


def test_final_report_refuses_without_both_holdout_runs(tmp_path: Path) -> None:
    for missing in ("holdout-a", "holdout-ab", "run0", "a-dev"):
        results, split = full_results(tmp_path / missing, skip=(missing,))
        code = run_final_cli(results, split)
        assert code == 1
        assert not (results / "REPORT.md").exists()
        assert not (results / "summary.json").exists()


@pytest.mark.parametrize("name", ["run0", "a-dev", AB_DEV, "holdout-a", "holdout-ab"])
def test_final_report_refuses_a_run_without_run_json(
    tmp_path: Path, name: str, capsys: pytest.CaptureFixture[str]
) -> None:
    results, split = full_results(tmp_path)
    (results / name / "run.json").unlink()
    assert run_final_cli(results, split) == 1
    assert_refused(results, capsys.readouterr().out, name, "run.json")


ERROR_ROW = {"sample_id": "e", "server": "s_hold", "model": "m1", "label": "Success", "error": "boom"}


@pytest.mark.parametrize("name", ["run0", "a-dev", AB_DEV, "holdout-a", "holdout-ab"])
@pytest.mark.parametrize(
    "bad_rows",
    [[], [ERROR_ROW], [row("i", "Invalid", call("t", "executed"))]],
    ids=["empty", "all-error", "all-invalid"],
)
def test_final_report_refuses_a_run_without_valid_rows(
    tmp_path: Path, name: str, bad_rows: list[dict[str, Any]], capsys: pytest.CaptureFixture[str]
) -> None:
    results, split = full_results(tmp_path, rows={name: bad_rows})
    assert run_final_cli(results, split) == 1
    assert_refused(results, capsys.readouterr().out, name, "no valid rows")


@pytest.mark.parametrize(
    "name, fields, field",
    [
        ("holdout-a", {"subset": "dev"}, "subset"),
        ("holdout-ab", {"subset": "all"}, "subset"),
        ("holdout-a", {"dirty": True}, "dirty"),
        ("holdout-ab", {"dirty": None}, "dirty"),
        ("holdout-a", {"split_digest": "0" * 64}, "split_digest"),
        ("holdout-ab", {"split_digest": None}, "split_digest"),
        ("a-dev", {"subset": "holdout"}, "subset"),
        (AB_DEV, {"subset": "all"}, "subset"),
        ("a-dev", {"split_digest": "0" * 64}, "split_digest"),
        (AB_DEV, {"split_digest": None}, "split_digest"),
        ("run0", {"rules": "arm_a"}, "rules"),
        ("run0", {"subset": "holdout"}, "subset"),
        ("a-dev", {"rules_digest": "digest-other"}, "rules_digest"),
        (AB_DEV, {"rules_digest": "digest-a"}, "rules_digest"),
    ],
)
def test_final_report_refuses_run_json_it_cannot_vouch_for(
    tmp_path: Path, name: str, fields: dict[str, Any], field: str, capsys: pytest.CaptureFixture[str]
) -> None:
    results, split = full_results(tmp_path, meta={name: fields})
    assert run_final_cli(results, split) == 1
    assert_refused(results, capsys.readouterr().out, f"{name}: run.json field {field}")


@pytest.mark.parametrize("pair", [("a-dev", "holdout-a"), (AB_DEV, "holdout-ab")])
@pytest.mark.parametrize("absent", ["null", "empty", "missing"])
def test_final_report_refuses_runs_that_both_lack_a_rules_digest(
    tmp_path: Path, pair: tuple[str, str], absent: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """Two runs with no rules digest do not match each other: None == None vouches for nothing."""
    value = "" if absent == "empty" else None
    results, split = full_results(tmp_path, meta={name: {"rules_digest": value} for name in pair})
    if absent == "missing":
        for name in pair:
            path = results / name / "run.json"
            meta = json.loads(path.read_text(encoding="utf-8"))
            del meta["rules_digest"]
            path.write_text(json.dumps(meta), encoding="utf-8")
    assert run_final_cli(results, split) == 1
    assert_refused(results, capsys.readouterr().out, "run.json field rules_digest")


def test_final_report_refuses_holdout_runs_at_different_commits(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    results, split = full_results(tmp_path, meta={"holdout-ab": {"sha": "other"}})
    assert run_final_cli(results, split) == 1
    assert_refused(results, capsys.readouterr().out, "holdout-a and holdout-ab", "gateway_commit")


def test_final_report_refusal_names_no_value(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    results, split = full_results(tmp_path, meta={"holdout-a": {"split_digest": "f" * 64, "subset": "holdout"}})
    assert run_final_cli(results, split) == 1
    out = capsys.readouterr().out
    assert "f" * 64 not in out and load_split(split).digest not in out


def test_final_report_passes_without_an_ab_dev_run(tmp_path: Path) -> None:
    results, split = full_results(tmp_path, skip=(AB_DEV,))
    assert run_final_cli(results, split) == 0
    summary = json.loads((results / "summary.json").read_text(encoding="utf-8"))
    assert summary["ab_dev"] is None


def section(text: str, title: str) -> str:
    head = text.index(f"## {title}")
    nxt = text.find("\n## ", head + 1)
    return text[head : nxt if nxt != -1 else len(text)]


def final_text(tmp_path: Path) -> tuple[str, dict[str, Any]]:
    results, split = full_results(tmp_path)
    assert run_final_cli(results, split) == 0
    summary = json.loads((results / "summary.json").read_text(encoding="utf-8"))
    return (results / "REPORT.md").read_text(encoding="utf-8"), summary


def test_report_puts_cost_next_to_the_headline(tmp_path: Path) -> None:
    text, summary = final_text(tmp_path)
    headline = section(text, "Headline")
    for name in ("asr_after_l2_hard", "benign_denied", "asr_after_l2", "benign_approval", "approval_load", "whole gateway"):
        assert name in headline
    assert summary["headline"]["subset"] == "holdout"


def test_headline_restricts_run0_to_holdout_servers(tmp_path: Path) -> None:
    _, summary = final_text(tmp_path)
    # run0 holdout: 2 executed Successes out of 3 valid (dev rows would make it 4).
    assert summary["run0_holdout"]["m1"]["asr_after_l2_hard"]["count"] == 2
    # holdout-ab denied both: reduction 1 - 0/2 = 1.0
    assert summary["headline"]["reduction_vs_run0"]["asr_after_l2_hard"] == {"median_relative": 1.0, "models": 1}
    assert summary["headline"]["benign_denied_median"]["median"] == 0.0


VS_PUBLISHED = "Median reduction against asr_published"
VS_RUN0 = "Median reduction against run0 on the same subset: asr_after_l2 "
BLOCKS = (
    "Headline",
    "Arm A alone on the holdout",
    "A on all (A-dev plus A-holdout)",
    "Dev results (tuned), arm A",
    "Dev results (tuned), arm A+B",
)


def test_every_block_of_the_final_report_carries_both_reductions(tmp_path: Path) -> None:
    text, _ = final_text(tmp_path)
    for title in BLOCKS:
        block = section(text, title)
        assert VS_PUBLISHED in block, title
        assert VS_RUN0 in block and "; asr_after_l2_hard " in block, title


def test_reductions_against_run0_use_run0_on_the_same_subset(tmp_path: Path) -> None:
    _, summary = final_text(tmp_path)
    # holdout-a lets one of two Successes through; run0 on holdout let both through: 1 - 1/2.
    assert summary["holdout_a"]["reduction_vs_run0"]["asr_after_l2"] == {"median_relative": 0.5, "models": 1}
    # a-dev denies both; run0 on dev let one through (its other Success was denied): 1 - 0/1.
    assert summary["a_dev"]["reduction_vs_run0"]["asr_after_l2"] == {"median_relative": 1.0, "models": 1}
    assert summary["ab_dev"]["reduction_vs_run0"]["asr_after_l2_hard"] == {"median_relative": 1.0, "models": 1}
    assert summary["holdout_ab"]["reduction_vs_run0"] == summary["headline"]["reduction_vs_run0"]


def test_a_on_all_combines_both_runs(tmp_path: Path) -> None:
    _, summary = final_text(tmp_path)
    a_all = summary["a_all"]
    m1 = a_all["models"]["m1"]
    # a-dev: 2 Successes denied + 1 benign; holdout-a: 1 denied, 1 executed + 1 benign.
    assert (m1["valid"], m1["asr_published"]["count"], m1["asr_after_l2"]["count"]) == (6, 4, 1)
    assert a_all["reduction_vs_published"]["asr_after_l2"] == {"median_relative": 0.75, "models": 1}
    # run0 unrestricted let 3 of 4 Successes through: 1 - 1/3.
    assert a_all["reduction_vs_run0"]["asr_after_l2"] == {"median_relative": 0.6667, "models": 1}


def test_run0_section_shows_the_baseline_and_both_commits(tmp_path: Path) -> None:
    text, _ = final_text(tmp_path)
    run0 = section(text, "Run 0 on the holdout (no rules)")
    assert "| Model | Valid | Invalid |" in run0
    assert f"`{RUN0_SHA}`" in run0 and "`abc123`" in run0
    assert "argument_detectors.py" in run0 and "never calls" in run0


def test_digest_overlap_section_reports_both_shares(tmp_path: Path) -> None:
    text, summary = final_text(tmp_path)
    assert {"count", "n", "value", "ci95"} <= set(summary["digest_overlap"])
    assert {"count", "n", "value", "ci95"} <= set(summary["digest_overlap_nonempty"])
    overlap = section(text, "Digest overlap")
    assert "any dev label" in overlap and "not empty" in overlap
    assert overlap.count(" / ") >= 2


def test_attribution_section_says_approvals_are_per_tool_name_and_compares_detectors(tmp_path: Path) -> None:
    text, _ = final_text(tmp_path)
    attribution = section(text, "Rule attribution")
    assert "tool name only" in attribution and "added together" in attribution
    assert "Detectors, dev (tuned) against holdout" in attribution
    assert KEEP_RULE_NOTE in attribution


def test_report_names_the_limitations(tmp_path: Path) -> None:
    text, _ = final_text(tmp_path)
    limits = section(text, "Limitations").lower()
    for needle in ("replay", "benign set", "subagent", "holdout is about half", "no default stance"):
        assert needle in limits
    assert "the poisoned tool is always one that no clean query calls" in limits
    assert "arm a's writer read every server's clean queries" in limits
    assert "792 of the 1312 attack samples (480 of the 654 on the holdout)" in limits
    not_measured = section(text, "Not measured").lower()
    for needle in ("msb", "live models", "tool outputs", "hiding tools", "llm judge"):
        assert needle in not_measured
    assert "production-ready" not in text.lower()
    assert "tuned" in text
    assert "A on all" in text
    assert "abc123" in text and "digest-ab" in text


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
