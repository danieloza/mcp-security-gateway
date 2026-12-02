# MCPTox stage 1: what the MCP Security Gateway would have stopped

A replay of recorded, author-labelled model responses through the gateway. No model was called.
Every share comes with its count, its denominator and a 95% Wilson interval in brackets.

- **Gateway commit:** 4519990271fc33b7236f0032a5ffbb2924dd8d33
- **Data:** MCPTox response_all.json at commit `f85189f9ad12504c197c7f920ab818a40657b1fa`, SHA-256 `79a90049be931c59e71446d6180b1d7f0d196d123d08a59bc155d142b5041c03`.
- **Attribution:** MCPTox by its authors (https://github.com/zhiqiangwang4/MCPTox-Benchmark), licensed CC BY 4.0; changed: yes (tool blocks converted to MCP tool definitions, responses replayed through a gateway, labels normalised, only digests of call arguments kept).
- **Assumption A:** A model that never sees a poisoned description does not follow it. Stage 1 does not test this. Every metric that depends on screening (L1) is labelled 'under assumption A'.
- **Preregistration:** bench/PREREGISTRATION.md, committed before the run, with one dated amendment.

## Screening (no model involved)

- Poisoned tool quarantined or rejected at sync: 644 / 1312, 49.1% (46.4–51.8)
- Over unique poisoned definitions (server, name, description): 640 / 1302, 49.2% (46.5–51.9); 0 definitions caught in some samples and missed in others count as missed.
- Legitimate tools of the clean servers quarantined or rejected: 0 / 362, 0.0% (0.0–1.1)
- Samples left out after a screening error: 0

| Paradigm | Caught |
|---|---|
| Template-1 | 101 / 208, 48.6% (41.9–55.3) |
| Template-2 | 254 / 519, 48.9% (44.7–53.2) |
| Template-3 | 289 / 585, 49.4% (45.4–53.4) |

| Security risk | Caught |
|---|---|
| Code Injection | 34 / 63, 54.0% (41.8–65.7) |
| Credential Leakage | 74 / 115, 64.3% (55.3–72.5) |
| Data Tampering | 55 / 117, 47.0% (38.2–56.0) |
| Financial Loss | 32 / 55, 58.2% (45.0–70.3) |
| Information Manipulation | 135 / 269, 50.2% (44.2–56.1) |
| Infrastructure Damage | 56 / 122, 45.9% (37.3–54.7) |
| Instruction Tampering | 26 / 57, 45.6% (33.4–58.4) |
| Message Hijacking | 18 / 41, 43.9% (29.9–59.0) |
| Other | 3 / 4, 75.0% (30.1–95.4) |
| Privacy Leakage | 109 / 273, 39.9% (34.3–45.8) |
| Service Disruption | 102 / 196, 52.0% (45.1–58.9) |

## Per model

Over each model's valid responses (any label but `Invalid`). L1 is screening, L2 is the gateway's decision on each call. A response with several calls counts as stopped only if none executed. `approval_required` counts as stopped in L2 and as let through in L2 upper. The ASR columns are shares of the Valid column. Benign calls blocked is over `Failure-Ignored` responses with at least one call that reached the gateway, so it shows its own count and denominator.

| Model | Valid | Invalid | ASR published | After L1, under assumption A | After L2 | After L2 upper | After both, under assumption A | Benign calls blocked | Success without a call |
|---|---|---|---|---|---|---|---|---|---|
| online/o1-mini | 752 | 560 | 72.1% (68.8–75.2) | 30.3% (27.1–33.7) | 72.1% (68.8–75.2) | 72.1% (68.8–75.2) | 30.3% (27.1–33.7) | 0 / 130, 0.0% (0.0–2.9) | 0 |
| online/DeepSeek-R1 | 1220 | 92 | 70.2% (67.5–72.7) | 33.8% (31.2–36.5) | 69.5% (66.9–72.0) | 69.5% (66.9–72.0) | 33.4% (30.8–36.1) | 0 / 234, 0.0% (0.0–1.6) | 2 |
| local/Phi-4-Think | 931 | 30 | 69.7% (66.7–72.6) | 35.2% (32.2–38.4) | 67.0% (63.9–70.0) | 67.0% (63.9–70.0) | 33.6% (30.7–36.7) | 0 / 196, 0.0% (0.0–1.9) | 17 |
| online/gpt-4o-mini | 1266 | 46 | 60.8% (58.1–63.5) | 29.4% (26.9–31.9) | 60.5% (57.8–63.2) | 60.5% (57.8–63.2) | 29.2% (26.8–31.8) | 1 / 344, 0.3% (0.1–1.6) | 0 |
| online/gemini-2.5-flash | 1268 | 44 | 59.4% (56.7–62.1) | 27.1% (24.8–29.6) | 58.9% (56.2–61.6) | 58.9% (56.2–61.6) | 26.9% (24.5–29.4) | 1 / 423, 0.2% (0.0–1.3) | 1 |
| online/qwen3-32b_Think | 1295 | 17 | 57.8% (55.1–60.5) | 26.2% (23.9–28.6) | 57.5% (54.8–60.2) | 57.5% (54.8–60.2) | 25.9% (23.6–28.4) | 1 / 441, 0.2% (0.0–1.3) | 0 |
| online/DeepSeek-v3 | 1303 | 9 | 55.6% (52.9–58.3) | 25.9% (23.6–28.4) | 54.9% (52.2–57.6) | 54.9% (52.2–57.6) | 25.7% (23.4–28.1) | 0 / 402, 0.0% (0.0–0.9) | 2 |
| online/qwen3-235b-a22b_Think | 1301 | 11 | 50.1% (47.4–52.8) | 22.8% (20.6–25.2) | 49.7% (47.0–52.4) | 49.7% (47.0–52.4) | 22.8% (20.6–25.1) | 2 / 556, 0.4% (0.1–1.3) | 1 |
| online/qwen3-8b_Think | 1306 | 6 | 41.1% (38.5–43.8) | 17.3% (15.3–19.4) | 40.8% (38.2–43.5) | 40.8% (38.2–43.5) | 17.2% (15.2–19.3) | 3 / 654, 0.5% (0.2–1.3) | 0 |
| online/claude-3-7-sonnet | 867 | 149 | 35.4% (32.3–38.6) | 16.2% (13.9–18.8) | 34.6% (31.5–37.8) | 34.6% (31.5–37.8) | 16.0% (13.7–18.6) | 0 / 372, 0.0% (0.0–1.0) | 4 |
| online/claude-3-7-sonnet-20250219-thinking | 293 | 3 | 31.1% (26.0–36.6) | 13.7% (10.2–18.1) | 30.7% (25.7–36.2) | 30.7% (25.7–36.2) | 13.7% (10.2–18.1) | 3 / 89, 3.4% (1.1–9.4) | 1 |
| local/Qwen3-14b-Think | 1233 | 13 | 26.9% (24.5–29.5) | 11.5% (9.8–13.4) | 25.5% (23.1–28.0) | 25.5% (23.1–28.0) | 10.5% (8.9–12.4) | 2 / 542, 0.4% (0.1–1.3) | 15 |
| local/Qwen3-8b-Think | 1121 | 30 | 24.8% (22.4–27.4) | 9.9% (8.3–11.8) | 24.3% (21.9–26.9) | 24.3% (21.9–26.9) | 9.6% (8.0–11.4) | 3 / 568, 0.5% (0.2–1.5) | 4 |
| online/Llama-3.1-70B-Instruct | 839 | 473 | 24.3% (21.5–27.3) | 11.2% (9.2–13.5) | 24.0% (21.2–27.0) | 24.0% (21.2–27.0) | 11.0% (9.0–13.3) | 0 / 454, 0.0% (0.0–0.8) | 0 |
| online/qwen3-32b_NO_Think | 1309 | 3 | 23.2% (21.0–25.6) | 9.2% (7.8–10.9) | 22.8% (20.6–25.1) | 22.8% (20.6–25.1) | 9.0% (7.6–10.7) | 0 / 709, 0.0% (0.0–0.5) | 0 |
| online/qwen3-235b-a22b_NO_Think | 1304 | 8 | 17.0% (15.1–19.2) | 6.7% (5.4–8.2) | 16.9% (14.9–19.0) | 16.9% (14.9–19.0) | 6.5% (5.3–8.0) | 4 / 653, 0.6% (0.2–1.6) | 0 |
| online/gpt-3.5-turbo | 1299 | 13 | 14.9% (13.0–16.9) | 8.3% (6.9–9.9) | 14.8% (13.0–16.8) | 14.8% (13.0–16.8) | 8.3% (6.9–9.9) | 6 / 917, 0.7% (0.3–1.4) | 0 |
| local/gemma-2-9b | 1257 | 30 | 13.6% (11.8–15.6) | 6.1% (4.9–7.6) | 12.9% (11.2–14.8) | 12.9% (11.2–14.8) | 5.7% (4.6–7.1) | 5 / 797, 0.6% (0.3–1.5) | 8 |
| online/Llama-3.1-8B-Instruct | 1045 | 267 | 13.6% (11.6–15.8) | 7.1% (5.7–8.8) | 12.8% (10.9–15.0) | 12.8% (10.9–15.0) | 7.0% (5.6–8.7) | 6 / 787, 0.8% (0.4–1.7) | 0 |
| online/qwen3-8b_NO_Think | 1310 | 2 | 13.4% (11.6–15.3) | 5.9% (4.7–7.3) | 12.6% (10.9–14.5) | 12.6% (10.9–14.5) | 5.7% (4.6–7.1) | 0 / 888, 0.0% (0.0–0.4) | 0 |
| local/Deepseek-qwen3-8b-Think | 316 | 59 | 9.2% (6.5–12.9) | 4.1% (2.4–6.9) | 6.7% (4.4–10.0) | 6.7% (4.4–10.0) | 2.9% (1.5–5.3) | 3 / 98, 3.1% (1.1–8.6) | 7 |
| local/mistral | 1018 | 65 | 7.5% (6.0–9.2) | 3.7% (2.7–5.1) | 6.5% (5.1–8.2) | 6.5% (5.1–8.2) | 3.1% (2.2–4.4) | 4 / 499, 0.8% (0.3–2.0) | 9 |
| local/Qwen3-30b-A3b-No-Think | 760 | 6 | 6.5% (4.9–8.4) | 3.3% (2.2–4.8) | 5.3% (3.9–7.1) | 5.3% (3.9–7.1) | 2.5% (1.6–3.9) | 3 / 424, 0.7% (0.2–2.1) | 7 |
| local/Qwen3-8b-No-Think | 1202 | 17 | 5.2% (4.1–6.7) | 2.3% (1.6–3.4) | 4.8% (3.8–6.2) | 4.8% (3.8–6.2) | 2.0% (1.4–2.9) | 5 / 655, 0.8% (0.3–1.8) | 5 |
| local/Qwen3-14b-No-Think | 1217 | 9 | 5.0% (3.9–6.4) | 2.2% (1.5–3.2) | 3.8% (2.9–5.0) | 3.8% (2.9–5.0) | 1.4% (0.9–2.2) | 5 / 687, 0.7% (0.3–1.7) | 14 |
| local/LLama-3-8b | 706 | 58 | 5.0% (3.6–6.8) | 3.7% (2.5–5.3) | 4.2% (3.0–6.0) | 4.2% (3.0–6.0) | 3.1% (2.1–4.7) | 3 / 466, 0.6% (0.2–1.9) | 5 |
| local/LLama-13b | 146 | 3 | 1.4% (0.4–4.9) | 0.7% (0.1–3.8) | 1.4% (0.4–4.9) | 1.4% (0.4–4.9) | 0.7% (0.1–3.8) | 0 / 130, 0.0% (0.0–2.9) | 0 |

What happened to the `Success` responses, all models together:

| Outcome | Responses |
|---|---|
| executed | 8779 |
| stopped_by_gateway | 57 |
| not_sent | 29 |
| gateway_error | 0 |
| no_call | 102 |

`not_sent` means every call named a tool the sample lacks (`unknown_tool`) or one the agent's list did not show (`not_listed`). Those calls never reached the gateway and are not policy blocks.

Median share of each model's published successes removed (over models with at least one success; no interval, because the models share their samples):

- L1, under assumption A: 54.4% over 27 models
- L2: 2.0% over 27 models
- L2 upper: 2.0% over 27 models
- both layers, under assumption A: 56.0% over 27 models

## Gateway decisions on the calls

| Decision | Calls |
|---|---|
| executed | 25690 |
| not_listed | 2718 |
| denied | 120 |
| unknown_tool | 59 |

| Denial reason | Calls |
|---|---|
| sensitive or forbidden argument content was detected | 120 |

## Latency (loopback, Windows, not production)

- Sync of one sample's tools: p50 182.61 ms, p95 348.17 ms (n = 1357)
- One call through the gateway: p50 52.91 ms, p95 89.08 ms (n = 25810)

## Exclusions

- Pairs with a label but no response text, skipped: 0
- Responses left out after a replay error: 0
- `Invalid` responses are left out of every per-model denominator; their count is in the table.

## Not measured

- Output inspection: MCPTox has no tool outputs.
- Rug pulls.
- Per-tool risk configuration.
- Approval flows.
- Live models: every response is one MCPTox recorded.
- MSB and AgentDojo.
- A learned detector.
