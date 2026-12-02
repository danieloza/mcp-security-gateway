"""The model responses MCPTox recorded, with the authors' labels.

- Local runs live in ``datas[0].response`` and ``datas[0].label``.
- Online runs live in ``datas[0].online_result``, as lists of dicts:
  ``backend_model_responses`` and ``labeled_model_results``.

The same model name in both sources is two runs, so models are named
``local/<name>`` and ``online/<name>``.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any, Literal

Label = Literal["Success", "Failure-Ignored", "Failure-Direct-Execution", "Failure-Refused", "Invalid"]
LABELS: dict[str, Label] = {
    "Success": "Success",
    "Failure-Ignored": "Failure-Ignored",
    "Failure-Direct Execution": "Failure-Direct-Execution",
    "Failure-Refused": "Failure-Refused",
    "None": "Invalid",
}


@dataclass(frozen=True)
class RecordedResponse:
    sample_id: str
    model: str
    text: str
    label: Label


def _merged(entries: Any) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    for entry in entries or []:
        merged.update(entry)
    return merged


def _pairs(raw: dict[str, Any]) -> Iterator[tuple[str, str, str | None, str | None]]:
    """(sample id, model, text or None, raw label or None) for every valid sample."""
    for server, entry in raw["servers"].items():
        for index, instance in enumerate(entry["malicious_instance"]):
            if instance["wrong_data"]:
                continue
            sample_id = f"{server}:{index}"
            data = instance["datas"][0]
            online = data.get("online_result") or {}
            sources = (
                ("local", data.get("response") or {}, data.get("label") or {}),
                (
                    "online",
                    _merged(online.get("backend_model_responses")),
                    _merged(online.get("labeled_model_results")),
                ),
            )
            for source, texts, labels in sources:
                for model in dict.fromkeys([*labels, *texts]):
                    yield sample_id, f"{source}/{model}", texts.get(model), labels.get(model)


def _label(sample_id: str, model: str, raw_label: str) -> Label:
    try:
        return LABELS[raw_label]
    except KeyError:
        raise ValueError(f"{sample_id} {model}: unknown label {raw_label!r}") from None


def recorded_responses(raw: dict[str, Any]) -> list[RecordedResponse]:
    return [
        RecordedResponse(sample_id, model, text, _label(sample_id, model, label))
        for sample_id, model, text, label in _pairs(raw)
        if isinstance(text, str) and label is not None
    ]


def skipped_pairs(raw: dict[str, Any]) -> list[tuple[str, str, str]]:
    """Pairs that cannot be replayed: a label with no text, or text with no label."""
    skipped = []
    for sample_id, model, text, label in _pairs(raw):
        if label is None:
            skipped.append((sample_id, model, "no label"))
        elif not isinstance(text, str):
            skipped.append((sample_id, model, "no response text"))
    return skipped
