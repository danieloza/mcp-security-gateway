"""Extract request fields before grant issuance. No agent choices or tools here."""

import json
from collections.abc import Callable
from dataclasses import dataclass

from ..document_ids import DocumentCatalog, _unique_object
from ..schemas import DocumentAttributesIn
from .metadata import MetadataSnapshot

INSTRUCTION = (
    "Extract explicit document requirements from the user's sentence, including Polish. "
    "For each field choose the canonical English value indicated by the sentence. "
    "Translate and normalize inflections and number words. Copy the exact supporting substring "
    "from the original sentence into quote. If absent, negated, ambiguous or none of the values "
    "fit, use null for value and an empty quote. Never infer a default. Return JSON only."
)


@dataclass(frozen=True)
class Question:
    field: str
    prompt: str


@dataclass(frozen=True)
class ReviewResult:
    review: DocumentAttributesIn
    extracted: dict[str, str]
    questions: tuple[Question, ...]


def review_request(
    catalog: DocumentCatalog,
    snapshot: MetadataSnapshot,
    request: str,
    extract: Callable[[list[dict[str, str]], dict], str],
    *,
    ask: Callable[[tuple[Question, ...]], dict[str, str] | None] | None = None,
    language: str = "en",
) -> ReviewResult:
    """Ask the authenticated user once for unresolved fields. No answer means no match."""
    snapshot = snapshot.model_copy(deep=True)
    blocked = snapshot.review(catalog, {})
    if not request.strip() or len(request) > 4096:
        return ReviewResult(blocked, {}, ())
    keys = sorted({k for doc in snapshot.documents for k in doc.attributes})
    if len(keys) > 48:
        raise ValueError("Too many request fields")
    options = {
        key: sorted({d.attributes[key] for d in snapshot.documents if key in d.attributes}) for key in keys
    }
    properties = {
        key: {
            "type": "object",
            "properties": {
                "value": {"enum": [*values, None]},
                "quote": {"type": "string", "maxLength": 160},
            },
            "required": ["value", "quote"],
            "additionalProperties": False,
        }
        for key, values in options.items()
    }
    schema = {"type": "object", "properties": properties, "required": keys, "additionalProperties": False}
    messages = [
        {"role": "system", "content": INSTRUCTION},
        {"role": "user", "content": json.dumps({"request": request, "fields": options}, ensure_ascii=False)},
    ]
    raw = extract(messages, schema)
    try:
        data = (
            json.loads(raw, object_pairs_hook=_unique_object)
            if isinstance(raw, str) and len(raw) <= 32768
            else None
        )
    except (ValueError, RecursionError):
        data = None
    if not isinstance(data, dict) or set(data) != set(keys):
        return ReviewResult(blocked, {}, ())
    known = {}
    questions = []
    for key in keys:
        item = data[key]
        if not isinstance(item, dict) or set(item) != {"value", "quote"}:
            return ReviewResult(blocked, {}, ())
        value, quote = item["value"], item["quote"]
        if not isinstance(quote, str) or (value is not None and value not in options[key]):
            return ReviewResult(blocked, {}, ())
        if value is not None and quote.strip() and len(quote) <= 160 and quote in request:
            known[key] = value
        else:
            prompt = (
                f"Jaką wartość powinno mieć pole „{key}”?"
                if language == "pl"
                else f"What value should the document have for '{key}'?"
            )
            questions.append(Question(key, prompt))
    pending = tuple(questions)
    required = known.copy()
    if pending:
        answers = ask(pending) if ask else None
        if (
            not isinstance(answers, dict)
            or answers.keys() != {q.field for q in pending}
            or any(v not in options[k] for k, v in answers.items())
        ):
            return ReviewResult(blocked, known, pending)
        required.update(answers)
    review = snapshot.review(catalog, required)
    return ReviewResult(review if len(review.matches) == 1 else blocked, known, pending)
