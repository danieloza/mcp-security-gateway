"""Local issuer demo. No gateway credentials, file reads or remote services."""

import httpx

from mcp_security_gateway.document_ids import DocumentCatalog
from mcp_security_gateway.issuer.field_intent import field_extractor
from mcp_security_gateway.issuer.metadata import MetadataSnapshot
from mcp_security_gateway.issuer.requirements import review_request


def extract(messages, schema):
    with httpx.Client(base_url="http://127.0.0.1:11434", trust_env=False, timeout=180) as client:
        response = client.post(
            "/api/chat",
            json={
                "model": "qwen3.5:4b",
                "messages": messages,
                "format": schema,
                "stream": False,
                "think": False,
                "options": {"seed": 17, "temperature": 0, "num_predict": 256, "num_ctx": 4096},
            },
        )
        return response.raise_for_status().json()["message"]["content"]


def ask(questions):
    labels = {"opady": "rainfall", "wiatr": "wind", "kwiecień": "april"}
    prompts = {"measurement": "Jakiego pomiaru szukasz?", "month": "Z którego miesiąca?"}
    answers = {}
    for question in questions:
        raw = input(prompts.get(question.field, question.prompt) + " ").strip().casefold()
        if not raw:
            return None
        answers[question.field] = labels.get(raw, raw)
    return answers


def main():
    catalog = DocumentCatalog(["/reports/1", "/reports/2"])
    snapshot = MetadataSnapshot.model_validate(
        {
            "schema_version": "1",
            "documents": [
                {"document_id": catalog.id_for(path), "attributes": {"measurement": kind, "month": "april"}}
                for path, kind in [("/reports/1", "rainfall"), ("/reports/2", "wind")]
            ],
        }
    )
    request = input("Jakiego dokumentu szukasz? ")
    result = review_request(catalog, snapshot, request, field_extractor(extract), ask=ask, language="pl")
    print(
        "Znaleziono jeden zgodny dokument."
        if result.review.matches
        else "Brak potwierdzenia. Odczyt wstrzymany."
    )


if __name__ == "__main__":
    main()
