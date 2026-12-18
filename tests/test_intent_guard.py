import json

import pytest

from mcp_security_gateway.document_ids import DocumentCatalog
from mcp_security_gateway.issuer.intent import Intent, classify, guarded_extractor
from mcp_security_gateway.issuer.metadata import MetadataSnapshot
from mcp_security_gateway.issuer.requirements import review_request
from mcp_security_gateway.security import digest_json


@pytest.mark.parametrize(
    ("request_text", "proposed", "state"),
    [
        ("Select version 3 instead of 30", "3", Intent.CONFIRMED),
        ("Select version 3 instead of 30", "30", Intent.EXCLUDED),
        ("Wersja 30, ale nie wersja 3", "30", Intent.CONFIRMED),
        ("Choose 3 or 30", "3", Intent.AMBIGUOUS),
        ("Wybierz 30 oraz wyklucz 30", "30", Intent.CONFLICT),
        ("Version 3 and version 30", "3", Intent.CONFLICT),
        ("No version 30", "30", Intent.EXCLUDED),
    ],
)
def test_states(request_text, proposed, state):
    assert classify(request_text, "version", ["3", "30"], proposed) == state


def test_conflict_requires_an_answer_even_with_exact_quote():
    catalog = DocumentCatalog(["/a", "/b"])
    snapshot = MetadataSnapshot.model_validate(
        {
            "schema_version": "1",
            "documents": [
                {"document_id": catalog.id_for(p), "attributes": {"version": v}}
                for p, v in [("/a", "3"), ("/b", "30")]
            ],
        }
    )

    def extract(*_):
        return json.dumps({"version": {"value": "3", "quote": "version 3"}})

    args = (catalog, snapshot, "Open version 3 but exclude version 3", guarded_extractor(extract))
    for answer in (None, {}, {"version": "31"}, {"version": "3", "path": "/b"}):
        result = review_request(*args, ask=lambda _, ans=answer: ans)
        assert not result.review.matches and result.questions
    result = review_request(*args, ask=lambda _: {"version": "30"})
    assert result.review.matches == [digest_json("/b")]
