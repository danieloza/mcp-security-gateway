import json

import pytest

from mcp_security_gateway.document_ids import DocumentCatalog
from mcp_security_gateway.issuer.evidence import with_literal_evidence
from mcp_security_gateway.issuer.metadata import MetadataSnapshot
from mcp_security_gateway.issuer.requirements import review_request


def run(request, value, quote, key="status", options=("draft", "signed")):
    catalog = DocumentCatalog(["/a", "/b"])
    snapshot = MetadataSnapshot.model_validate(
        {
            "schema_version": "1",
            "documents": [
                {"document_id": catalog.id_for(path), "attributes": {key: label}}
                for path, label in zip(["/a", "/b"], options, strict=True)
            ],
        }
    )
    raw = json.dumps({key: {"value": value, "quote": quote}})
    return review_request(catalog, snapshot, request, with_literal_evidence(lambda *_: raw))


@pytest.mark.parametrize("quote", ["", '"draft"', "„draft”"])
def test_recover_literal(quote):
    result = run("Read the draft", "draft", quote)
    assert not result.questions and len(result.review.matches) == 1


@pytest.mark.parametrize("text", ["unsigned", "not signed", "draft or signed", "signed draft", "pre-signed"])
def test_do_not_guess(text):
    result = run(text, "signed", "")
    assert not result.review.matches and result.questions


def test_recovery_requires_field_and_value():
    assert run("Read draft", None, "").questions
    assert run("Read draft", "signed", '"draft"').questions
    assert run("Unit 100", "10", '"10"', "unit", ("10", "100")).questions
    assert run("Bed 10", "10", '"10"', "unit", ("10", "100")).questions
    assert run("Otwórz plakat", "poster", "", "type", ("poster", "notes")).review.matches
