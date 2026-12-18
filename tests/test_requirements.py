import json

import pytest

from mcp_security_gateway.document_ids import DocumentCatalog
from mcp_security_gateway.issuer.metadata import MetadataSnapshot
from mcp_security_gateway.issuer.requirements import review_request
from mcp_security_gateway.security import digest_json


@pytest.fixture
def inputs():
    catalog = DocumentCatalog(["/first", "/second"])
    snapshot = MetadataSnapshot.model_validate(
        {
            "schema_version": "1",
            "documents": [
                {"document_id": catalog.id_for(path), "attributes": {"month": "april", "measurement": kind}}
                for path, kind in [("/first", "rainfall"), ("/second", "wind")]
            ],
        }
    )
    return catalog, snapshot, "Dziennik opadów z kwietnia"


def partial(*_):
    return json.dumps(
        {"month": {"value": "april", "quote": "kwietnia"}, "measurement": {"value": None, "quote": ""}}
    )


def test_automatic_blind_extraction(inputs):
    def extract(messages, schema):
        body = json.loads(messages[1]["content"])
        assert body == {
            "request": inputs[2],
            "fields": {"month": ["april"], "measurement": ["rainfall", "wind"]},
        }
        assert "doc_" not in str((messages, schema)) and "/first" not in str((messages, schema))
        data = json.loads(partial())
        data["measurement"] = {"value": "rainfall", "quote": "opadów"}
        return json.dumps(data)

    outcome = review_request(*inputs, extract, ask=lambda _: pytest.fail("unexpected question"))
    assert outcome.review.matches == [digest_json("/first")]
    assert not outcome.questions


def test_user_supplies_only_missing_field(inputs):
    calls = []

    def answer(questions):
        calls.append(questions)
        assert [q.field for q in questions] == ["measurement"]
        assert questions[0].prompt.startswith("Jaką")
        return {"measurement": "rainfall"}

    assert not review_request(*inputs, partial).review.matches
    result = review_request(*inputs, partial, ask=answer, language="pl")
    assert calls == [result.questions]
    assert result.extracted == {"month": "april"}
    assert result.review.matches == [digest_json("/first")]


@pytest.mark.parametrize(
    "answer",
    [
        None,
        {},
        {"measurement": "other"},
        {"month": "april", "measurement": "wind"},
        {"measurement": "wind", "path": "/second"},
    ],
)
def test_invalid_or_cancelled_answer_blocks(inputs, answer):
    assert not review_request(*inputs, partial, ask=lambda _: answer).review.matches


@pytest.mark.parametrize("raw", ["{}", "null", "x", '{"month":1,"month":2}', None])
def test_bad_extraction_is_terminal(inputs, raw):
    assert not review_request(
        *inputs, lambda *_: raw, ask=lambda _: pytest.fail("invalid output")
    ).review.matches


def test_unsubstantiated_quote_and_duplicate_matches(inputs):
    data = json.loads(partial())
    data["measurement"] = {"value": "wind", "quote": "wiatru"}
    result = review_request(*inputs, lambda *_: json.dumps(data))
    assert result.questions and not result.review.matches
    inputs[1].documents[1].attributes["measurement"] = "rainfall"
    assert not review_request(*inputs, partial, ask=lambda _: {"measurement": "rainfall"}).review.matches


def test_transport_failure_aborts(inputs):
    def fail(*_):
        raise TimeoutError

    with pytest.raises(TimeoutError):
        review_request(*inputs, fail)
    with pytest.raises(TimeoutError):
        review_request(*inputs, partial, ask=fail)
