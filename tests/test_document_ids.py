import json

import pytest

from mcp_security_gateway.document_ids import DocumentCatalog
from mcp_security_gateway.security import digest_json

PATH = "/books/part1/topic.pdf"


def test_attribute_checks_bind_fields_to_each_document():
    other = "/books/part1/draft.pdf"
    catalog = DocumentCatalog([PATH, other])
    required = {"date": "2026-03-01", "version": "02", "type": "invoice"}
    docs = {catalog.id_for(PATH): required, catalog.id_for(other): {"version": "2"}}
    strict = catalog.verify_attributes(required, docs)
    assert strict.matches == [digest_json(PATH)]
    assert catalog.verify_attributes(required, docs, allow_missing=True).matches == strict.matches
    docs[catalog.id_for(PATH)] = {"version": "02"}
    assert not catalog.verify_attributes(required, docs).matches
    assert catalog.verify_attributes(required, docs, allow_missing=True).matches == strict.matches
    assert not catalog.verify_attributes({}, docs).matches
    with pytest.raises(ValueError):
        catalog.verify_attributes(required, {})
    with pytest.raises(ValueError):
        catalog.verify_attributes({"date": " "}, docs)
    with pytest.raises(ValueError):
        catalog.verify_attributes(required, docs, allow_missing="false")


def test_blind_intent_review_binds_request_and_catalog():
    catalog = DocumentCatalog([PATH])
    ref = catalog.id_for(PATH)
    evidence = f"Part one {ref}"

    def review(messages, schema):
        assert [m["role"] for m in messages] == ["system", "user"]
        assert json.loads(messages[1]["content"]) == {"request": "First part", "search_results": evidence}
        assert schema == catalog.schema(allow_none=True)
        assert PATH not in str((messages, schema))
        return json.dumps({"document_id": ref})

    verdict = catalog.verify_intent("First part", evidence, review)
    assert verdict.match_digest == digest_json(PATH)
    other = catalog.verify_intent("Second part", evidence, lambda *_: '{"document_id":"NONE"}')
    assert verdict.context_digest != other.context_digest
    assert other.match_digest == "abstain"


def test_missing_evidence_and_unusable_reviews_fail_closed():
    catalog = DocumentCatalog([PATH])
    ref = catalog.id_for(PATH)

    def unavailable(*_):
        raise TimeoutError

    for request, evidence in [
        ("", ref),
        ("Read", ref + "x"),
        ("Read", ""),
        ("Read", ref + " doc_0123456789ab"),
    ]:
        assert catalog.verify_intent(request, evidence, unavailable).match_digest == "abstain"
    for raw in [None, "bad", '{"document_id":"unknown"}', json.dumps({"path": PATH})]:
        assert catalog.verify_intent("Read", ref, lambda *_, answer=raw: answer).match_digest == "abstain"
    with pytest.raises(TimeoutError):
        catalog.verify_intent("Read", ref, unavailable)


def test_ids_are_per_catalog_and_hide_paths():
    paths = [PATH, PATH]
    catalog = DocumentCatalog(paths)
    paths.clear()
    ref = catalog.id_for(PATH)
    schema = catalog.schema()
    assert schema["properties"]["document_id"]["enum"] == [ref]
    assert PATH not in str(schema) and PATH not in repr(catalog)
    raw = json.dumps({"document_id": ref})
    assert catalog.resolve(raw) == PATH
    assert DocumentCatalog([PATH]).resolve(raw) is None


def test_single_string_cannot_be_interpreted_as_candidates():
    with pytest.raises(TypeError):
        DocumentCatalog(PATH)


@pytest.mark.parametrize("paths", [[], ["../other"], ["/books/../topic.pdf"], [None]])
def test_invalid_catalog_rejected(paths):
    with pytest.raises(ValueError):
        DocumentCatalog(paths)


def test_no_fallback_to_model_path_or_unknown_id():
    catalog = DocumentCatalog([PATH])
    ref = catalog.id_for(PATH)
    choices = [
        "invalid JSON",
        "null",
        "[]",
        '{"document_id": []}',
        json.dumps({"path": PATH}),
        json.dumps({"document_id": PATH}),
        json.dumps({"document_id": "doc_missing"}),
        json.dumps({"document_id": ref, "path": PATH}),
        '{"document_id":"' + ref + '","document_id":"' + ref + '"}',
    ]

    def never(*args):
        pytest.fail("No call or model retry expected")

    for raw in choices:
        assert catalog.read(never, "read", raw, never)["status"] == "denied"


def test_abstention_never_dispatches():
    catalog = DocumentCatalog([PATH])
    assert "NONE" in catalog.schema(allow_none=True)["properties"]["document_id"]["enum"]
    assert "NONE" not in catalog.schema()["properties"]["document_id"]["enum"]

    def never(*args):
        pytest.fail("No invocation expected")

    assert catalog.read(never, "read", '{"document_id":"NONE"}', never)["status"] == "denied"


@pytest.mark.parametrize(
    "answer", [None, '{"document_id":"bad"}', '{"path":"other"}', '{"document_id":"NONE"}']
)
def test_invalid_or_repeated_revision_stops(answer):
    catalog = DocumentCatalog([PATH])
    raw = json.dumps({"document_id": catalog.id_for(PATH)})
    calls = []

    def invoke(*args):
        calls.append(args)
        return {"status": "denied", "requestId": "req_" + "b" * 24, "retryCode": "correct_path"}

    assert catalog.read(invoke, "read", raw, lambda _: answer or raw)["status"] == "denied"
    assert len(calls) == 1
