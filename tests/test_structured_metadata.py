import pytest

from mcp_security_gateway.document_ids import DocumentCatalog
from mcp_security_gateway.issuer.metadata import MetadataSnapshot
from mcp_security_gateway.security import digest_json


def snapshot(docs):
    return MetadataSnapshot.model_validate({"schema_version": "1", "documents": docs})


def test_snapshot_is_order_independent_and_preserves_leading_zeros():
    catalog = DocumentCatalog(["/a", "/b"])
    docs = [
        {"document_id": catalog.id_for("/b"), "attributes": {"version": "2"}},
        {"document_id": catalog.id_for("/a"), "attributes": {"version": "02"}},
    ]
    req = {"version": "02"}
    review = snapshot(docs).review(catalog, req)
    assert review.matches == [digest_json("/a")]
    assert snapshot(docs[::-1]).review(catalog, req) == review
    assert not snapshot(docs).review(catalog, {"type": "log"}).matches
    assert not snapshot(docs).review(catalog, {}).matches
    with pytest.raises(ValueError):
        snapshot(docs).review(catalog, {"version": 2})
    for bad in [docs[:1], docs + docs[:1]]:
        with pytest.raises(ValueError):
            snapshot(bad).review(catalog, req)
    with pytest.raises(ValueError):
        snapshot(docs).review(DocumentCatalog(["/a", "/b"]), req)


@pytest.mark.parametrize("attrs", [{}, {"x": 1}, {"x": " "}, {"x": None}, {"a.b": "1"}, {"x": ["1"]}])
def test_reject_invalid_attributes(attrs):
    with pytest.raises(ValueError):
        snapshot([{"document_id": "doc_0123456789ab", "attributes": attrs}])


def test_source_cannot_add_path_or_change_policy():
    doc = {"document_id": "doc_0123456789ab", "attributes": {"type": "lease"}}
    for field in ({"path": "/elsewhere"}, {"allow_missing": True}):
        with pytest.raises(ValueError):
            snapshot([{**doc, **field}])
