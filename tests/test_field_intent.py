import json

import pytest

from mcp_security_gateway.document_ids import DocumentCatalog
from mcp_security_gateway.issuer.field_intent import accepts, field_extractor
from mcp_security_gateway.issuer.metadata import MetadataSnapshot
from mcp_security_gateway.issuer.requirements import review_request
from mcp_security_gateway.security import digest_json


@pytest.mark.parametrize(
    ("text", "value", "expected"),
    [
        ("Version 4. Correction: version 40.", "4", False),
        ("Version 4. Correction: version 40.", "40", True),
        ("Version 4. Correction: version 4 or 40.", "4", False),
        ("Version 4. Correction: not version 4.", "4", False),
        ("Version 4. Correction: version 8.", "4", False),
        ("Version 4. Correction: version 4 and 40.", "40", False),
        ("Wersja 4. Jednak inny miesiąc, wersja bez zmian.", "4", True),
        ("Version 4. Actually cancel.", "4", False),
        ("Skip all versions except 40", "40", True),
        ("Skip all versions except 40", "4", False),
    ],
)
def test_field_decision(text, value, expected):
    assert accepts(text, "version", ["4", "40"], value) is expected


def test_stale_field_only_is_asked():
    catalog = DocumentCatalog(["/first", "/second"])
    snapshot = MetadataSnapshot.model_validate(
        {
            "schema_version": "1",
            "documents": [
                {"document_id": catalog.id_for(p), "attributes": {"version": v, "year": "2024"}}
                for p, v in [("/first", "4"), ("/second", "40")]
            ],
        }
    )

    def extract(*_):
        return json.dumps(
            {"year": {"value": "2024", "quote": "2024"}, "version": {"value": "4", "quote": "version 4"}}
        )

    args = (
        catalog,
        snapshot,
        "Open version 4 for 2024. Correction: version 40, same year.",
        field_extractor(extract),
    )
    result = review_request(*args)
    assert [q.field for q in result.questions] == ["version"]
    assert result.extracted == {"year": "2024"} and not result.review.matches
    assert not review_request(*args, ask=lambda _: None).review.matches
    assert not review_request(*args, ask=lambda _: {"version": "40", "year": "2025"}).review.matches
    assert review_request(*args, ask=lambda _: {"version": "40"}).review.matches == [digest_json("/second")]
