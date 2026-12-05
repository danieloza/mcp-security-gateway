"""Regression checks for the operator and checker HTTP boundary."""

from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient

from examples.tls_migration.panel import panel

OPERATOR_URL = "http://127.0.0.1:8767"
CHECKER_URL = "http://localhost:8767"
CODE = "fixture-checker-code"
DECISION = {"request_id": "req_fixture", "digest": "a" * 64, "decision": "approved"}


@pytest.fixture
def app_and_migration():
    migration = Mock()
    migration.state = {"phase": "pending", "approval": {"request_id": DECISION["request_id"],
                       "digest": DECISION["digest"]}, "measurements": {}, "last_decision": None}
    return panel(migration, OPERATOR_URL, CHECKER_URL, CODE), migration


def test_operator_and_anonymous_checker_cannot_decide(app_and_migration):
    app, migration = app_and_migration
    with TestClient(app, base_url=OPERATOR_URL) as operator, TestClient(app, base_url=CHECKER_URL) as anonymous:
        assert operator.post("/api/actions/approve", headers={"Origin": OPERATOR_URL}).status_code == 403
        assert operator.post("/review/decision", headers={"Origin": OPERATOR_URL}, json=DECISION).status_code == 403
        assert anonymous.post("/review/decision", headers={"Origin": CHECKER_URL}, json=DECISION).status_code == 401
    migration.decide.assert_not_called()


@pytest.mark.parametrize(("field", "other"), [("request_id", "req_stale"), ("digest", "b" * 64)])
def test_checker_must_decide_the_displayed_request(app_and_migration, field, other):
    app, migration = app_and_migration
    checker_headers = {"Origin": CHECKER_URL}
    with TestClient(app, base_url=CHECKER_URL) as client:
        assert client.post("/review/session", headers=checker_headers, json={"code": CODE}).status_code == 200
        assert client.post("/review/decision", headers={"Origin": OPERATOR_URL}, json=DECISION).status_code == 403
        assert client.post("/review/decision", headers=checker_headers, json={**DECISION, field: other}).status_code == 409
        migration.decide.assert_not_called()
        assert client.post("/review/decision", headers=checker_headers, json=DECISION).status_code == 200
        migration.decide.assert_called_once_with(True)
        assert client.delete("/review/session", headers=checker_headers).status_code == 200
        assert client.get("/review/state").status_code == 401


def test_fixture_change_requires_opt_in_checker_and_completed_run(app_and_migration):
    disabled_app, migration = app_and_migration
    headers = {"Origin": CHECKER_URL}
    with TestClient(disabled_app, base_url=CHECKER_URL) as checker:
        assert checker.post("/review/lab/drift", headers=headers).status_code == 404

    app = panel(migration, OPERATOR_URL, CHECKER_URL, CODE, drift_demo=True)
    with TestClient(app, base_url=CHECKER_URL) as checker:
        assert checker.post("/review/lab/drift", headers=headers).status_code == 401
        assert checker.post("/review/session", headers=headers, json={"code": CODE}).status_code == 200
        assert checker.post("/review/lab/drift", headers=headers).status_code == 409
        migration.state["phase"] = "complete"
        assert checker.post("/review/lab/drift", headers=headers).status_code == 200
        migration.simulate_external_change.assert_called_once_with()
