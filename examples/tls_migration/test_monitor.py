"""Regression checks for measured TLS drift and unavailable probes."""

from unittest.mock import Mock

import pytest

from examples.tls_migration.agent import DecisionSource, SCRIPTED
from examples.tls_migration.transport import CLASSIC, HYBRID
from examples.tls_migration.workflow import Migration


def approved_lab():
    transport = Mock()
    migration = Migration(Mock(), transport, SCRIPTED)
    migration.primary_group = HYBRID
    migration.approved_digest = "a" * 64
    return migration, transport


def test_observation_drives_drift_without_changing_last_approval():
    migration, transport = approved_lab()
    transport.probe.return_value = {"modern": CLASSIC, "legacy": CLASSIC}
    migration.monitor_primary()
    migration.monitor_primary()
    monitor = migration.state["monitor"]
    assert monitor["status"] == "drift"
    assert monitor["expected"]["modern"] == HYBRID
    assert monitor["observed"]["modern"] == CLASSIC
    assert monitor["approval_digest"] == migration.approved_digest
    assert [event["title"] for event in migration.state["events"]] == ["TLS drift detected"]

    transport.probe.return_value = {"modern": HYBRID, "legacy": CLASSIC}
    migration.monitor_primary()
    assert migration.state["monitor"]["status"] == "matched"
    assert migration.state["measurements"]["primary"]["modern"] == HYBRID


def test_unavailable_probe_does_not_claim_a_downgrade():
    migration, transport = approved_lab()
    transport.probe.side_effect = RuntimeError("no response")
    migration.monitor_primary()
    monitor = migration.state["monitor"]
    assert monitor["status"] == "probe_failed"
    assert monitor["observed"] is None
    assert monitor["expected"]["modern"] == HYBRID


def test_optional_monitor_does_not_start_a_probe():
    transport = Mock()
    migration = Migration(Mock(), transport, SCRIPTED, monitor_enabled=False)
    migration.approved_digest = "a" * 64
    migration.monitor_primary()
    assert migration.state["monitor"] is None
    transport.probe.assert_not_called()


def test_unoffered_agent_action_does_not_reach_gateway():
    gateway = Mock()
    incompatible_agent = DecisionSource("Fixture", True, Mock(return_value="unoffered"))
    migration = Migration(gateway, Mock(), incompatible_agent)
    with pytest.raises(RuntimeError, match="outside the offered choices"):
        migration.select_action("Request a change", ("hybrid",), None)
    gateway.call.assert_not_called()
