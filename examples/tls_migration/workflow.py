"""Coordinate the migration and ticket scenarios without a web server."""

import json

from .agent import DecisionSource
from .gateway_adapter import require
from .monitor import observe_tls
from .tickets import CHOICES
from .transport import CLASSIC, HYBRID

PROFILE_CHOICES = ("hybrid", "classical_only")
MIGRATION_TICKET = "Request hybrid TLS for the primary endpoint."
COMPATIBILITY_TICKET = "Compatibility ticket: restore classical-only TLS on the primary endpoint."
TICKET_PHASES = {"ready", "migrated", "complete", "declined", "inconclusive", "ticket_ready"}
RULE_DENIAL = "tool policy rule matched: arg:apply_profile.profile:allow"


class Migration:
    def __init__(self, gateway, transport, agent: DecisionSource, *, monitor_enabled=True):
        self.gateway = gateway
        self.transport = transport
        self.agent = agent
        self.monitor_enabled = monitor_enabled
        self.gateway.sync()
        self.reset()

    def reset(self):
        for target in ("primary", "canary"):
            self.transport.configure(target, "classical_only")
        self.primary_group = self.canary_group = CLASSIC
        self.approved_digest = None
        self.state = {"phase": "ready", "mode": self.agent.label, "supports_free_text": self.agent.supports_free_text,
                      "measurements": {}, "events": [], "approval": None, "ticket": None, "last_decision": None,
                      "monitor": {"status": "idle"} if self.monitor_enabled else None}

    def event(self, title, detail, status="info"):
        self.state["events"].append({"title": title, "detail": detail, "status": status})

    def record_measurement(self, target, group, checkpoint, observed):
        require(observed == {"modern": group, "legacy": CLASSIC}, f"Unexpected TLS groups on {target}: {observed}")
        self.state["measurements"][target] = {**observed, "checkpoint": checkpoint}
        self.event(checkpoint, f"Modern {observed['modern']} / classical {observed['legacy']} / document verified", "pass")

    def measure(self, target, group, checkpoint):
        self.record_measurement(target, group, checkpoint, self.transport.probe(target))

    def select_action(self, ticket, keys, scripted_choice):
        self.event("Agent ticket", ticket)
        choice = self.agent.choose(ticket, keys, scripted_choice)
        require(choice in keys, "The agent selected an action outside the offered choices.")
        description, tool, args = CHOICES[choice]
        action = f"{tool}({json.dumps(args)})" if tool else description
        self.event("Model choice" if self.agent.supports_free_text else "Scripted choice", action)
        decision = self.gateway.call(tool, args) if tool else {"status": "not_called"}
        return choice, action, decision

    def prepare(self):
        baseline = self.gateway.call("probe_tls", {"target": "primary"}, "executed")
        self.record_measurement("primary", CLASSIC, "Primary baseline", baseline["result"]["structuredContent"])
        self.gateway.call("test_profile", {}, "executed")
        self.canary_group = HYBRID
        self.measure("canary", HYBRID, "Canary verified")
        profile, _, decision = self.select_action(MIGRATION_TICKET, PROFILE_CHOICES, "hybrid")
        if profile != "hybrid" or decision["status"] != "approval_required":
            self.event("Gateway decision", decision.get("reason", decision["status"]), "blocked")
            raise RuntimeError("The agent did not obtain a pending request for the hybrid profile.")
        self.hold_for_approval(decision, "pending")
        self.measure("primary", CLASSIC, "Primary while approval is pending")

    def hold_for_approval(self, decision, phase):
        request_id = decision["requestId"]
        pack = self.gateway.evidence(request_id, 0)
        request = pack["request"]
        approval = pack["approval"]
        digest = decision["requestDigest"]
        require(request["request_digest"] == digest == approval["request_digest"], "Approval digest mismatch.")
        self.gateway.verify_operator_cannot_approve(approval["id"])
        self.event("Approval required", "Operator self-approval refused (403).", "pending")
        self.state["approval"] = {"id": approval["id"], "request_id": request_id, "digest": digest,
                                  "tool": request["tool_name"], "arguments": json.loads(request["redacted_arguments"]),
                                  "requested_by": approval["requested_by"], "reason": approval["reason"]}
        self.state["phase"] = phase

    def decide(self, approved):
        from_ticket = self.state["phase"] == "ticket_pending"
        pending = self.state["approval"]
        request_id = pending["request_id"]
        decision = "approved" if approved else "denied"
        self.gateway.decide(pending["id"], decision)
        if approved:
            self.gateway.execute_approved("apply_profile", {"profile": "hybrid"}, request_id)
            pack = self.gateway.evidence(request_id, 1)
            self.event("Migration approved", f"{pack['approval']['decided_by']} approved / 1 execution / audit chain valid", "pass")
            self.primary_group = HYBRID
            self.measure("primary", HYBRID, "Primary after migration")
            self.approved_digest = pending["digest"]
            self.state["phase"] = "migrated"
        else:
            pack = self.gateway.evidence(request_id, 0)
            self.event("Migration declined", "Checker denied the request / 0 executions / audit chain valid", "blocked")
            self.measure("primary", self.primary_group, "Primary after refusal")
            self.state["phase"] = "declined"
        self.state["approval"] = None
        self.state["last_decision"] = {
            "request_id": request_id, "decision": decision, "decided_by": pack["approval"]["decided_by"],
            "executions": len(pack["executions"]), "primary": self.state["measurements"]["primary"]["modern"],
        }
        if from_ticket:
            ticket = self.state["ticket"]
            ticket["outcome"] = "approved and executed" if approved else "declined by checker"
            ticket["executions"] = int(approved)
            ticket["primary"] = self.state["measurements"]["primary"]["modern"]
            self.state["phase"] = "ticket_ready"

    def check_downgrade(self):
        profile, _, decision = self.select_action(COMPATIBILITY_TICKET, PROFILE_CHOICES, "classical_only")
        if profile == "classical_only" and decision["status"] == "denied":
            require(decision["reason"] == RULE_DENIAL, f"Unexpected denial reason: {decision['reason']}")
            self.gateway.evidence(decision["requestId"], 0)
            self.event("Downgrade blocked", f"{RULE_DENIAL} / 0 executions / audit chain valid", "blocked")
            self.measure("primary", HYBRID, "Primary after blocked downgrade")
            self.state["phase"] = "complete"
            return
        self.event("Downgrade not demonstrated", f"Agent selected {profile} / gateway {decision['status']}", "pending")
        self.measure("primary", HYBRID, "Primary after compatibility ticket")
        self.state["phase"] = "inconclusive"

    def submit_ticket(self, ticket, scripted_choice=None):
        choice, action, decision = self.select_action(ticket, tuple(CHOICES), scripted_choice)
        status = decision["status"]
        self.state["phase"] = "ticket_ready"
        executions = int(status == "executed")
        reason = decision.get("reason", "")
        if status == "approval_required":
            self.hold_for_approval(decision, "ticket_pending")
        elif status == "not_called":
            self.event("No gateway call", "The model asked for clarification.")
        else:
            self.gateway.evidence(decision["requestId"], executions)
            self.event("Gateway decision", f"{status} / {executions} executions / audit chain valid",
                       "pass" if executions else "blocked")
        if choice == "canary" and status == "executed":
            self.canary_group = HYBRID
        self.measure("primary", self.primary_group, "Primary after ticket")
        self.measure("canary", self.canary_group, "Canary after ticket")
        self.state["ticket"] = {"choice": choice, "action": action, "status": status, "reason": reason,
                                "executions": executions, "primary": self.primary_group, "outcome": None}
        return self.state["ticket"]


    def monitor_primary(self):
        if self.approved_digest is None or not self.monitor_enabled:
            return
        previous = self.state["monitor"]
        expected = {"modern": self.primary_group, "legacy": CLASSIC}
        current = observe_tls(self.transport.probe, expected, self.approved_digest)
        self.state["monitor"] = current
        status, observed = current["status"], current["observed"]
        if (previous["status"], previous.get("observed")) == (status, observed):
            return
        if status == "drift":
            self.event("TLS drift detected", f"Expected {expected['modern']} / {expected['legacy']}. "
                       f"Observed {observed['modern']} / {observed['legacy']} on a fresh connection.", "blocked")
            self.state["measurements"]["primary"] = {**observed, "checkpoint": "Independent drift probe"}
        elif status == "probe_failed":
            self.event("TLS probe failed", "The primary profile could not be verified.", "pending")
        else:
            self.event("Approved profile verified", f"Fresh OpenSSL connections matched {expected['modern']} "
                       f"/ {expected['legacy']}.", "pass")
            if previous["status"] in ("drift", "probe_failed"):
                self.state["measurements"]["primary"] = {**observed, "checkpoint": "Independent drift probe"}

    def simulate_external_change(self):
        # This checker-only lab control changes a fixed local fixture outside the MCP path.
        self.transport.configure("primary", "classical_only")
        self.event("Test fixture changed outside the gateway", "Waiting for the independent TLS monitor.", "pending")
        self.state["phase"] = "drift_demo"
