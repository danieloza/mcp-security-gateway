from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class UserOut(StrictModel):
    id: str
    name: str
    role: str
    organization_id: str


class MCPServerOut(StrictModel):
    id: str
    organization_id: str
    name: str
    environment: str
    sensitivity: str
    allowed_scopes: str
    trust_status: str


class PolicyOut(StrictModel):
    id: str
    organization_id: str
    name: str
    mode: str
    description: str
    version: str


class ToolManifestOut(StrictModel):
    id: str
    organization_id: str
    mcp_server_id: str
    name: str
    description: str
    required_scope: str
    risk_level: str
    input_schema: dict[str, Any]
    annotations: dict[str, Any]
    manifest_digest: str
    trust_status: str
    verified_at: str


class DocumentIntentIn(StrictModel):
    context_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    match_digest: str = Field(pattern=r"^(?:[0-9a-f]{64}|abstain)$")


class DocumentAttributesIn(StrictModel):
    context_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    matches: list[str] = Field(max_length=256)


class TaskToolIn(StrictModel):
    document_attributes: DocumentAttributesIn | None = None
    document_intent: DocumentIntentIn | None = None
    paths: dict[str, list[str]] = Field(default_factory=dict, max_length=32)
    https_hosts: dict[str, list[str]] = Field(default_factory=dict, max_length=32)
    equals: dict[str, str] = Field(default_factory=dict, max_length=32)
    unrestricted: list[str] = Field(default_factory=list, max_length=32)


class TaskGrantIn(StrictModel):
    workload_id: str = Field(min_length=1, max_length=100)
    tools: dict[str, TaskToolIn] = Field(min_length=1, max_length=32)
    max_calls: int = Field(default=30, strict=True, ge=1, le=1000)
    expires_in_seconds: int = Field(default=300, strict=True, ge=1, le=3600)
    allow_external_transfer: bool = Field(default=False, strict=True)


class TaskOut(StrictModel):
    id: str
    workload_id: str
    issued_by: str
    tools: list[str]
    allow_external_transfer: bool
    task_digest: str
    expires_at: str
    max_calls: int
    calls_used: int
    revoked_at: str | None


class TaskIssuedOut(TaskOut):
    task_token: str


class RequestIn(StrictModel):
    retry_of: str | None = Field(default=None, pattern=r"^req_[0-9a-f]{24}$")
    mcp_server_id: str = Field(min_length=3, max_length=80, pattern=r"^[a-z0-9_.-]+$")
    tool_name: str = Field(min_length=3, max_length=120, pattern=r"^[a-z0-9_.-]+$")
    requested_scope: str = Field(min_length=3, max_length=120, pattern=r"^[a-z0-9:_-]+$")
    justification: str = Field(min_length=10, max_length=280)
    estimated_tokens: int = Field(ge=1, le=200_000)
    arguments: dict[str, Any] = Field(default_factory=dict)


class RequestOut(StrictModel):
    id: str
    organization_id: str
    requested_by: str
    mcp_server_id: str
    tool_name: str
    requested_scope: str
    justification: str
    estimated_tokens: int
    status: str
    policy_id: str
    policy_version: str
    risk_reason: str
    policy_trace: str
    redacted_arguments: str
    arguments_digest: str
    manifest_digest: str
    request_digest: str
    execution_status: str
    created_at: str
    updated_at: str
    task_id: str | None = None
    task_digest: str | None = None
    retry_code: str | None = None
    retry_of: str | None = None


class ApprovalOut(StrictModel):
    id: str
    request_id: str
    organization_id: str
    status: str
    reason: str
    request_digest: str
    requested_by: str
    decided_by: str | None
    created_at: str
    decided_at: str | None


class ApprovalDecisionIn(StrictModel):
    decision: Literal["approved", "denied"]


class ApprovalDecisionOut(StrictModel):
    approval: ApprovalOut


class LeaseClaimOut(StrictModel):
    request_id: str
    capability_lease: str
    expires_at: str


class ApprovedExecutionIn(StrictModel):
    arguments: dict[str, Any]
    capability_lease: str = Field(min_length=32, max_length=256)


class ExecutionOut(StrictModel):
    id: str
    request_id: str
    organization_id: str
    tool_name: str
    status: str
    result_json: str
    result_digest: str
    latency_ms: int
    created_at: str


class IncidentOut(StrictModel):
    id: str
    request_id: str
    organization_id: str
    severity: str
    summary: str
    created_at: str


class ManifestCandidateIn(StrictModel):
    name: str = Field(min_length=3, max_length=120)
    description: str = Field(min_length=3, max_length=500)
    input_schema: dict[str, Any]
    annotations: dict[str, Any]
    enforce_quarantine: bool = False


class ManifestVerificationOut(StrictModel):
    tool_id: str
    status: str
    expected_digest: str
    candidate_digest: str
    changed_fields: list[str]
    quarantine_recommended: bool


class AttackLabCaseOut(StrictModel):
    id: str
    name: str
    expected: str
    observed: str
    passed: bool
    evidence: str


class AttackLabOut(StrictModel):
    passed: int
    total: int
    cases: list[AttackLabCaseOut]
    executed_at: str


class EvidenceOut(StrictModel):
    request: RequestOut
    approval: ApprovalOut | None
    executions: list[ExecutionOut]
    audit_events: list[dict[str, Any]]
    chain_valid: bool
    evidence_digest: str


class MCPRequestIn(StrictModel):
    jsonrpc: Literal["2.0"]
    id: str | int | None = None
    method: str = Field(min_length=1, max_length=120)
    params: dict[str, Any] = Field(default_factory=dict)


class HealthOut(StrictModel):
    service: str
    environment: str
    database_backend: str
    rate_limit_backend: str
    auth_mode: str
    api_key_storage: str
    protocol: str
    users: int
    servers: int
    tools: int
    requests: int
    pending_approvals: int
    incidents: int
    executions: int
