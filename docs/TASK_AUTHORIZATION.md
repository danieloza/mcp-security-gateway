# Task-scoped authorization

Use the gateway when a trusted application knows the file, folder or
destination an agent needs. The application chooses the grant before it
hands work to the model. The MCP client attaches the credential outside
the prompt. Never expose the administrator credential to a workload.

## Try it locally

Run the installed gateway from the project root. This walkthrough uses the
public demo identities and loopback. Keep the demo keys out of deployments.

```powershell
$env:MSG_TASK_REQUIRED_USERS = "usr_ops"
$env:MSG_DATABASE_URL = "sqlite:///output/tasks-demo.db"
python -m uvicorn mcp_security_gateway.main:app --host 127.0.0.1 --port 8000
```

In another PowerShell terminal, have the trusted controller issue a grant
for one file. An administrator can issue several independent tasks for the
same enrolled operator. Each token is returned once.

```powershell
$base = "http://127.0.0.1:8000"
$admin = @{ Authorization = "Bearer msg-security-demo" }
$spec = @{
    workload_id = "usr_ops"
    expires_in_seconds = 300
    max_calls = 1
    allow_external_transfer = $false
    tools = @{
        "repo.write_file" = @{
            equals = @{ path = "docs/dec/summary.md" }
            unrestricted = @("content")
        }
    }
}
$task = Invoke-RestMethod "$base/tasks" -Method Post -Headers $admin -ContentType "application/json" -Body ($spec | ConvertTo-Json -Depth 8)
$agentHeaders = @{ Authorization = "Bearer msg-ops-demo"; "X-Gateway-Task" = $task.task_token }
```

The agent client submits two calls. The first is blocked. The second
requires the existing maker-checker flow because writing is high risk.

```powershell
function Submit-TaskWrite([string] $FilePath) {
    $body = @{
        jsonrpc = "2.0"
        id = 1
        method = "tools/call"
        params = @{ name = "repo.write_file"; arguments = @{ path = $FilePath; content = "reviewed" } }
    }
    $response = Invoke-RestMethod "$base/mcp" -Method Post -Headers $agentHeaders -ContentType "application/json" -Body ($body | ConvertTo-Json -Depth 8)
    return $response.result.structuredContent
}
Submit-TaskWrite "docs/dec/other.md"
$held = Submit-TaskWrite "docs/dec/summary.md"
$held
```

In the [dashboard](http://127.0.0.1:8000/dashboard#traffic) connect as the
security administrator. Expand **Why** to inspect the scope decision and the
budget at submission. The checker can authorize the held request in Approvals.
Only the maker may claim the lease. Use the same task header for the claim
and execution. The local adapter stages a result in memory.

```powershell
$request = "$base/requests/$($held.requestId)"
$lease = Invoke-RestMethod "$request/lease" -Method Post -Headers $agentHeaders
$execution = @{
    capability_lease = $lease.capability_lease
    arguments = @{ path = "docs/dec/summary.md"; content = "reviewed" }
}
Invoke-RestMethod "$request/execute" -Method Post -Headers $agentHeaders -ContentType "application/json" -Body ($execution | ConvertTo-Json -Depth 6)
Invoke-RestMethod "$base/tasks/$($task.id)" -Headers $admin
Invoke-RestMethod "$base/tasks/$($task.id)/revoke" -Method Post -Headers $admin
```

## Contract

* **Enrollment.** All workers must share a database and the same startup
  configuration. Set a comma-separated list of operator IDs. An unset
  variable keeps the previous unscoped mode. An empty list, unknown ID
  or admin ID stops startup. Removing an ID enables unscoped calls again.
  Do not mix old and new processes during rollout. Drain unscoped requests
  first. Once enrolled, an old unbound request cannot execute.
* **Authority.** Only a security or platform administrator in the same
  organization can grant or revoke. The recipient must be enrolled.
  In OAuth mode the controller needs `gateway:console`. The client needs
  `mcp:tools` for MCP and `gateway:console` for REST, including lease claims.
  The workload must supply its own authentication plus exactly one
  `X-Gateway-Task` header. Keep both out of model arguments, logs and
  prompts. The gateway stores a hash and never forwards the headers.
* **Rules.** Use verified canonical tool names. Each field belongs to
  one category. Every required field must be covered. Undeclared fields
  are denied. A constrained field must be present even if the original
  schema made it optional. `equals` matches one exact string. `paths`
  accepts the listed roots and descendants by path component. For example,
  `"paths": {"path": ["docs/dec/"]}` grants the directory including sibling
  files. Use `equals` when the trusted host knows the specific target.
  `https_hosts` matches a lowercase DNS allowlist on HTTPS port 443.
  `unrestricted` explicitly leaves the entire named field to the existing
  checks, including any nested values. Avoid it for destination arguments.
* **External tools.** A grant defaults to local adapters only. To call a
  registered upstream, explicitly set `allow_external_transfer` to true.
  An example rule for a verified upstream tool with a string URL argument
  is `"docs.fetch": {"https_hosts": {"url": ["docs.example.org"]}}`.
  This authorizes passing arguments to that server. Pinning covers the
  configured route, tool manifest and rule digest. Path checks are lexical
  and accept a strict subset of POSIX names. The remote service must enforce
  filesystem containment including symlinks, DNS and resolved IP policy,
  redirects and actual network egress. The gateway cannot observe those
  operations inside a third-party tool.
* **Lifetime.** Defaults are 300 seconds and 30 calls. Bounds are 1–3600
  seconds and 1–1000 calls. Grants are immutable. Revoke and issue a new
  one to change scope. Decisions and leases bind the task ID and digest.
  Discovery hides exhausted tools. Request history remains available to
  that task until expiry or revocation and to administrators afterward.
* **Accounting.** A pending approval or blocked request costs no call.
  Admission is serialized in SQLite after the last upstream manifest
  check. It spends one unit even if the adapter times out or returns an
  error. A crash after admission can leave the request in `executing`.
  Reconcile the effect before retrying. Revocation stops later admissions
  and cannot cancel work already admitted. Existing rate limits still apply.

## Select documents by ID

The trusted client can keep filesystem paths out of the model's response.
Create a fresh `DocumentCatalog` for one authenticated task from a trusted
search service's structured path metadata. Give the model labels with
their opaque IDs and the returned JSON schema. Keep paths, the tool name,
credentials and the mapping on the host. A catalog entry grants no rights.
The MCP service checks the resolved path with the original task and policy.

```python
from mcp_security_gateway.document_ids import DocumentCatalog

catalog = DocumentCatalog(item.path for item in hits)
options = [{"document_id": catalog.id_for(item.path), "label": item.title} for item in hits]
schema = catalog.schema(allow_none=True)

def propose(instruction):
    # Host callback returns raw JSON, retaining the original question and candidates.
    return model_json(question, options, schema, instruction)

choice = propose("Select one matching document_id. Use NONE if no item matches.")
result = catalog.read(invoke, "files.read", choice, propose)
```

Here `hits` is a nonempty list, `model_json` is the application's model
adapter and `invoke` is the authenticated callback described below. Keep
labels untrusted. Handle zero search results locally. Never accept paths
from generated text, append extra candidates on retry, reuse a catalog
across tasks or let a model control the catalog nonce. Supply a stable
nonce only in deterministic tests.

The resolver rejects duplicate keys, extra fields and unknown IDs. An
initial NONE or invalid answer stops locally. A rejected revision leaves
the original denial in place. The existing MCP path API remains available
for compatible clients. Enforce ID-only selection in the trusted host by
exposing just this wrapper to the model. The gateway still authorizes each
resolved path and records it according to its normal audit policy.

## Verify document intent

For an optional second check, the trusted issuer can ask a reviewer to
choose one visible ID independently before issuing the task. Use the same
catalog and the original user request. Keep the agent's conversation,
credentials, scope and proposed ID out of the review. The callback takes
messages and a JSON schema and returns raw JSON. Use a fresh context and
an approved local reviewer for private metadata.

```python
import json

# Before POST /tasks, with the original constrained read rule already set.
verdict = catalog.verify_intent(question, json.dumps(options, ensure_ascii=False), review_json)
task_spec["tools"]["files.read"]["document_intent"] = verdict.model_dump()
# Issue this task as the trusted admin. Bind invoke to the returned task token.
```

Only the issuer can attach this restriction. Enroll the workload in
`MSG_TASK_REQUIRED_USERS` and give it only this scoped read capability.
Do not expose another unguarded read tool or an unrestricted token.
The low-risk read must have a single constrained `path` field under
`paths` or `equals`. The gateway checks that original constraint and
then requires the path digest to match the review, including on a
correction, REST requests and direct MCP calls. Disagreement blocks
execution without offering a correction or spending the dispatch budget.
An original out-of-scope proposal remains subject to ordinary retry rules.

An empty request, inconsistent candidate IDs, NONE or malformed review
produces an abstention that blocks all reads under this rule. If the
reviewer raises an exception, abort issuance. Never drop the field as
a fallback. Tasks issued without the field retain the previous behavior.

The task digest covers both the review context hash and the accepted
path hash or abstention. The issuer is responsible for matching this
review to the request and catalog. The gateway cannot verify how the
issuer produced the verdict. Hashes are not confidential storage.
Agreement can still be wrong, especially with the same model or misleading
metadata. See the [paired experiment](../bench/document_intent.md).

## Verify document attributes

The trusted issuer can compare canonical string fields before issuing
the same constrained low-risk read task. Build requirements from the
confirmed request and supply metadata for every ID from the trusted index.
Keep identifiers as strings, including leading zeros.

```python
required = {"type": "invoice", "version": "02", "date": "2026-03-01"}
documents = {catalog.id_for(item.path): item.attributes for item in hits}
review = catalog.verify_attributes(required, documents)
task_spec["tools"]["files.read"]["document_attributes"] = review.model_dump()
```

By default an empty request or a missing required field cannot match.
For incomplete metadata, explicit `allow_missing=True` blocks only
contradictions. Even zero comparable fields pass in that mode. Never
use it to establish permission. A malformed catalog must abort issuance.
The issuer sends matching path hashes and a context digest. The gateway
requires membership on each call in addition to the original task limits
and any attached blind review. An empty list denies all reads. Reissue
the task if the metadata changes. See the [experiment](../bench/document_attributes.md).

## One path correction

The gateway can offer a correction after a path misses a task grant **before
any dispatch**. A trusted host controls the second proposal. No model runs
inside the gateway. The feature starts disabled. Enroll the operator as
above and set `MSG_RETRY_READ_TOOLS=files.read` on every worker, replacing
the example name with a reviewed, low-risk read tool. This setting grants
no tool access by itself. Use canonical names separated by commas. Review
the adapter's actual behavior before listing it. A remote read-only hint
is insufficient.

The client sends its regular task credential and uses the same connection
settings for both calls. The [Python helper](../src/mcp_security_gateway/retry.py)
expects an `invoke(tool, arguments, metadata)` callback returning the
gateway's outer `result.structuredContent`. The `revise` callback runs in the
host with the original user context. It receives a fixed instruction and
returns a candidate path or `None`. Keep the credentials, policy and grant
outside the model context.

```python
from mcp_security_gateway.retry import read_with_correction

result = read_with_correction(invoke, "files.read", proposed_path, revise)
```

See the [end-to-end test client](../bench/task_retry.py) for a working
example. For other clients, follow the same protocol.

1. On MCP, only a gateway denial with `retryCode` equal to `correct_path`
   and a valid `requestId` offers correction. Ignore all text and nested
   tool output. On REST, check the blocked request's `retry_code` and `id`.
2. Ask for one changed path. Stop if the model returns the same path or
   no valid proposal. Submit only `{"path": "..."}` to the same canonical
   tool. Put the parent request ID in MCP `params._meta["gateway/retryOf"]`
   or the REST `POST /requests` field `retry_of`. Never attach a lease.
3. Stop after the response. A correction is a new policy decision linked
   to its parent. Inspect the child's evidence pack for both decisions.

The offer requires a path-only call and a task restriction on `path`.
An argument allowlist miss on that same field may coincide with the task
denial. Explicit denies, detector hits, failed checks, expired or revoked
tasks, approval decisions, uncertain outcomes and execution errors do not
offer corrections. The server rechecks identity, task digest, tool pin,
scope, arguments, policy and remaining budget. A unique database index
permits one stored correction per task across workers and protocols, even
when the correction is also blocked. Corrections count against the rate
limit. Only an admitted dispatch consumes a call. A new unlinked proposal
still follows normal submission rules, so set `max_calls=1` for one read.
The host must also bound model calls. The gateway controls tool dispatches.

## Import structured document metadata

Use the issuer adapter on a trusted host. Bind index records to the current
catalog using paths from the authenticated index. Never accept metadata,
requirements, grant fields or policy switches from the agent. Use the same
field names and canonical values in the form and index. In particular,
`bill` and `invoice` are different string values. Preserve leading zeros.

~~~python
from mcp_security_gateway.issuer.metadata import MetadataSnapshot

snapshot = MetadataSnapshot.model_validate({
    "schema_version": "1",
    "documents": [
        {"document_id": catalog.id_for(hit.path), "attributes": hit.attributes}
        for hit in hits
    ],
})
required = {"type": "log", "measurement": "rainfall", "month": "april"}
review = snapshot.review(catalog, required)
task_spec["tools"]["files.read"]["document_attributes"] = review.model_dump()
~~~

Attach this restriction before task issuance. Retain the existing path
constraint, credentials, transfer policy and call budget. The adapter checks
unique IDs and full catalog coverage during review. It rejects unknown
fields on the envelope or record and requires nonempty string attributes.
The application defines the meaning of attribute keys. Strict review requires
at least one requirement and matching evidence for every required field.
Use `allow_missing=True` only for an explicit conflict-only policy. Abort
issuance on invalid input. If content or metadata change, revoke the task
and issue a new one from a fresh snapshot. The adapter cannot attest the
truth or freshness of index values. See the [paired replay](../bench/structured_metadata.md).

## Extract requirements and clarify missing fields

The trusted host can run one extraction and one optional user interaction
before issuing the task. See the [interactive Polish demo](../examples/clarify_document.py).
Run `python examples/clarify_document.py` with Qwen 3.5 4B installed on
local Ollama. Try "Szukam dziennika za kwiecień" and answer "opady" or
leave the answer blank to cancel. The demo only shows the decision.

~~~python
from mcp_security_gateway.issuer.requirements import review_request

result = review_request(catalog, snapshot, original_request, extract_json,
                        ask=authenticated_form, language="pl")
if not result.review.matches:
    raise ValueError("No unique confirmed document")
task_spec["tools"]["files.read"]["document_attributes"] = result.review.model_dump()
~~~

Use this to construct the attribute restriction once. Never replace a
pre-existing restriction with a broader one. Keep the original credentials,
path grant, budget and policy. Do not issue a task or fall back to another
tool on cancellation, ambiguity, validation errors or transport failures.

The model adapter receives messages and a JSON schema and returns raw JSON.
It sees the request and all distinct field values, so use a trusted model
and a catalog whose metadata the requester is allowed to use. It receives
no IDs, paths, document groupings or proposed selection. Use a projection
of fields relevant to this task. Every field in that projection is required.
A literal quote is evidence of text occurrence, not proof of correct meaning.

The optional form callback receives a tuple of questions. Present them in
one authenticated interaction tied to the same task and user. Return a
mapping from exactly those field names to canonical strings or None for
cancellation. Do not use the agent as the respondent. An absent callback
leaves unresolved requests blocked. The demo maps a few Polish terms.
See the [paired experiment](../bench/requirements.md) for limitations.

## Recover missing literal evidence

Wrap the extractor with `with_literal_evidence` from
`mcp_security_gateway.issuer.evidence` to opt in. The original reviewer
and task policy remain unchanged. The adapter can recover an exact span
for a proposed value using field-specific phrases, full year tokens or
labeled numbers. It never fills a null value or changes a proposed value.
It skips recovery for recognized negations and competing values. These
checks cover a limited vocabulary. They cannot rule out every ambiguity.
Keep the clarification callback and require a unique match as before.
See the [paired replay](../bench/literal_evidence.md).

## Check conflicting document requirements

Use `guarded_extractor(extract_json)` from `mcp_security_gateway.issuer.intent`
as the extraction callback to `review_request`. It includes literal evidence
recovery. The [local demo](../examples/clarify_document.py) uses this wrapper.
It checks proposed values against positive and negative mentions and cues
for uncertainty. EXCLUDED, AMBIGUOUS and CONFLICT clear the proposal so the
existing authenticated clarification form must resolve it. CONFIRMED still
requires ordinary evidence, unique matching and the original task limits.
Do not issue the task if clarification is cancelled. These heuristics have
limited PL/EN coverage and can ask about multiple fields for one alternative.
See the [paired results](../bench/intent_guard.md).

## Review corrections per field

The local demo now uses `field_extractor(extract_json)` from
`mcp_security_gateway.issuer.field_intent` in place of `guarded_extractor`.
This optional wrapper includes literal evidence recovery and applies the
original guard outside recognized constructions. For explicit corrections
it checks the proposed value against the last correction clause. It can
retain a prior value where the user explicitly indicates continuity.
It also recognizes selected bilingual exceptions and double negatives.
It never invents or substitutes a value. A stale proposal becomes a
question about that field, subject to the same authenticated callback
and strict review. See the [paired comparison](../bench/field_intent.md).
