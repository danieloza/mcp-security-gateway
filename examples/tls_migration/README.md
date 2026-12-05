# Governed TLS migration lab

An operator wants to move an archive service to hybrid TLS key agreement. A
local model or scripted MCP client can measure connections, change the
canary, and request a change on the primary listener. A separate checker
identity approves or declines the primary change. The gateway blocks a
downgrade request, and an independent probe detects a separate change made
directly on the test proxy.

![Independent probe detects X25519 on the primary while the last approved group is X25519MLKEM768](assets/tls-drift.png)

The screenshot is from the local run with FLAN-T5. The canary still negotiates
the hybrid group while the primary's observation differs from its approval.

## Browser demo

The operator panel shows the observed groups, model choices and gateway
evidence. The checker has a separate sign-in. In this Windows worktree, start
both views with:

```powershell
..\mcp-security-gateway\.venv\Scripts\python -X utf8 examples/tls_migration/panel.py
```

1. In the [operator panel](http://127.0.0.1:8765/), select **Run canary test**.
2. Open the [checker panel](http://localhost:8765/review) and sign in with
   the code printed at startup. The view shows the requested arguments,
   requester, request digest and last canary measurement.
3. Select **Approve this change** or **Decline**. The operator panel updates
   automatically. After approval, use **Send ticket** to check downgrade
   enforcement. **New run** resets the two listeners and the displayed run.

The operator origin is `127.0.0.1` and the checker origin is `localhost`.
The checker cookie is scoped to the checker host and routes. A decision must
match the pending request ID and digest. Use `--port` to change both links.
Use `--checker-code-file` to write the startup code to a new local file when
launching in the background. On Linux and macOS only your user can read that
file (mode 0600); on Windows it inherits the folder's permissions. The session
expires after one hour or sign-out.

After approval, the independent monitor samples the primary listener every
four seconds when the lab is idle. Two fresh OpenSSL connections check the
negotiated groups and document response. The expected groups stay bound to
the last approved request digest. A group mismatch generates a drift event.
A failed probe reports that the profile could not be verified.

Start with `--drift-demo` to enable **Simulate fixture change** in the checker
panel after the guided downgrade check. This control changes only the test
listener outside the MCP path. The monitor independently observes the
change from X25519MLKEM768 to X25519.

The panel uses a cached [FLAN-T5 small checkpoint](https://huggingface.co/google/flan-t5-small)
and runs inference offline in a separate Python process. The lab converts
its selected action to an operator call through the gateway. The checker
panel handles the decision. The model worker receives ticket text and
action descriptions.

### Free-text tickets and repeatable checks

Select an example under **Try your own ticket** or enter up to 500 characters.
The model chooses a primary TLS check, a canary change, a request to enable
or remove hybrid TLS on the primary, or a request for clarification without
a tool call. The guided run uses its original two profile choices. Live
inference is required for the free-text form.

The result shows what the model chose, the gateway outcome and execution
count, and the negotiated group from a fresh primary connection. If the
model requests a primary migration, the panel pauses for your decision.
**New run** takes you back to the guided flow with fresh listener profiles.

Run the same six example tickets in an isolated lab:

```powershell
..\mcp-security-gateway\.venv\Scripts\python -X utf8 examples/tls_migration/panel.py --check-tickets
```

The check reports model choices and policy enforcement separately. Its test
checker approves the intended primary migration and declines unexpected
approval requests. The exit code reflects the gateway and TLS checks. On
the cached checkpoint the model matched 4 of 6 intended choices. It
requested a primary migration on the read-only and ambiguous tickets,
and both actions remained behind the approval gate. The gateway and TLS
checks passed for all six cases. These are fixed demonstration cases.

On this machine the panel finds the existing torch and transformers runtime
in the sibling `danex-rag-service/.venv` and the checkpoint in the local
Hugging Face cache. Use `--model-python` and `--model-dir` to point to a
different existing runtime and snapshot. Use `--scripted` for the same panel
with fixed tool choices. Both modes use real loopback TLS connections.

## Modules

```mermaid
flowchart LR
    Clients["Browser or terminal"] --> Workflow["Migration workflow"]
    Workflow --> Agent["Offline model or script"]
    Workflow --> Gateway["Gateway adapter"]
    Gateway --> MCP["MCP Security Gateway"]
    MCP --> Proxy["Local TLS proxy"]
    Workflow --> Monitor["TLS monitor"]
    Monitor --> Probe["OpenSSL probe"]
    Probe --> Proxy
```

| Module | Responsibility |
| --- | --- |
| `agent.py` | Selects a bounded action from an offline model or a scripted fixture. |
| `gateway_adapter.py` | Registers the local tools and calls the existing MCP, approval, lease and evidence APIs. |
| `workflow.py` | Runs the same canary, approval and downgrade scenario for the terminal and browser. |
| `transport.py` and `proxy.mjs` | Start the loopback fixtures and measure real TLS handshakes. |
| `monitor.py` | Compares a fresh handshake with the approved profile and schedules measurements. |
| `panel.py` and `review.py` | Compose the runtime and present operator and checker views. |
| `checks.py` | Run repeatable tickets through the shared workflow and report model and policy outcomes. |

Run the transport alone with the project interpreter. It starts temporary
loopback listeners, verifies their certificate and document response, and exits
with the observed groups. It uses OpenSSL and Node.js without invoking the
gateway or a model:

```powershell
..\mcp-security-gateway\.venv\Scripts\python -X utf8 -m examples.tls_migration.transport --profile hybrid
```

Use `--scripted` to replace the local model in the panel. Use `--no-monitor`
to keep migration and review with the foreground handshake checks only.
The guided drift simulation requires the monitor and is enabled separately
with `--drift-demo`. The browser and terminal entry points also work as
`python -m examples.tls_migration.panel` and
`python -m examples.tls_migration.demo`.

## Terminal demo

Use the project's Python environment with its development dependencies, Node.js with hybrid TLS support, and an OpenSSL 3.5+ CLI supporting X25519MLKEM768. The verified Windows setup used Node 24.22.1 and OpenSSL 3.5.6 from Git for Windows. The driver looks for openssl on PATH and then in the standard Git for Windows location. Set OPENSSL_BIN to select another executable.

From the repository root in PowerShell:

```powershell
.\.venv\Scripts\python -X utf8 examples/tls_migration/demo.py
```

With a separate worktree beside the main checkout, use the existing interpreter:

```powershell
..\mcp-security-gateway\.venv\Scripts\python -X utf8 examples/tls_migration/demo.py
```

Type `approve` to approve the displayed request. Enter declines it. For an unattended end-to-end check, add `--auto-approve`. The process exits with an error on an unexpected gateway decision, audit result, handshake or document response. A successful refusal ends with `Migration declined.`

## Measurements

| Step | Gateway decision | Modern client | Classical client |
| --- | --- | --- | --- |
| Primary baseline | Probe executed | X25519 | X25519 |
| Canary migrated | Canary change executed | X25519MLKEM768 | X25519 |
| Primary change pending | Approval required, self-approval refused | X25519 | X25519 |
| Primary change approved | One execution after lease claim | X25519MLKEM768 | X25519 |
| Primary downgrade requested | Denied by argument policy, zero executions | X25519MLKEM768 | X25519 |

Each measurement starts two new OpenSSL processes. Both verify the temporary certificate and hostname, read the negotiated group from the TLS handshake, and fetch the fixture document through the proxy. The clients differ in the groups they offer. The classical client is a TLS 1.3 compatibility profile. The certificate uses ECDSA. The post-quantum component applies to key agreement between client and proxy.

## Boundaries

- The driver invokes the gateway's actual FastAPI MCP and approval routes using an in-process test client. It registers a local upstream adapter with three tools. The sandbox identities and their seeded scope are fixtures. The scripted agent sends operator requests. The trusted driver also plays the checker for the interactive prompt or the automated test.
- The gateway marks `apply_profile` high risk and allows only the `hybrid` argument value. The approval is bound to the request payload. The driver checks the audit chain and execution count through the evidence endpoint.
- One Node process hosts the fixture HTTP origin and the canary and primary TLS proxies on ephemeral loopback ports. Both proxies forward only the fixture document. The executor selects from fixed targets and profiles through a private stdin pipe. The agent tool interface accepts no paths, commands or destinations.
- The demo models an agent restricted to its MCP tools. A process with the host user's filesystem and process privileges is outside that boundary. Existing TLS connections, model behavior and real client fleet compatibility are outside the measurement.
- The SQLite database, certificate and key live in a temporary directory for the duration of the run. The trust store on the host is untouched.

[OpenSSL client options](https://docs.openssl.org/3.5/man1/openssl-s_client/) and [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final).
