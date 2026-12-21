# mcp-agent-sentinel reference

[Back to the README](../README.md)

## Explainable risk scoring

Weights sum to 100. Each factor reports its value, contribution and reason in the API
response. **Unknown inputs take the worst-case value.**

| Factor | Weight | 0.0 | → | 1.0 |
|---|---:|---|---|---|
| `data_sensitivity` | 20 | public | internal 0.3 · confidential 0.7 | secret / **unknown** |
| `side_effect` | 20 | none | read 0.2 · write 0.6 | exec / **unknown** |
| `network_egress` | 15 | no egress | | egress / **undeclared** |
| `provenance_trust` | 15 | signed manifest | unsigned 0.6 | **unregistered** |
| `telemetry_gaps` | 15 | all optional telemetry present | fraction missing | manifest hash **and** history missing |
| `session_context` | 15 | clean session | **history unknown** 0.5 | prior sensitive read |

Mandatory telemetry (signature, nonce, token, scopes) is never scored. It fails closed in
R1/R2. Benchmark case **BM-20** shows the scoring on its own: an unsigned community
exec tool with undeclared egress and no manifest or session telemetry triggers no rule,
but scores **86** and is denied.

## Test suite

```text
$ pytest --cov=app --cov=engine
242 passed               coverage: 99% (1138 statements, 17 missed)
```

| File | Tests | Covers |
|---|---:|---|
| `test_detectors.py` | 100 | path traversal, SSRF encodings, shell and SQL injection, including negative cases that must **pass** |
| `test_policy_rules.py` | 49 | R1–R5 positive/negative, scoring arithmetic, missing-telemetry penalty, threshold boundaries 39/40/69/70 |
| `test_gateway_auth.py` | 34 | signatures (tamper, wrong key, path- and token-binding), replay, nonce flood/tamper/expiry/agent-binding, token expiry at exactly 30 s vs 29.999 s, cross-session/agent token theft, immediate session and agent revocation |
| `test_benchmark.py` | 29 | every fixture case, metrics math, the `evaluate.py` quality gate, schema and manifest-pin sync |
| `test_admin_audit.py` | 21 | RBAC (admin vs auditor vs anonymous), audit-chain tamper and deletion detection, no raw secrets in DB or logs, persistence across restart, config validation |
| `test_gateway_policy.py` | 9 | exfil chain across sessions and its time window, review path (202), denied calls kept out of history, drift and injection through HTTP |

Static analysis: `ruff check` ✔ · `ruff format --check` ✔ · `mypy --strict` ✔ (29 files) ·
`bandit` ✔ (0 issues).

## API

| Method & path | Auth | Purpose |
|---|---|---|
| `POST /v1/nonces` | none (active agent id) | issue a single-use nonce; stateless, so nothing to exhaust |
| `POST /v1/sessions` | signed | open a session |
| `POST /v1/capabilities` | signed | mint scoped 30 s token (scopes ⊆ agent's grant) |
| `POST /v1/tools/{tool}/invoke` | signed + bearer token | policy decision: 200 allow / 202 review / 403 deny |
| `POST /admin/agents` | admin | register agent public key + allowed scopes |
| `POST /admin/agents/{id}/revoke` | admin | revoke agent, its sessions and tokens |
| `POST /admin/sessions/{id}/revoke` | admin | revoke session and its tokens |
| `POST /admin/principals` | admin | create admin/auditor API key (shown once) |
| `GET /admin/audit` | admin, auditor | read audit log |
| `GET /admin/audit/verify` | admin, auditor | recompute the hash chain |
| `GET /healthz` | none | liveness + policy version |

Signed requests carry `X-Agent-Id`, `X-Nonce` and `X-Signature` (base64 Ed25519) over:

```text
mcp-agent-sentinel/v1\n{METHOD}\n{path}\n{agent_id}\n{nonce}\n{sha256(body)}\n{sha256(token) | "-"}
```

The optional `X-Tool-Manifest-SHA256` header carries the hash of the tool definition the
MCP server presented, which R5 compares against the reviewed pin.

## Design decisions

- **Verify the signature before burning the nonce.** Otherwise anyone who saw a nonce
  could burn it. A test covers this.
- **Stateless nonce issuance.** The endpoint is unauthenticated, so a per-agent cap would
  let anyone who knows an agent id lock that agent out. Only used nonces are stored.
- **Exfiltration history follows the agent.** A new session does not reset it. The window
  is `SENTINEL_HISTORY_WINDOW_SECONDS` (default 24 h); a read older than that is forgotten.
- **No token cache.** Revocation must be immediate, so token, session and agent state are
  read on every call. One indexed SQLite lookup costs far less than the window a cache
  would open.
- **Store only hashes of bearer secrets.** Tokens and API keys have 256 bits of entropy,
  so SHA-256 is enough; the tests grep the database file and WAL for raw tokens.
- **Hash-chained audit log.** Each entry commits to the previous one. Editing an outcome
  or deleting a row is detected by `/admin/audit/verify`, and tested.
- **Fail closed, and say why.** Unknown scopes, an unregistered tool in history and
  undeclared egress all count against the request. The response lists which factor did
  it.
- **Deterministic engine with no I/O.** No DNS and no filesystem access, so decisions are
  reproducible and the engine runs in about 0.1 ms.

## Project layout

```text
app/        FastAPI gateway: crypto, signed-request auth, RBAC, SQLite store, routes, client SDK
engine/     models (Pydantic v2), detectors, rules R1–R5, scoring, metrics, policy.json registry
fixtures/   benchmark_data.json (20 labeled cases)
schemas/    JSON Schemas generated from the Pydantic models
scripts/    evaluate.py · pin_manifests.py · export_schemas.py
tests/      242 pytest tests
.github/    CI: ruff, mypy, bandit, pip-audit, pytest (3.12 + 3.13), benchmark gate, Docker smoke test
```
