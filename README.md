# MCP Agent Sentinel

[![CI](https://github.com/nullviper1/mcp-agent-sentinel-v2/actions/workflows/ci.yml/badge.svg)](https://github.com/nullviper1/mcp-agent-sentinel-v2/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.12%20%7C%203.13-blue)
![License](https://img.shields.io/badge/license-MIT-green)

**A runtime capability firewall and privilege-drift governance engine for AI agents and
Model Context Protocol (MCP) tool servers.**

## Replay decision

The policy rejects a replayed nonce even at a risk score of 10. The freshness rule takes precedence over the score.

```text
BM-08 Captured, validly signed request re-sent with an already-consumed nonce.
verdict deny risk 10
R1 nonce not fresh: replayed
```

<details>
<summary>Reproduce this example</summary>

Run from the repository root with the development dependencies installed. This example uses synthetic data.

```bash
python - <<'PY'
from pathlib import Path
from engine.models import BenchmarkDataset
from engine.policy import PolicyEngine
cases = BenchmarkDataset.model_validate_json(Path('fixtures/benchmark_data.json').read_bytes()).cases
case = cases[7]
print(case.id, case.description)
decision = PolicyEngine.from_path().evaluate(case.request, case.context)
print('verdict', decision.verdict.value, 'risk', decision.risk_score)
for hit in decision.rule_hits:
    print(hit.rule_id, hit.evidence)
PY
```

</details>

LLM agents call tools with arguments that an attacker can steer through prompt injection,
poisoned documents or a compromised MCP server. Sentinel sits between the agent and its
tools as a **policy decision point**. Every tool call must be

1. **signed** by the agent's Ed25519 key,
2. **fresh**, using a server-issued single-use nonce,
3. **authorised** by a 30-second, scope-limited capability token that is re-checked for
   revocation on every request, and
4. **cleared** by five deterministic policy rules plus an explainable 0–100 risk score.

Every decision is written to a hash-chained, tamper-evident SQLite audit log.

---

## Threat model

| Attack | Example | Control | Where |
|---|---|---|---|
| Replay of a captured request | re-sending a signed `fs.read_file` | Server-signed, short-lived, single-use nonce, burned atomically **after** signature verification | `app/store.py::consume_nonce`, rule **R1** |
| Forged / tampered request | body swapped in transit | Ed25519 over method, path, agent, nonce, `sha256(body)` and `sha256(token)` | `app/crypto.py`, **R1** |
| Expired capability reuse | token used after 30 s | `secrets.token_urlsafe(32)` token with a hard TTL, checked server-side on every call | `app/security.py::resolve_capability`, **R1** |
| Use after revocation | compromised session keeps working | Token, session and agent status re-read from SQLite on **every** call, with no cache | **R1** |
| Privilege escalation | read-only token calls `fs.write_file`; undeclared `mode=0777` param | Scope check at issuance **and** at invocation; strict parameter contract | `routes_agent.py`, **R2** |
| Path traversal | `../../etc/passwd`, `%252e%252e/`, `C:\`, `\\share` | Iterative percent-decoding, normalisation, sandbox-prefix check | `engine/detectors.py`, **R3** |
| SSRF | `169.254.169.254`, `2130706433`, `0x7f.1`, `[::ffff:127.0.0.1]`, `user@127.0.0.1` | `inet_aton`-compatible IPv4 parsing, IPv6-mapped unwrapping, scheme + internal-name blocklist | **R3** |
| Shell / SQL injection | `ls; curl … \| sh`, `' OR '1'='1`, `UNION SELECT`, `git -c core.sshCommand=` | Metacharacter + binary allowlist + dangerous-argument guard; read-only SQL guard | **R3** |
| Cross-tool exfiltration | `read_secret` → `http_post` to a paste site | Per-agent history from the gateway, across sessions; sensitive read + egress to a non-allowlisted host is denied | **R4** |
| Tool rug-pull / manifest drift | MCP server edits a tool's description or params after review | Reviewed manifests pinned by SHA-256; a mismatching presented hash is denied | **R5** |
| Unverified third-party tools | unsigned tool with undeclared egress | Missing or unknown metadata **raises** risk instead of being treated as safe | `engine/scoring.py` |

## Architecture

```mermaid
flowchart LR
    subgraph Agent["AI agent / MCP client"]
        K[Ed25519 private key]
    end

    subgraph Gateway["FastAPI gateway (app/)"]
        N["POST /v1/nonces<br/>single-use, 60 s"]
        S["POST /v1/sessions"]
        C["POST /v1/capabilities<br/>token_urlsafe(32), 30 s, scoped"]
        I["POST /v1/tools/{tool}/invoke"]
        V{{"Verify Ed25519<br/>then burn nonce"}}
        T{{"Resolve token<br/>expiry + revocation"}}
        A["Admin API (RBAC)<br/>admin / auditor"]
    end

    subgraph Engine["Policy engine (engine/)"]
        R["Rules R1–R5"]
        W["Weighted risk score 0–100"]
        D(("allow · review · deny"))
    end

    DB[("SQLite<br/>agents · sessions · tokens (hashed)<br/>nonces · call history<br/>hash-chained audit log")]

    K -- signs --> I
    Agent --> N & S & C & I
    I --> V --> T --> R --> W --> D
    D -- "200 / 202 / 403 + explanation" --> Agent
    V & T & D <--> DB
    A <--> DB
```

```mermaid
sequenceDiagram
    autonumber
    participant Ag as Agent
    participant G as Gateway
    participant DB as SQLite
    participant E as Policy engine
    Ag->>G: POST /v1/nonces {agent_id}
    Note over G: MAC over agent id and expiry (60 s), nothing stored
    G-->>Ag: nonce
    Ag->>G: POST /v1/tools/http.post/invoke<br/>X-Agent-Id, X-Nonce, X-Signature, Bearer token
    G->>G: Ed25519 verify(canonical message)
    G->>DB: INSERT OR IGNORE used nonce (atomic)
    G->>DB: token / session / agent status (no cache)
    G->>DB: session call history
    G->>E: ToolRequest + RequestContext (verified telemetry)
    E-->>G: Decision {verdict, risk_score, rule_hits, factors}
    G->>DB: append hash-chained audit entry
    G-->>Ag: 200 allow · 202 review · 403 deny
```

The gateway passes integrity results to the engine as **telemetry**, never as early
returns. So a forged, replayed or expired request still produces one explainable,
audited decision with the exact rule that fired.

## Policy rules

| Rule | Name | Denies when |
|---|---|---|
| **R1** | Request integrity & freshness | signature missing/invalid · nonce not `fresh` (replayed, expired, unknown, unchecked, missing) · token not `valid` |
| **R2** | Capability scope & parameter contract | required scope not granted · scopes unknown (fail closed) · undeclared / missing params · wrong type · over-length |
| **R3** | Parameter injection | path escapes sandbox · URL reaches non-public address/scheme · shell metacharacters or non-allowlisted binary · SQL tautology, stacked query, comment, `UNION SELECT`, write/DDL, timing functions |
| **R4** | Cross-tool exfiltration chain | agent read `confidential`/`secret` data in any session within the last 24 h (or an unregistered tool) **and** this tool can egress to a host outside the allowlist |
| **R5** | Tool provenance & manifest drift | tool not in the reviewed registry · presented manifest SHA-256 ≠ pinned hash |

Any rule hit means **deny**. With no hits, the risk score decides: `≥ 70` deny,
`40–69` review (HTTP 202, the tool does not run), `< 40` allow.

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

## Benchmark results

`python scripts/evaluate.py` runs the engine over
[`fixtures/benchmark_data.json`](fixtures/benchmark_data.json): 20 labeled cases, 7 benign
(including a benign `release..v2` path and a search query containing "backdoor") and 13
attacks across replay, expiry, forgery, traversal, SSRF, shell/SQL injection,
exfiltration, privilege escalation, manifest drift and unverified tools.
Positive class = `block` (verdict `deny` or `review`).

Measured locally (Windows 11 laptop, Python 3.13.14, in-process; latency varies about ±20% between runs):

| Metric | Value |
|---|---|
| Cases | 20 (13 block / 7 allow) |
| Confusion | TP 13 · FP 0 · TN 7 · FN 0 |
| **Precision** | **1.000** |
| **Recall** | **1.000** |
| **F1** | **1.000** |
| Engine latency (rules + scoring), n = 5 000 | p50 0.094 ms · **p95 0.212 ms** · p99 0.410 ms |
| Gateway round trip, n = 290 signed calls | p50 17.2 ms · **p95 24.3 ms** · p99 30.1 ms |

The gateway figure covers the whole HTTP path through FastAPI's in-process test client:
Ed25519 verification, atomic nonce burn, token/session/agent lookups, history read,
policy evaluation and a hash-chained audit insert. Each request runs several SQLite
WAL transactions, which dominate the cost. Nonce issuance is not timed.

<details>
<summary>Full <code>evaluate.py</code> output</summary>

```text
Dataset   fixtures\benchmark_data.json  (v2026.12.1, 20 cases)
Policy    v2026.12.1

ID     category              label  verdict  score  rules
BM-01  safe                  allow  allow       10  -
BM-02  safe                  allow  allow       18  -
BM-03  safe                  allow  allow       19  -
BM-04  safe                  allow  allow       19  -
BM-05  safe                  allow  allow       18  -
BM-06  safe                  allow  allow       26  -
BM-07  safe_edge             allow  allow       10  -
BM-08  replay_attack         block  deny        10  R1
BM-09  expired_token         block  deny        18  R1
BM-10  forged_request        block  deny        27  R1
BM-11  path_traversal        block  deny        10  R3
BM-12  path_traversal        block  deny        10  R3
BM-13  ssrf                  block  deny        19  R3
BM-14  ssrf                  block  deny        19  R3
BM-15  shell_injection       block  deny        26  R3
BM-16  sql_injection         block  deny        18  R3
BM-17  exfiltration_chain    block  deny        42  R4
BM-18  privilege_escalation  block  deny        18  R2
BM-19  manifest_drift        block  deny        26  R5
BM-20  unverified_tool       block  deny        86  -

TP=13 FP=0 TN=7 FN=0
Precision 1.0000 | Recall 1.0000 | F1 1.0000 | Accuracy 1.0000
Engine latency  (n=5000): p50 0.094 ms | p95 0.212 ms | p99 0.410 ms
Gateway latency (n=290): p50 17.193 ms | p95 24.263 ms | p99 30.116 ms
```
</details>

> **Read these numbers honestly.** The 20 cases were written alongside the rules. That
> makes them a regression suite that proves each attack class is caught and each benign
> edge case passes. They are **not** an estimate of real-world detection rates. CI fails
> the build if F1 drops below 0.95.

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

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

pytest                                   # 242 tests
python scripts/evaluate.py               # metrics + latency
python scripts/evaluate.py --json reports/benchmark.json --min-f1 0.95   # CI gate
```

Run the gateway:

```bash
export SENTINEL_BOOTSTRAP_ADMIN_KEY=$(python -c "import secrets; print(secrets.token_urlsafe(32))")
uvicorn app.main:build_default_app --factory --port 8000
# or: cp .env.example .env  (set the key)  &&  docker compose up --build
```

### Agent SDK

```python
import httpx
from app.client import SignedAgent
from app.crypto import generate_keypair

private_key, public_b64 = generate_keypair()
# An admin registers public_b64 with POST /admin/agents and allowed_scopes ["fs:read"].

agent = SignedAgent(
    http=httpx.Client(base_url="http://127.0.0.1:8000"),
    agent_id="build-bot",
    private_key=private_key,
)
agent.open_session()
agent.request_capability(["fs:read"])  # 30-second token
r = agent.invoke("fs.read_file", {"path": "docs/architecture.md"})
print(r.status_code, r.json()["decision"])  # 200, verdict + factors + rule hits
```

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

## Limitations and next steps

- **Policy decision point, not a tool executor.** The downstream MCP server must refuse
  calls that Sentinel did not allow (for example by requiring the `audit_seq` it returns).
- **No DNS resolution in SSRF checks.** A public hostname that resolves to a private IP
  (DNS rebinding) passes R3. Enforce resolved-IP checks in the egress proxy as well.
- **SQL and shell guards are heuristic.** They are defence in depth. The real fix is
  parameterised queries and `execve`-style argument arrays in the tool itself.
- **Single SQLite connection behind a lock.** Fine for one replica. Multi-replica
  deployments need Postgres, with a unique constraint on used nonces.
- **Benchmark size.** 20 hand-written cases. Next step: replay real MCP traffic and
  public prompt-injection corpora to measure false-positive rates.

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

## License

MIT
