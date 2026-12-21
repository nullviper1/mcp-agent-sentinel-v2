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

## Benchmark results

`python scripts/evaluate.py` runs the engine over
[`fixtures/benchmark_data.json`](fixtures/benchmark_data.json): 20 labeled cases, 7 benign
(including a benign `release..v2` path and a search query containing "backdoor") and 13
attacks across replay, expiry, forgery, traversal, SSRF, shell/SQL injection,
exfiltration, privilege escalation, manifest drift and unverified tools.
Positive class = `block` (verdict `deny` or `review`).

Measured locally (Windows 11 laptop, Python 3.13.14, in-process; latency varies widely with machine load, gateway p95 was 11 to 18 ms across four runs):

| Metric | Value |
|---|---|
| Cases | 20 (13 block / 7 allow) |
| Confusion | TP 13 · FP 0 · TN 7 · FN 0 |
| **Precision** | **1.000** |
| **Recall** | **1.000** |
| **F1** | **1.000** |
| Engine latency (rules + scoring), n = 5 000 | p50 0.057 ms · **p95 0.089 ms** · p99 0.117 ms |
| Gateway round trip, n = 290 signed calls | p50 8.0 ms · **p95 10.8 ms** · p99 15.0 ms |

The gateway figure covers the whole HTTP path through FastAPI's in-process test client:
Ed25519 verification, atomic nonce burn, token/session/agent lookups, history read,
policy evaluation and a hash-chained audit insert. Each request runs several SQLite
WAL transactions, which dominate the cost. Nonce issuance is not timed.

<details>
<summary>Full <code>evaluate.py</code> output</summary>

```text
C:\Users\Admin\AppData\Local\Temp\claude\s\647160241016\scratchpad\venvs\mcp-agent-sentinel-v2\Lib\site-packages\fastapi\testclient.py:1: StarletteDeprecationWarning: Using `httpx` with `starlette.testclient` is deprecated; install `httpx2` instead.
  from starlette.testclient import TestClient as TestClient  # noqa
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
Engine latency  (n=5000): p50 0.057 ms | p95 0.089 ms | p99 0.117 ms
Gateway latency (n=290): p50 8.034 ms | p95 10.814 ms | p99 14.955 ms
```
</details>

> **Read these numbers honestly.** The 20 cases were written alongside the rules. That
> makes them a regression suite that proves each attack class is caught and each benign
> edge case passes. They are **not** an estimate of real-world detection rates. CI fails
> the build if F1 drops below 0.95.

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

## Reference

Explainable risk scoring, Test suite, API, Design decisions and Project layout are in [docs/reference.md](docs/reference.md).

## License

MIT
