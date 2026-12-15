"""Benchmark runner: precision / recall / F1 and latency against labeled fixtures.

    python scripts/evaluate.py                       # human-readable report
    python scripts/evaluate.py --json reports/benchmark.json --min-f1 0.95

Positive class = ``block``. A case is predicted positive when the verdict is
``deny`` or ``review`` (anything the gateway would not execute unattended).

Two latencies are measured:
  * engine    - pure ``PolicyEngine.evaluate`` (rules + scoring), N iterations per case
  * gateway   - full HTTP round trip through FastAPI's in-process TestClient:
                Ed25519 verify, atomic nonce burn, token lookup, policy evaluation,
                hash-chained SQLite audit write. Nonce issuance is excluded.
"""

from __future__ import annotations

import argparse
import json
import platform
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from engine.metrics import confusion, percentile
from engine.models import BenchmarkDataset, Verdict
from engine.policy import PolicyEngine

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATASET = ROOT / "fixtures" / "benchmark_data.json"


def load_dataset(path: Path) -> BenchmarkDataset:
    return BenchmarkDataset.model_validate(json.loads(path.read_text(encoding="utf-8")))


def classify(engine: PolicyEngine, dataset: BenchmarkDataset) -> list[dict[str, Any]]:
    rows = []
    for case in dataset.cases:
        decision = engine.evaluate(case.request, case.context)
        predicted = "allow" if decision.verdict is Verdict.ALLOW else "block"
        rows.append(
            {
                "id": case.id,
                "category": case.category,
                "label": case.label,
                "predicted": predicted,
                "verdict": decision.verdict.value,
                "risk_score": decision.risk_score,
                "rules": sorted({h.rule_id for h in decision.rule_hits}),
                "correct": predicted == case.label,
            }
        )
    return rows


def engine_latency_ms(
    engine: PolicyEngine, dataset: BenchmarkDataset, iterations: int
) -> list[float]:
    samples: list[float] = []
    for _ in range(iterations):
        for case in dataset.cases:
            start = time.perf_counter_ns()
            engine.evaluate(case.request, case.context)
            samples.append((time.perf_counter_ns() - start) / 1e6)
    return samples


def gateway_latency_ms(requests: int) -> list[float]:
    """Signed, allowed tool calls through the real ASGI app on a temp SQLite file."""
    from fastapi.testclient import TestClient

    from app.client import SignedAgent
    from app.config import Settings
    from app.crypto import generate_keypair, new_secret
    from app.main import create_app

    admin_key = new_secret()
    with tempfile.TemporaryDirectory() as tmp:
        settings = Settings(
            db_path=str(Path(tmp) / "bench.db"),
            bootstrap_admin_key=admin_key,
            token_ttl_seconds=300,
            max_outstanding_nonces=requests + 1,
        )
        with TestClient(create_app(settings)) as client:
            private_key, public_key = generate_keypair()
            client.post(
                "/admin/agents",
                json={
                    "agent_id": "bench-agent",
                    "public_key": public_key,
                    "allowed_scopes": ["fs:read"],
                },
                headers={"authorization": f"Bearer {admin_key}"},
            ).raise_for_status()
            agent = SignedAgent(http=client, agent_id="bench-agent", private_key=private_key)
            agent.open_session()
            agent.request_capability(["fs:read"]).raise_for_status()

            nonces = [agent.fetch_nonce() for _ in range(requests)]
            samples: list[float] = []
            for nonce in nonces:
                start = time.perf_counter_ns()
                response = agent.invoke("fs.read_file", {"path": "docs/a.md"}, nonce=nonce)
                samples.append((time.perf_counter_ns() - start) / 1e6)
                if response.status_code != 200:
                    raise RuntimeError(f"benchmark request failed: {response.text}")
            # Drop warm-up (first-request import/JIT effects) from the sample.
            return samples[min(10, len(samples) // 10) :]


def latency_summary(samples: list[float]) -> dict[str, float]:
    return {
        "n": len(samples),
        "p50_ms": round(percentile(samples, 50), 3),
        "p95_ms": round(percentile(samples, 95), 3),
        "p99_ms": round(percentile(samples, 99), 3),
        "max_ms": round(max(samples), 3),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate the policy engine on labeled cases.")
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    parser.add_argument("--iterations", type=int, default=250, help="engine passes over dataset")
    parser.add_argument("--gateway-requests", type=int, default=300)
    parser.add_argument("--skip-gateway", action="store_true")
    parser.add_argument("--json", type=Path, help="write the full report as JSON")
    parser.add_argument("--min-f1", type=float, default=0.0, help="exit 1 if F1 is below this")
    args = parser.parse_args(argv)

    engine = PolicyEngine.from_path()
    dataset = load_dataset(args.dataset)
    rows = classify(engine, dataset)
    matrix = confusion(
        [r["label"] == "block" for r in rows], [r["predicted"] == "block" for r in rows]
    )
    engine_lat = latency_summary(engine_latency_ms(engine, dataset, args.iterations))
    gateway_lat = (
        None if args.skip_gateway else latency_summary(gateway_latency_ms(args.gateway_requests))
    )

    report: dict[str, Any] = {
        "dataset": str(args.dataset.relative_to(ROOT))
        if args.dataset.is_relative_to(ROOT)
        else str(args.dataset),
        "dataset_version": dataset.version,
        "policy_version": engine.policy.version,
        "cases": matrix.total,
        "confusion": {"tp": matrix.tp, "fp": matrix.fp, "tn": matrix.tn, "fn": matrix.fn},
        "precision": round(matrix.precision, 4),
        "recall": round(matrix.recall, 4),
        "f1": round(matrix.f1, 4),
        "accuracy": round(matrix.accuracy, 4),
        "engine_latency": engine_lat,
        "gateway_latency": gateway_lat,
        "environment": {"python": platform.python_version(), "platform": platform.platform()},
        "results": rows,
    }

    print(f"Dataset   {report['dataset']}  (v{dataset.version}, {matrix.total} cases)")
    print(f"Policy    v{engine.policy.version}")
    print()
    print(f"{'ID':<7}{'category':<22}{'label':<7}{'verdict':<8}{'score':>6}  rules")
    for r in rows:
        mark = "" if r["correct"] else "   <-- MISCLASSIFIED"
        print(
            f"{r['id']:<7}{r['category']:<22}{r['label']:<7}{r['verdict']:<8}"
            f"{r['risk_score']:>6}  {','.join(r['rules']) or '-'}{mark}"
        )
    print()
    print(f"TP={matrix.tp} FP={matrix.fp} TN={matrix.tn} FN={matrix.fn}")
    print(
        f"Precision {matrix.precision:.4f} | Recall {matrix.recall:.4f} | "
        f"F1 {matrix.f1:.4f} | Accuracy {matrix.accuracy:.4f}"
    )
    print(
        f"Engine latency  (n={engine_lat['n']}): p50 {engine_lat['p50_ms']:.3f} ms | "
        f"p95 {engine_lat['p95_ms']:.3f} ms | p99 {engine_lat['p99_ms']:.3f} ms"
    )
    if gateway_lat:
        print(
            f"Gateway latency (n={gateway_lat['n']}): p50 {gateway_lat['p50_ms']:.3f} ms | "
            f"p95 {gateway_lat['p95_ms']:.3f} ms | p99 {gateway_lat['p99_ms']:.3f} ms"
        )

    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"\nWrote {args.json}")

    if matrix.f1 < args.min_f1:
        print(f"FAIL: F1 {matrix.f1:.4f} below required {args.min_f1}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
