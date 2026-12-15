"""Deterministic policy rules R1-R5 and the engine that combines them with scoring.

R1  Request integrity & freshness   signature, single-use nonce, live capability token
R2  Capability scope & param contract  scope grant, declared params only, types, sizes
R3  Parameter injection             path traversal, SSRF, shell and SQL injection
R4  Cross-tool exfiltration chain   sensitive read followed by egress to a new host
R5  Tool provenance & manifest drift  registered tool, pinned manifest hash
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from importlib import resources
from pathlib import Path

from pydantic import JsonValue

from engine import detectors
from engine.models import (
    Decision,
    HistoryEntry,
    ParamKind,
    ParamSpec,
    PolicyBundle,
    RequestContext,
    RuleHit,
    RuleId,
    TokenStatus,
    ToolManifest,
    ToolRequest,
)
from engine.scoring import score_factors, total_score, verdict_for

_LIVE: TokenStatus = "valid"

RULE_TITLES: dict[RuleId, str] = {
    "R1": "Request integrity & freshness",
    "R2": "Capability scope & parameter contract",
    "R3": "Parameter injection",
    "R4": "Cross-tool exfiltration chain",
    "R5": "Tool provenance & manifest drift",
}


def _hit(rule_id: RuleId, evidence: str) -> RuleHit:
    return RuleHit(rule_id=rule_id, title=RULE_TITLES[rule_id], evidence=evidence)


def load_bundle(path: str | Path | None = None) -> PolicyBundle:
    """Load a policy bundle from ``path`` or the packaged default."""
    if path is None:
        text = resources.files("engine").joinpath("policy.json").read_text(encoding="utf-8")
    else:
        text = Path(path).read_text(encoding="utf-8")
    return PolicyBundle.model_validate(json.loads(text))


class PolicyEngine:
    """Stateless evaluator: the same request and context always give the same decision."""

    def __init__(self, bundle: PolicyBundle) -> None:
        self.bundle = bundle
        self.policy = bundle.policy
        self.tools: dict[str, ToolManifest] = {tool.name: tool for tool in bundle.tools}
        self._sensitive = set(self.policy.sensitive_classifications)
        self._allowlist = {host.lower() for host in self.policy.egress_allowlist}

    @classmethod
    def from_path(cls, path: str | Path | None = None) -> PolicyEngine:
        return cls(load_bundle(path))

    # ------------------------------------------------------------------ public API

    def evaluate(self, request: ToolRequest, ctx: RequestContext) -> Decision:
        tool = self.tools.get(request.tool)
        sensitive_reads = self._sensitive_reads(ctx.session_history)

        hits: list[RuleHit] = []
        hits.extend(self._r1_integrity(ctx))
        if tool is not None:
            hits.extend(self._r2_scope_and_contract(tool, request, ctx))
            hits.extend(self._r3_injection(tool, request))
            hits.extend(self._r4_exfiltration(tool, request, sensitive_reads))
        hits.extend(self._r5_provenance(request, tool, ctx))
        hits.sort(key=lambda h: h.rule_id)

        factors = score_factors(tool, ctx, sensitive_history=bool(sensitive_reads))
        score = total_score(factors)
        return Decision(
            tool=request.tool,
            verdict=verdict_for(score, bool(hits), self.policy),
            risk_score=score,
            rule_hits=hits,
            factors=factors,
            policy_version=self.policy.version,
        )

    # ----------------------------------------------------------------------- rules

    @staticmethod
    def _r1_integrity(ctx: RequestContext) -> Iterable[RuleHit]:
        if ctx.signature_valid is not True:
            state = "missing" if ctx.signature_valid is None else "invalid"
            yield _hit("R1", f"Ed25519 request signature {state}")
        if ctx.nonce_status != "fresh":
            yield _hit("R1", f"nonce not fresh: {ctx.nonce_status or 'missing'}")
        if ctx.token_status != _LIVE:
            yield _hit("R1", f"capability token {ctx.token_status or 'missing'}")

    def _r2_scope_and_contract(
        self, tool: ToolManifest, request: ToolRequest, ctx: RequestContext
    ) -> Iterable[RuleHit]:
        if ctx.token_scopes is None:
            yield _hit("R2", "capability scopes unavailable (fail closed)")
        elif tool.required_scope not in ctx.token_scopes:
            yield _hit(
                "R2",
                f"scope {tool.required_scope!r} not granted (token has {sorted(ctx.token_scopes)})",
            )

        specs = {spec.name: spec for spec in tool.params}
        undeclared = sorted(set(request.params) - set(specs))
        if undeclared:
            yield _hit("R2", f"undeclared parameters {undeclared} (parameter escalation)")
        for spec in tool.params:
            if spec.name not in request.params:
                if spec.required:
                    yield _hit("R2", f"missing required parameter {spec.name!r}")
                continue
            problem = self._type_problem(spec, request.params[spec.name])
            if problem:
                yield _hit("R2", problem)

    @staticmethod
    def _type_problem(spec: ParamSpec, value: JsonValue) -> str | None:
        if spec.kind is ParamKind.INTEGER:
            if not isinstance(value, int) or isinstance(value, bool):
                return f"parameter {spec.name!r} must be an integer"
            if len(str(value)) > spec.max_length:
                return f"parameter {spec.name!r} exceeds {spec.max_length} digits"
            return None
        if spec.kind is ParamKind.BOOLEAN:
            return None if isinstance(value, bool) else f"parameter {spec.name!r} must be a boolean"
        if not isinstance(value, str):
            return f"parameter {spec.name!r} must be a string"
        if len(value) > spec.max_length:
            return f"parameter {spec.name!r} exceeds {spec.max_length} characters"
        return None

    def _r3_injection(self, tool: ToolManifest, request: ToolRequest) -> Iterable[RuleHit]:
        for spec in tool.params:
            value = request.params.get(spec.name)
            if not isinstance(value, str):
                continue
            evidence: str | None = None
            if spec.kind is ParamKind.PATH:
                evidence = detectors.check_path(value, self.policy.sandbox_root)
                label = "path traversal"
            elif spec.kind is ParamKind.URL:
                evidence = detectors.check_url(value)
                label = "SSRF"
            elif spec.kind is ParamKind.SHELL:
                evidence = detectors.check_shell(value, tool.allowed_binaries)
                label = "shell injection"
            elif spec.kind is ParamKind.SQL:
                evidence = detectors.check_sql(value)
                label = "SQL injection"
            if evidence:
                yield _hit("R3", f"{label} in {spec.name!r}: {evidence}")

    def _r4_exfiltration(
        self, tool: ToolManifest, request: ToolRequest, sensitive_reads: list[str]
    ) -> Iterable[RuleHit]:
        if not sensitive_reads or tool.network_egress is False:
            return
        destinations = self._destinations(tool, request)
        unapproved = sorted(host for host in destinations if host not in self._allowlist)
        if not destinations:
            unapproved = ["<unknown destination>"]
        if unapproved:
            yield _hit(
                "R4",
                f"egress to {unapproved} after sensitive read via {sorted(set(sensitive_reads))}",
            )

    def _r5_provenance(
        self, request: ToolRequest, tool: ToolManifest | None, ctx: RequestContext
    ) -> Iterable[RuleHit]:
        if tool is None:
            yield _hit("R5", f"tool {request.tool!r} is not in the reviewed registry")
            return
        presented = ctx.presented_manifest_sha256
        if presented is not None and presented.lower() != tool.manifest_sha256:
            yield _hit(
                "R5",
                f"manifest drift: presented {presented[:12]}... != pinned "
                f"{tool.manifest_sha256[:12]}... (tool definition changed after review)",
            )

    # --------------------------------------------------------------------- helpers

    def _sensitive_reads(self, history: list[HistoryEntry] | None) -> list[str]:
        if not history:
            return []
        reads: list[str] = []
        for entry in history:
            prior = self.tools.get(entry.tool)
            # An unregistered tool in history is treated as sensitive (fail closed).
            if prior is None or prior.classification in self._sensitive:
                reads.append(entry.tool)
        return reads

    @staticmethod
    def _destinations(tool: ToolManifest, request: ToolRequest) -> set[str]:
        hosts: set[str] = set()
        if tool.egress_host:
            hosts.add(tool.egress_host.lower())
        for spec in tool.params:
            value = request.params.get(spec.name)
            if spec.kind is ParamKind.URL and isinstance(value, str):
                host = detectors.url_host(value)
                hosts.add(host if host else "<unparseable>")
        return hosts
