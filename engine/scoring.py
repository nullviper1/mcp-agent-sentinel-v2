"""Explainable 0-100 weighted risk scoring.

Each factor maps an observation to a value in ``[0, 1]``; its contribution is
``weight * value`` and the weights sum to 100, so the score is the sum of the
contributions. Unknown or unverified inputs take the *worst-case* value for that
factor instead of being treated as safe.
"""

from __future__ import annotations

from engine.models import (
    Classification,
    PolicyConfig,
    RequestContext,
    RiskFactor,
    SideEffect,
    ToolManifest,
    Verdict,
)

WEIGHTS: dict[str, int] = {
    "data_sensitivity": 20,
    "side_effect": 20,
    "network_egress": 15,
    "provenance_trust": 15,
    "telemetry_gaps": 15,
    "session_context": 15,
}

_SENSITIVITY: dict[Classification, float] = {
    Classification.PUBLIC: 0.0,
    Classification.INTERNAL: 0.3,
    Classification.CONFIDENTIAL: 0.7,
    Classification.SECRET: 1.0,
    Classification.UNKNOWN: 1.0,
}

_SIDE_EFFECT: dict[SideEffect, float] = {
    SideEffect.NONE: 0.0,
    SideEffect.READ: 0.2,
    SideEffect.WRITE: 0.6,
    SideEffect.EXEC: 1.0,
    SideEffect.UNKNOWN: 1.0,
}

# Telemetry that is useful but not mandatory. Mandatory telemetry (signature,
# nonce, token, scopes) fails closed in R1/R2 instead of being scored.
SOFT_TELEMETRY = ("presented_manifest_sha256", "session_history")


def _factor(name: str, value: float, reason: str) -> RiskFactor:
    weight = WEIGHTS[name]
    return RiskFactor(
        name=name,
        weight=weight,
        value=value,
        contribution=round(weight * value, 2),
        reason=reason,
    )


def score_factors(
    tool: ToolManifest | None,
    ctx: RequestContext,
    sensitive_history: bool,
) -> list[RiskFactor]:
    """Compute every risk factor for a request. Pure and deterministic."""
    factors: list[RiskFactor] = []

    if tool is None:
        factors.append(_factor("data_sensitivity", 1.0, "unregistered tool: sensitivity unknown"))
        factors.append(_factor("side_effect", 1.0, "unregistered tool: side effects unknown"))
        factors.append(_factor("network_egress", 1.0, "unregistered tool: egress unknown"))
        factors.append(_factor("provenance_trust", 1.0, "tool is not in the reviewed registry"))
    else:
        factors.append(
            _factor(
                "data_sensitivity",
                _SENSITIVITY[tool.classification],
                f"classification={tool.classification.value}",
            )
        )
        factors.append(
            _factor(
                "side_effect",
                _SIDE_EFFECT[tool.side_effect],
                f"side_effect={tool.side_effect.value}",
            )
        )
        if tool.network_egress is None:
            factors.append(_factor("network_egress", 1.0, "egress capability undeclared"))
        else:
            factors.append(
                _factor(
                    "network_egress",
                    1.0 if tool.network_egress else 0.0,
                    f"network_egress={str(tool.network_egress).lower()}",
                )
            )
        if tool.signed:
            factors.append(_factor("provenance_trust", 0.0, f"signed by {tool.publisher}"))
        else:
            factors.append(
                _factor("provenance_trust", 0.6, f"unsigned manifest from {tool.publisher}")
            )

    missing = [name for name in SOFT_TELEMETRY if getattr(ctx, name) is None]
    factors.append(
        _factor(
            "telemetry_gaps",
            len(missing) / len(SOFT_TELEMETRY),
            f"missing: {', '.join(missing)}" if missing else "all optional telemetry present",
        )
    )

    if ctx.session_history is None:
        factors.append(_factor("session_context", 0.5, "session history unknown"))
    elif sensitive_history:
        factors.append(_factor("session_context", 1.0, "session already read sensitive data"))
    else:
        factors.append(_factor("session_context", 0.0, "no sensitive reads in session"))

    return factors


def total_score(factors: list[RiskFactor]) -> int:
    return max(0, min(100, round(sum(f.contribution for f in factors))))


def verdict_for(score: int, has_rule_hits: bool, policy: PolicyConfig) -> Verdict:
    """Any deterministic rule hit denies; otherwise thresholds decide."""
    if has_rule_hits or score >= policy.deny_threshold:
        return Verdict.DENY
    if score >= policy.review_threshold:
        return Verdict.REVIEW
    return Verdict.ALLOW
