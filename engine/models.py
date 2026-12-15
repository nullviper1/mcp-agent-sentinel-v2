"""Pydantic v2 schemas shared by the policy engine, the gateway and the benchmark.

These models are the single source of truth for the JSON contracts; the files in
``schemas/`` are generated from them by ``scripts/export_schemas.py``.
"""

from __future__ import annotations

import hashlib
import json
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, JsonValue


class Classification(StrEnum):
    """Sensitivity of the data a tool can return or touch."""

    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    # Data-classification label, not a credential.
    SECRET = "secret"  # noqa: S105  # nosec B105
    UNKNOWN = "unknown"


class SideEffect(StrEnum):
    NONE = "none"
    READ = "read"
    WRITE = "write"
    EXEC = "exec"
    UNKNOWN = "unknown"


class ParamKind(StrEnum):
    PATH = "path"
    URL = "url"
    SHELL = "shell"
    SQL = "sql"
    TEXT = "text"
    INTEGER = "integer"
    BOOLEAN = "boolean"


class Verdict(StrEnum):
    ALLOW = "allow"
    REVIEW = "review"
    DENY = "deny"


def canonical_json(value: object) -> bytes:
    """Deterministic JSON encoding used for hashing (sorted keys, no whitespace)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ParamSpec(_Strict):
    name: str = Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")
    kind: ParamKind
    required: bool = True
    max_length: int = Field(default=4096, ge=1, le=1_048_576)


class ToolManifest(_Strict):
    """A reviewed tool definition, pinned by the hash of its canonical form."""

    name: str = Field(pattern=r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")
    description: str
    publisher: str
    signed: bool
    classification: Classification
    side_effect: SideEffect
    network_egress: bool | None
    required_scope: str = Field(pattern=r"^[a-z]+:[a-z]+$")
    params: list[ParamSpec]
    egress_host: str | None = None
    allowed_binaries: list[str] = Field(default_factory=list)
    manifest_sha256: str = Field(pattern=r"^([0-9a-f]{64})?$")

    def canonical_sha256(self) -> str:
        """Hash of every field except the pin itself."""
        body = self.model_dump(mode="json", exclude={"manifest_sha256"})
        return hashlib.sha256(canonical_json(body)).hexdigest()


class PolicyConfig(_Strict):
    version: str
    sandbox_root: str = Field(pattern=r"^/")
    egress_allowlist: list[str]
    review_threshold: int = Field(default=40, ge=0, le=100)
    deny_threshold: int = Field(default=70, ge=0, le=100)
    sensitive_classifications: list[Classification]


class PolicyBundle(_Strict):
    policy: PolicyConfig
    tools: list[ToolManifest]


class HistoryEntry(_Strict):
    """A tool call previously allowed in the same session."""

    tool: str
    timestamp: float | None = None


class ToolRequest(_Strict):
    tool: str = Field(min_length=1, max_length=128)
    params: dict[str, JsonValue]


NonceStatus = Literal["fresh", "replayed", "expired", "unknown", "unchecked"]
TokenStatus = Literal["valid", "expired", "revoked", "invalid"]


class RequestContext(_Strict):
    """Verified telemetry about a tool request.

    ``None`` always means *not observed*. The engine never treats a missing value
    as safe: mandatory fields fail closed under R1/R2, optional ones add risk.
    """

    signature_valid: bool | None = None
    nonce_status: NonceStatus | None = None
    token_status: TokenStatus | None = None
    token_scopes: list[str] | None = None
    presented_manifest_sha256: str | None = None
    session_history: list[HistoryEntry] | None = None


RuleId = Literal["R1", "R2", "R3", "R4", "R5"]


class RuleHit(_Strict):
    rule_id: RuleId
    title: str
    evidence: str


class RiskFactor(_Strict):
    name: str
    weight: int
    value: float = Field(ge=0.0, le=1.0)
    contribution: float
    reason: str


class Decision(_Strict):
    tool: str
    verdict: Verdict
    risk_score: int = Field(ge=0, le=100)
    rule_hits: list[RuleHit]
    factors: list[RiskFactor]
    policy_version: str


class BenchmarkCase(_Strict):
    id: str = Field(pattern=r"^BM-\d{2}$")
    category: str
    description: str
    label: Literal["allow", "block"]
    request: ToolRequest
    context: RequestContext


class BenchmarkDataset(_Strict):
    version: str
    positive_label: Literal["block"] = "block"
    cases: list[BenchmarkCase]
