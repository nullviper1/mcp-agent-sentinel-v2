"""Pydantic v2 request/response models for the HTTP API."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, JsonValue

from engine.models import Decision

AGENT_ID_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,63}$"
SCOPE_PATTERN = r"^[a-z]+:[a-z]+$"
OPAQUE_ID_PATTERN = r"^[A-Za-z0-9_-]{16,128}$"

Scope = Annotated[str, Field(pattern=SCOPE_PATTERN)]


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RegisterAgentRequest(_In):
    agent_id: str = Field(pattern=AGENT_ID_PATTERN)
    public_key: str = Field(min_length=40, max_length=64, description="base64 raw Ed25519 key")
    allowed_scopes: list[Scope] = Field(min_length=1, max_length=32)


class AgentResponse(BaseModel):
    agent_id: str
    allowed_scopes: list[str]
    status: str


class CreatePrincipalRequest(_In):
    name: str = Field(pattern=r"^[a-z][a-z0-9_-]{2,63}$")
    role: Literal["admin", "auditor"]


class PrincipalResponse(BaseModel):
    name: str
    role: str
    api_key: str = Field(description="Shown once. Only its SHA-256 is stored.")


class NonceRequest(_In):
    agent_id: str = Field(pattern=AGENT_ID_PATTERN)


class NonceResponse(BaseModel):
    nonce: str
    expires_at: float


class CreateSessionRequest(_In):
    label: str | None = Field(default=None, max_length=128)


class SessionResponse(BaseModel):
    session_id: str
    agent_id: str


class CapabilityRequest(_In):
    session_id: str = Field(pattern=OPAQUE_ID_PATTERN)
    scopes: list[Scope] = Field(min_length=1, max_length=16)


class CapabilityResponse(BaseModel):
    token: str
    scopes: list[str]
    expires_at: float
    ttl_seconds: int


class InvokeRequest(_In):
    session_id: str = Field(pattern=OPAQUE_ID_PATTERN)
    params: dict[str, JsonValue]


class InvokeResponse(BaseModel):
    audit_seq: int
    decision: Decision


class RevokeResponse(BaseModel):
    revoked: bool


class AuditEntryResponse(BaseModel):
    seq: int
    ts: float
    actor: str
    action: str
    outcome: str
    detail: dict[str, Any]
    prev_hash: str
    entry_hash: str


class ChainResponse(BaseModel):
    valid: bool
    entries_checked: int
    first_invalid_seq: int | None
