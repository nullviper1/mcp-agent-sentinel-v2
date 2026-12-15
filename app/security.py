"""Request authentication: Ed25519-signed agent requests and RBAC for admin APIs."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status

from app.crypto import canonical_message, sha256_hex, verify_signature
from app.schemas import AGENT_ID_PATTERN, OPAQUE_ID_PATTERN
from app.state import AppState, get_state
from app.store import Agent, Principal, Role
from engine.models import NonceStatus, TokenStatus

_AGENT_ID_RE = re.compile(AGENT_ID_PATTERN)
_SECRET_RE = re.compile(OPAQUE_ID_PATTERN)


def bearer_token(request: Request) -> str | None:
    header = request.headers.get("authorization", "")
    scheme, _, value = header.partition(" ")
    if scheme.lower() != "bearer" or not value.strip():
        return None
    return value.strip()


def fingerprint(secret: str) -> str:
    """Short, non-reversible identifier for logging a secret-bearing value."""
    return sha256_hex(secret.encode())[:16]


@dataclass(frozen=True)
class SignatureCheck:
    agent_id: str | None
    agent: Agent | None
    signature_valid: bool | None  # None: headers absent
    nonce_status: NonceStatus | None
    failure: str | None

    @property
    def authenticated(self) -> bool:
        return (
            self.signature_valid is True
            and self.nonce_status == "fresh"
            and self.agent is not None
            and self.agent.status == "active"
        )


def verify_signed_request(
    request: Request, body: bytes, state: AppState, bearer: str | None
) -> SignatureCheck:
    """Verify the Ed25519 signature first, then burn the nonce.

    Ordering matters: an attacker without the agent's private key cannot consume
    (and therefore cannot exhaust) that agent's nonces.
    """
    agent_id = request.headers.get("x-agent-id")
    nonce = request.headers.get("x-nonce")
    signature = request.headers.get("x-signature")
    if not agent_id or not nonce or not signature:
        return SignatureCheck(agent_id, None, None, None, "missing signature headers")
    if not _AGENT_ID_RE.fullmatch(agent_id) or not _SECRET_RE.fullmatch(nonce):
        return SignatureCheck(None, None, False, "unchecked", "malformed signature headers")

    agent = state.store.get_agent(agent_id)
    if agent is None:
        return SignatureCheck(agent_id, None, False, "unchecked", "unknown agent")

    message = canonical_message(
        method=request.method,
        path=request.url.path,
        agent_id=agent_id,
        nonce=nonce,
        body=body,
        bearer_token=bearer,
    )
    if not verify_signature(agent.public_key, message, signature):
        return SignatureCheck(agent_id, agent, False, "unchecked", "invalid signature")

    nonce_status = state.store.consume_nonce(agent_id, nonce, state.clock())
    failure = None if nonce_status == "fresh" else f"nonce {nonce_status}"
    if failure is None and agent.status != "active":
        failure = "agent revoked"
    return SignatureCheck(agent_id, agent, True, nonce_status, failure)


@dataclass(frozen=True)
class TokenCheck:
    status: TokenStatus | None
    scopes: list[str] | None


def resolve_capability(
    state: AppState, bearer: str | None, agent_id: str | None, session_id: str
) -> TokenCheck:
    """Check the capability token against the store on *every* call (no caching),
    so revocation of the token, its session or its agent takes effect immediately."""
    if bearer is None:
        return TokenCheck(None, None)
    token = state.store.get_token(bearer)
    if token is None or token.agent_id != agent_id or token.session_id != session_id:
        return TokenCheck("invalid", None)
    session = state.store.get_session(token.session_id)
    agent = state.store.get_agent(token.agent_id)
    if (
        token.revoked
        or session is None
        or session.revoked_at is not None
        or agent is None
        or agent.status != "active"
    ):
        return TokenCheck("revoked", token.scopes)
    if state.clock() >= token.expires_at:
        return TokenCheck("expired", token.scopes)
    return TokenCheck("valid", token.scopes)


def require_roles(*roles: Role) -> Callable[..., Principal]:
    """Dependency factory enforcing RBAC on admin endpoints, auditing every refusal."""

    def dependency(request: Request, state: Annotated[AppState, Depends(get_state)]) -> Principal:
        key = bearer_token(request)
        principal = state.store.principal_by_key(key) if key else None
        if principal is None:
            state.store.audit(
                actor="anonymous",
                action="admin.auth",
                outcome="denied",
                detail={"path": request.url.path, "reason": "missing or unknown API key"},
                now=state.clock(),
            )
            raise HTTPException(
                status.HTTP_401_UNAUTHORIZED,
                "authentication required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        if principal.role not in roles:
            state.store.audit(
                actor=principal.name,
                action="admin.auth",
                outcome="forbidden",
                detail={"path": request.url.path, "role": principal.role},
                now=state.clock(),
            )
            raise HTTPException(status.HTTP_403_FORBIDDEN, "insufficient role")
        return principal

    return dependency
