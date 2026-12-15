"""RBAC-protected administration API: agents, principals, revocation and audit."""

from __future__ import annotations

import sqlite3
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, Query, status

from app.crypto import decode_public_key
from app.schemas import (
    AGENT_ID_PATTERN,
    OPAQUE_ID_PATTERN,
    AgentResponse,
    AuditEntryResponse,
    ChainResponse,
    CreatePrincipalRequest,
    PrincipalResponse,
    RegisterAgentRequest,
    RevokeResponse,
)
from app.security import fingerprint, require_roles
from app.state import AppState, get_state
from app.store import Principal

router = APIRouter(prefix="/admin", tags=["admin"])

StateDep = Annotated[AppState, Depends(get_state)]
AdminDep = Annotated[Principal, Depends(require_roles("admin"))]
ReaderDep = Annotated[Principal, Depends(require_roles("admin", "auditor"))]


@router.post("/agents", response_model=AgentResponse, status_code=status.HTTP_201_CREATED)
def register_agent(
    payload: RegisterAgentRequest, admin: AdminDep, state: StateDep
) -> AgentResponse:
    try:
        decode_public_key(payload.public_key)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    now = state.clock()
    try:
        state.store.register_agent(
            payload.agent_id, payload.public_key, payload.allowed_scopes, now
        )
    except sqlite3.IntegrityError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, "agent already exists") from exc
    state.store.audit(
        actor=admin.name,
        action="agent.register",
        outcome="ok",
        detail={"agent_id": payload.agent_id, "scopes": sorted(set(payload.allowed_scopes))},
        now=now,
    )
    return AgentResponse(
        agent_id=payload.agent_id,
        allowed_scopes=sorted(set(payload.allowed_scopes)),
        status="active",
    )


@router.post("/agents/{agent_id}/revoke", response_model=RevokeResponse)
def revoke_agent(
    agent_id: Annotated[str, Path(pattern=AGENT_ID_PATTERN)], admin: AdminDep, state: StateDep
) -> RevokeResponse:
    now = state.clock()
    revoked = state.store.revoke_agent(agent_id, now)
    state.store.audit(
        actor=admin.name,
        action="agent.revoke",
        outcome="ok" if revoked else "noop",
        detail={"agent_id": agent_id},
        now=now,
    )
    return RevokeResponse(revoked=revoked)


@router.post("/sessions/{session_id}/revoke", response_model=RevokeResponse)
def revoke_session(
    session_id: Annotated[str, Path(pattern=OPAQUE_ID_PATTERN)], admin: AdminDep, state: StateDep
) -> RevokeResponse:
    now = state.clock()
    revoked = state.store.revoke_session(session_id, now)
    state.store.audit(
        actor=admin.name,
        action="session.revoke",
        outcome="ok" if revoked else "noop",
        detail={"session": fingerprint(session_id)},
        now=now,
    )
    return RevokeResponse(revoked=revoked)


@router.post("/principals", response_model=PrincipalResponse, status_code=status.HTTP_201_CREATED)
def create_principal(
    payload: CreatePrincipalRequest, admin: AdminDep, state: StateDep
) -> PrincipalResponse:
    now = state.clock()
    try:
        api_key = state.store.create_principal(payload.name, payload.role, now)
    except sqlite3.IntegrityError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, "principal already exists") from exc
    state.store.audit(
        actor=admin.name,
        action="principal.create",
        outcome="ok",
        detail={"name": payload.name, "role": payload.role},
        now=now,
    )
    return PrincipalResponse(name=payload.name, role=payload.role, api_key=api_key)


@router.get("/audit", response_model=list[AuditEntryResponse])
def list_audit(
    reader: ReaderDep,
    state: StateDep,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    action: Annotated[str | None, Query(max_length=64)] = None,
) -> list[AuditEntryResponse]:
    entries = state.store.audit_entries(limit, action)
    return [
        AuditEntryResponse(
            seq=e.seq,
            ts=e.ts,
            actor=e.actor,
            action=e.action,
            outcome=e.outcome,
            detail=e.detail,
            prev_hash=e.prev_hash,
            entry_hash=e.entry_hash,
        )
        for e in entries
    ]


@router.get("/audit/verify", response_model=ChainResponse)
def verify_audit(reader: ReaderDep, state: StateDep) -> ChainResponse:
    report = state.store.verify_audit_chain()
    return ChainResponse(
        valid=report.valid,
        entries_checked=report.entries_checked,
        first_invalid_seq=report.first_invalid_seq,
    )
