"""Agent-facing API: nonces, sessions, capability tokens and tool invocation."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ValidationError

from app.schemas import (
    CapabilityRequest,
    CapabilityResponse,
    CreateSessionRequest,
    InvokeRequest,
    InvokeResponse,
    NonceRequest,
    NonceResponse,
    SessionResponse,
)
from app.security import (
    SignatureCheck,
    bearer_token,
    fingerprint,
    resolve_capability,
    verify_signed_request,
)
from app.state import AppState, get_state
from app.store import Agent
from engine.models import HistoryEntry, RequestContext, ToolRequest, Verdict

router = APIRouter(prefix="/v1", tags=["agent"])

StateDep = Annotated[AppState, Depends(get_state)]
MAX_MANIFEST_HEADER = 128
_VERDICT_STATUS = {
    Verdict.ALLOW: status.HTTP_200_OK,
    Verdict.REVIEW: status.HTTP_202_ACCEPTED,
    Verdict.DENY: status.HTTP_403_FORBIDDEN,
}


def _parse[ModelT: BaseModel](model: type[ModelT], body: bytes) -> ModelT:
    try:
        return model.model_validate_json(body or b"{}")
    except ValidationError as exc:
        raise RequestValidationError(exc.errors(include_url=False)) from exc


def _require_agent(state: AppState, check: SignatureCheck, action: str) -> Agent:
    if check.authenticated and check.agent is not None:
        return check.agent
    state.store.audit(
        actor=check.agent_id or "anonymous",
        action=action,
        outcome="denied",
        detail={"reason": check.failure or "unauthenticated"},
        now=state.clock(),
    )
    # Deliberately generic: the audit log carries the precise reason.
    raise HTTPException(status.HTTP_401_UNAUTHORIZED, "request authentication failed")


@router.post("/nonces", response_model=NonceResponse)
def issue_nonce(payload: NonceRequest, state: StateDep) -> NonceResponse:
    """Issue a single-use, short-lived freshness nonce for the next signed request."""
    agent = state.store.get_agent(payload.agent_id)
    if agent is None or agent.status != "active":
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "agent not eligible")
    issued = state.store.issue_nonce(
        payload.agent_id,
        state.clock(),
        state.settings.nonce_ttl_seconds,
        state.settings.max_outstanding_nonces,
    )
    if issued is None:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "too many outstanding nonces")
    nonce, expires_at = issued
    return NonceResponse(nonce=nonce, expires_at=expires_at)


@router.post("/sessions", response_model=SessionResponse, status_code=status.HTTP_201_CREATED)
async def create_session(request: Request, state: StateDep) -> SessionResponse:
    body = await request.body()
    _parse(CreateSessionRequest, body)
    check = verify_signed_request(request, body, state, bearer=None)
    agent = _require_agent(state, check, "session.create")
    session_id = state.store.create_session(agent.agent_id, state.clock())
    state.store.audit(
        actor=agent.agent_id,
        action="session.create",
        outcome="ok",
        detail={"session": fingerprint(session_id)},
        now=state.clock(),
    )
    return SessionResponse(session_id=session_id, agent_id=agent.agent_id)


@router.post(
    "/capabilities", response_model=CapabilityResponse, status_code=status.HTTP_201_CREATED
)
async def issue_capability(request: Request, state: StateDep) -> CapabilityResponse:
    """Mint a 30-second capability token limited to a subset of the agent's scopes."""
    body = await request.body()
    payload = _parse(CapabilityRequest, body)
    check = verify_signed_request(request, body, state, bearer=None)
    agent = _require_agent(state, check, "capability.issue")
    now = state.clock()

    session = state.store.get_session(payload.session_id)
    if session is None or session.agent_id != agent.agent_id or session.revoked_at:
        state.store.audit(
            actor=agent.agent_id,
            action="capability.issue",
            outcome="denied",
            detail={
                "reason": "session invalid or revoked",
                "session": fingerprint(payload.session_id),
            },
            now=now,
        )
        raise HTTPException(status.HTTP_403_FORBIDDEN, "session invalid or revoked")

    escalated = sorted(set(payload.scopes) - set(agent.allowed_scopes))
    if escalated:
        state.store.audit(
            actor=agent.agent_id,
            action="capability.issue",
            outcome="denied",
            detail={"reason": "scope escalation", "scopes": escalated},
            now=now,
        )
        raise HTTPException(status.HTTP_403_FORBIDDEN, f"scopes not permitted: {escalated}")

    ttl = state.settings.token_ttl_seconds
    token, expires_at = state.store.issue_token(
        session.session_id, agent.agent_id, payload.scopes, now, ttl
    )
    state.store.audit(
        actor=agent.agent_id,
        action="capability.issue",
        outcome="ok",
        detail={"token": fingerprint(token), "scopes": sorted(set(payload.scopes)), "ttl": ttl},
        now=now,
    )
    return CapabilityResponse(
        token=token, scopes=sorted(set(payload.scopes)), expires_at=expires_at, ttl_seconds=ttl
    )


@router.post(
    "/tools/{tool_name}/invoke",
    response_model=InvokeResponse,
    responses={202: {"model": InvokeResponse}, 403: {"model": InvokeResponse}},
)
async def invoke_tool(
    tool_name: Annotated[str, Path(min_length=3, max_length=128, pattern=r"^[a-z0-9_.]+$")],
    request: Request,
    state: StateDep,
) -> JSONResponse:
    """Policy decision point for one tool call.

    Integrity, freshness and revocation are verified here and handed to the policy
    engine as telemetry, so every outcome, including authentication failures,
    produces one explainable, audited decision.
    """
    body = await request.body()
    payload = _parse(InvokeRequest, body)
    bearer = bearer_token(request)

    check = verify_signed_request(request, body, state, bearer)
    token = resolve_capability(state, bearer, check.agent_id, payload.session_id)

    history: list[HistoryEntry] = []
    session = state.store.get_session(payload.session_id)
    if session is not None and session.agent_id == check.agent_id:
        history = [
            HistoryEntry(tool=tool, timestamp=ts)
            for tool, ts in state.store.session_history(session.session_id)
        ]

    presented = request.headers.get("x-tool-manifest-sha256")
    ctx = RequestContext(
        signature_valid=check.signature_valid,
        nonce_status=check.nonce_status,
        token_status=token.status,
        token_scopes=token.scopes,
        presented_manifest_sha256=presented[:MAX_MANIFEST_HEADER] if presented else None,
        session_history=history,
    )
    decision = state.engine.evaluate(ToolRequest(tool=tool_name, params=payload.params), ctx)

    now = state.clock()
    if decision.verdict is Verdict.ALLOW:
        state.store.record_call(payload.session_id, tool_name, now)
    seq = state.store.audit(
        actor=check.agent_id or "anonymous",
        action="tool.invoke",
        outcome=decision.verdict.value,
        detail={
            "tool": tool_name,
            "session": fingerprint(payload.session_id),
            "risk_score": decision.risk_score,
            "rules": [f"{hit.rule_id}: {hit.evidence}" for hit in decision.rule_hits],
            "nonce_status": check.nonce_status,
            "token_status": token.status,
        },
        now=now,
    )
    response = InvokeResponse(audit_seq=seq, decision=decision)
    return JSONResponse(
        status_code=_VERDICT_STATUS[decision.verdict], content=response.model_dump(mode="json")
    )
