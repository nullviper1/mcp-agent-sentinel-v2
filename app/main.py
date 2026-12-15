"""FastAPI application factory for the MCP Agent Sentinel gateway."""

from __future__ import annotations

import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response

from app.config import Settings
from app.routes_admin import router as admin_router
from app.routes_agent import router as agent_router
from app.state import AppState, Clock
from app.store import Store
from engine.policy import PolicyEngine

SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}


def create_app(
    settings: Settings | None = None,
    *,
    clock: Clock | None = None,
    engine: PolicyEngine | None = None,
) -> FastAPI:
    settings = settings or Settings.from_env()
    clock = clock or time.time
    store = Store(settings.db_path)
    engine = engine or PolicyEngine.from_path(settings.policy_path)

    if settings.bootstrap_admin_key:
        store.upsert_principal("bootstrap-admin", "admin", settings.bootstrap_admin_key, clock())

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        store.close()

    app = FastAPI(
        title="MCP Agent Sentinel",
        version="0.1.0",
        summary="Runtime capability firewall for AI agents and MCP tool servers",
        lifespan=lifespan,
    )
    app.state.sentinel = AppState(settings=settings, store=store, engine=engine, clock=clock)
    app.include_router(agent_router)
    app.include_router(admin_router)

    @app.middleware("http")
    async def security_headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        response = await call_next(request)
        for header, value in SECURITY_HEADERS.items():
            response.headers.setdefault(header, value)
        return response

    @app.get("/healthz", tags=["ops"])
    def healthz() -> dict[str, str]:
        return {"status": "ok", "policy_version": engine.policy.version}

    return app


def build_default_app() -> FastAPI:
    """Entry point for ``uvicorn app.main:build_default_app --factory``."""
    return create_app(Settings.from_env())
