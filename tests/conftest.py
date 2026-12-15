from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.client import SignedAgent
from app.config import Settings
from app.crypto import generate_keypair, new_secret
from app.main import create_app
from engine.policy import PolicyEngine

ALL_SCOPES = [
    "db:read",
    "fs:read",
    "fs:write",
    "net:egress",
    "net:fetch",
    "secrets:read",
    "shell:exec",
    "web:search",
]


class FakeClock:
    """Deterministic clock so expiry boundaries are tested without sleeping."""

    def __init__(self, start: float = 1_800_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@dataclass
class Gateway:
    app: FastAPI
    client: TestClient
    clock: FakeClock
    admin_key: str
    db_path: Path
    engine: PolicyEngine

    @property
    def admin_headers(self) -> dict[str, str]:
        return {"authorization": f"Bearer {self.admin_key}"}

    def register_agent(self, agent_id: str, scopes: list[str] | None = None) -> SignedAgent:
        private_key, public_b64 = generate_keypair()
        response = self.client.post(
            "/admin/agents",
            json={
                "agent_id": agent_id,
                "public_key": public_b64,
                "allowed_scopes": scopes or ALL_SCOPES,
            },
            headers=self.admin_headers,
        )
        assert response.status_code == 201, response.text
        return SignedAgent(http=self.client, agent_id=agent_id, private_key=private_key)

    def manifest(self, tool: str) -> str:
        return self.engine.tools[tool].manifest_sha256


@pytest.fixture
def engine() -> PolicyEngine:
    return PolicyEngine.from_path()


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def make_gateway(
    tmp_path: Path, clock: FakeClock, engine: PolicyEngine
) -> Iterator[Callable[[], Gateway]]:
    admin_key = new_secret()
    db_path = tmp_path / "sentinel.db"
    clients: list[TestClient] = []

    def factory() -> Gateway:
        settings = Settings(db_path=str(db_path), bootstrap_admin_key=admin_key)
        app = create_app(settings, clock=clock, engine=engine)
        client = TestClient(app)
        client.__enter__()
        clients.append(client)
        return Gateway(app, client, clock, admin_key, db_path, engine)

    yield factory
    for client in clients:
        client.__exit__(None, None, None)


@pytest.fixture
def gateway(make_gateway: Callable[[], Gateway]) -> Gateway:
    return make_gateway()


@pytest.fixture
def agent(gateway: Gateway) -> SignedAgent:
    """A registered agent with an open session and a token for every scope."""
    signed = gateway.register_agent("agent-alpha")
    signed.open_session()
    response = signed.request_capability(ALL_SCOPES)
    assert response.status_code == 201, response.text
    return signed
