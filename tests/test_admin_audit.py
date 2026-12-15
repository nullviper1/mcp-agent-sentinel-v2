"""RBAC on admin endpoints, tamper-evident audit chain and SQLite persistence."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from contextlib import closing

import pytest

from app.client import SignedAgent
from app.config import Settings
from app.crypto import generate_keypair
from tests.conftest import Gateway


def _auth(key: str) -> dict[str, str]:
    return {"authorization": f"Bearer {key}"}


# ----------------------------------------------------------------------------- RBAC


@pytest.mark.parametrize("headers", [{}, _auth("wrong-key-" + "x" * 40), {"authorization": "x"}])
def test_admin_endpoints_require_valid_key(gateway: Gateway, headers: dict[str, str]) -> None:
    _, public_key = generate_keypair()
    response = gateway.client.post(
        "/admin/agents",
        json={"agent_id": "agent-x", "public_key": public_key, "allowed_scopes": ["fs:read"]},
        headers=headers,
    )
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


def test_auditor_can_read_but_not_administer(gateway: Gateway) -> None:
    created = gateway.client.post(
        "/admin/principals",
        json={"name": "soc-auditor", "role": "auditor"},
        headers=gateway.admin_headers,
    )
    assert created.status_code == 201
    auditor = _auth(created.json()["api_key"])

    assert gateway.client.get("/admin/audit", headers=auditor).status_code == 200
    assert gateway.client.get("/admin/audit/verify", headers=auditor).status_code == 200

    _, public_key = generate_keypair()
    forbidden = [
        gateway.client.post(
            "/admin/agents",
            json={"agent_id": "agent-y", "public_key": public_key, "allowed_scopes": ["fs:read"]},
            headers=auditor,
        ),
        gateway.client.post("/admin/agents/agent-y/revoke", headers=auditor),
        gateway.client.post("/admin/sessions/" + "s" * 43 + "/revoke", headers=auditor),
        gateway.client.post(
            "/admin/principals", json={"name": "evil", "role": "admin"}, headers=auditor
        ),
    ]
    assert [r.status_code for r in forbidden] == [403, 403, 403, 403]


def test_rbac_refusals_are_audited(gateway: Gateway) -> None:
    gateway.client.get("/admin/audit")  # anonymous
    entries = gateway.client.get(
        "/admin/audit", params={"action": "admin.auth"}, headers=gateway.admin_headers
    ).json()
    assert entries[0]["outcome"] == "denied"
    assert entries[0]["actor"] == "anonymous"


def test_duplicate_agent_and_principal_conflict(gateway: Gateway) -> None:
    gateway.register_agent("agent-dup")
    _, public_key = generate_keypair()
    dup = gateway.client.post(
        "/admin/agents",
        json={"agent_id": "agent-dup", "public_key": public_key, "allowed_scopes": ["fs:read"]},
        headers=gateway.admin_headers,
    )
    assert dup.status_code == 409
    body = {"name": "ops-admin", "role": "admin"}
    assert (
        gateway.client.post(
            "/admin/principals", json=body, headers=gateway.admin_headers
        ).status_code
        == 201
    )
    assert (
        gateway.client.post(
            "/admin/principals", json=body, headers=gateway.admin_headers
        ).status_code
        == 409
    )


@pytest.mark.parametrize(
    "payload",
    [
        {"agent_id": "agent-k", "public_key": "A" * 44, "allowed_scopes": ["fs:read"]},  # 33 bytes
        {
            "agent_id": "agent-k",
            "public_key": "!!!not-base64!!!" * 3,
            "allowed_scopes": ["fs:read"],
        },
        {"agent_id": "a", "public_key": "x" * 44, "allowed_scopes": ["fs:read"]},
        {"agent_id": "agent-k", "public_key": "x" * 44, "allowed_scopes": ["FS READ"]},
        {"agent_id": "agent-k", "public_key": "x" * 44, "allowed_scopes": []},
    ],
)
def test_agent_registration_validates_input(gateway: Gateway, payload: dict[str, object]) -> None:
    response = gateway.client.post("/admin/agents", json=payload, headers=gateway.admin_headers)
    assert response.status_code == 422


# ---------------------------------------------------------------------- audit chain


def test_audit_chain_verifies(gateway: Gateway, agent: SignedAgent) -> None:
    agent.invoke("fs.read_file", {"path": "a.md"})
    report = gateway.client.get("/admin/audit/verify", headers=gateway.admin_headers).json()
    assert report["valid"] is True
    assert report["entries_checked"] >= 4  # register, session, capability, invoke


def test_audit_tampering_is_detected(gateway: Gateway, agent: SignedAgent) -> None:
    agent.invoke("fs.read_file", {"path": "../../etc/passwd"})
    entries = gateway.client.get("/admin/audit", headers=gateway.admin_headers).json()
    target = next(e for e in entries if e["outcome"] == "deny")

    # An insider with raw DB access rewrites the deny to an allow.
    with closing(sqlite3.connect(gateway.db_path)) as raw, raw:
        raw.execute("UPDATE audit_log SET outcome = 'allow' WHERE seq = ?", (target["seq"],))

    report = gateway.client.get("/admin/audit/verify", headers=gateway.admin_headers).json()
    assert report["valid"] is False
    assert report["first_invalid_seq"] == target["seq"]


def test_audit_entry_deletion_is_detected(gateway: Gateway, agent: SignedAgent) -> None:
    entries = gateway.client.get("/admin/audit", headers=gateway.admin_headers).json()
    middle = entries[len(entries) // 2]["seq"]
    with closing(sqlite3.connect(gateway.db_path)) as raw, raw:
        raw.execute("DELETE FROM audit_log WHERE seq = ?", (middle,))
    report = gateway.client.get("/admin/audit/verify", headers=gateway.admin_headers).json()
    assert report["valid"] is False


def test_audit_log_never_contains_raw_secrets(gateway: Gateway, agent: SignedAgent) -> None:
    agent.invoke("fs.read_file", {"path": "a.md"})
    entries = gateway.client.get(
        "/admin/audit", params={"limit": 1000}, headers=gateway.admin_headers
    ).text
    assert agent.token is not None and agent.token not in entries
    assert agent.session_id is not None and agent.session_id not in entries


# ---------------------------------------------------------------------- persistence


def test_state_survives_restart(make_gateway: Callable[[], Gateway]) -> None:
    first = make_gateway()
    signed = first.register_agent("agent-persist")
    signed.open_session()
    signed.request_capability(["fs:read"])
    assert signed.invoke("fs.read_file", {"path": "a.md"}).status_code == 200
    first.client.post(f"/admin/sessions/{signed.session_id}/revoke", headers=first.admin_headers)

    second = make_gateway()  # fresh app + Store reading the same SQLite file
    signed.http = second.client
    response = signed.invoke("fs.read_file", {"path": "a.md"})
    assert response.status_code == 403  # revocation persisted
    report = second.client.get("/admin/audit/verify", headers=second.admin_headers).json()
    assert report["valid"] is True
    assert report["entries_checked"] >= 6


# ---------------------------------------------------------------------- config


@pytest.mark.parametrize(
    "kwargs",
    [{"token_ttl_seconds": 0}, {"nonce_ttl_seconds": 10_000}, {"bootstrap_admin_key": "short"}],
)
def test_settings_reject_unsafe_values(kwargs: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        Settings(**kwargs)  # type: ignore[arg-type]


def test_settings_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTINEL_DB_PATH", "/data/x.db")
    monkeypatch.setenv("SENTINEL_TOKEN_TTL_SECONDS", "15")
    monkeypatch.delenv("SENTINEL_BOOTSTRAP_ADMIN_KEY", raising=False)
    settings = Settings.from_env()
    assert settings.db_path == "/data/x.db"
    assert settings.token_ttl_seconds == 15
    assert settings.bootstrap_admin_key is None


def test_healthz_reports_policy_version(gateway: Gateway) -> None:
    body = gateway.client.get("/healthz").json()
    assert body == {"status": "ok", "policy_version": gateway.engine.policy.version}
