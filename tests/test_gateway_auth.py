"""End-to-end tests of signing, nonce freshness, token expiry and revocation."""

from __future__ import annotations

import json
from unittest.mock import patch

import httpx
import pytest
from pydantic import ValidationError

from app.client import SignedAgent
from app.crypto import generate_keypair
from tests.conftest import Gateway

SAFE_READ = {"path": "docs/readme.md"}


def rule_evidence(response_json: dict[str, object]) -> list[str]:
    decision = response_json["decision"]
    assert isinstance(decision, dict)
    return [f"{h['rule_id']}: {h['evidence']}" for h in decision["rule_hits"]]


# --------------------------------------------------------------------- happy path


def test_full_flow_allows_signed_fresh_scoped_call(gateway: Gateway, agent: SignedAgent) -> None:
    response = agent.invoke(
        "fs.read_file", SAFE_READ, manifest_sha256=gateway.manifest("fs.read_file")
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["decision"]["verdict"] == "allow"
    assert body["decision"]["rule_hits"] == []
    assert body["audit_seq"] > 0
    assert response.headers["cache-control"] == "no-store"


def test_invalid_session_response_preserves_current_session(gateway: Gateway) -> None:
    signed = gateway.register_agent("agent-session")
    current = signed.open_session()
    assert isinstance(current, str)
    assert current == signed.session_id
    malformed = httpx.Response(
        201,
        request=httpx.Request("POST", "https://gateway.example/v1/sessions"),
        json={"agent_id": signed.agent_id, "session_id": 42},
    )
    with (
        patch.object(signed, "signed_post", return_value=malformed),
        pytest.raises(ValidationError),
    ):
        signed.open_session()
    assert signed.session_id == current


def test_capability_token_is_high_entropy_and_short_lived(gateway: Gateway) -> None:
    signed = gateway.register_agent("agent-entropy")
    signed.open_session()
    response = signed.request_capability(["fs:read"])
    body = response.json()
    assert response.status_code == 201
    assert body["ttl_seconds"] == 30
    assert body["expires_at"] == gateway.clock.now + 30
    assert len(body["token"]) >= 43  # 32 random bytes, url-safe base64
    other = signed.request_capability(["fs:read"]).json()["token"]
    assert other != body["token"]


def test_raw_secrets_are_never_persisted(gateway: Gateway, agent: SignedAgent) -> None:
    raw = gateway.db_path.read_bytes()
    for wal in gateway.db_path.parent.glob("*.db-wal"):
        raw += wal.read_bytes()
    assert agent.token is not None
    assert agent.token.encode() not in raw
    assert gateway.admin_key.encode() not in raw


# ------------------------------------------------------------------- signatures


def test_tampered_body_fails_signature(gateway: Gateway, agent: SignedAgent) -> None:
    nonce = agent.fetch_nonce()
    path = "/v1/tools/fs.read_file/invoke"
    signed_body = json.dumps({"session_id": agent.session_id, "params": SAFE_READ}).encode()
    headers = agent.signed_headers("POST", path, signed_body, nonce, agent.token)
    tampered = json.dumps(
        {"session_id": agent.session_id, "params": {"path": "../../etc/passwd"}}
    ).encode()
    response = gateway.client.post(path, content=tampered, headers=headers)
    assert response.status_code == 403
    evidence = rule_evidence(response.json())
    assert "R1: Ed25519 request signature invalid" in evidence


def test_signature_from_wrong_key_is_rejected(gateway: Gateway, agent: SignedAgent) -> None:
    impostor_key, _ = generate_keypair()
    impostor = SignedAgent(
        http=gateway.client,
        agent_id=agent.agent_id,
        private_key=impostor_key,
        session_id=agent.session_id,
        token=agent.token,
    )
    response = impostor.invoke("fs.read_file", SAFE_READ)
    assert response.status_code == 403
    assert "R1: Ed25519 request signature invalid" in rule_evidence(response.json())


def test_signature_is_bound_to_path(gateway: Gateway, agent: SignedAgent) -> None:
    nonce = agent.fetch_nonce()
    body = json.dumps({"session_id": agent.session_id, "params": SAFE_READ}).encode()
    headers = agent.signed_headers(
        "POST", "/v1/tools/fs.read_file/invoke", body, nonce, agent.token
    )
    response = gateway.client.post(
        "/v1/tools/secrets.read_secret/invoke", content=body, headers=headers
    )
    assert response.status_code == 403
    assert "R1: Ed25519 request signature invalid" in rule_evidence(response.json())


def test_signature_is_bound_to_capability_token(gateway: Gateway, agent: SignedAgent) -> None:
    nonce = agent.fetch_nonce()
    path = "/v1/tools/fs.read_file/invoke"
    body = json.dumps({"session_id": agent.session_id, "params": SAFE_READ}).encode()
    headers = agent.signed_headers("POST", path, body, nonce, bearer=None)
    headers["authorization"] = f"Bearer {agent.token}"
    response = gateway.client.post(path, content=body, headers=headers)
    assert response.status_code == 403


def test_missing_signature_headers_deny(gateway: Gateway, agent: SignedAgent) -> None:
    response = gateway.client.post(
        "/v1/tools/fs.read_file/invoke",
        json={"session_id": agent.session_id, "params": SAFE_READ},
        headers={"authorization": f"Bearer {agent.token}"},
    )
    assert response.status_code == 403
    assert "R1: Ed25519 request signature missing" in rule_evidence(response.json())


def test_malformed_headers_deny(gateway: Gateway, agent: SignedAgent) -> None:
    response = gateway.client.post(
        "/v1/tools/fs.read_file/invoke",
        json={"session_id": agent.session_id, "params": SAFE_READ},
        headers={"x-agent-id": "bad id!", "x-nonce": "short", "x-signature": "AAAA"},
    )
    assert response.status_code == 403


# -------------------------------------------------------------------- nonces / replay


def test_replayed_request_is_blocked(gateway: Gateway, agent: SignedAgent) -> None:
    path = "/v1/tools/fs.read_file/invoke"
    body = json.dumps({"session_id": agent.session_id, "params": SAFE_READ}).encode()
    headers = agent.signed_headers("POST", path, body, agent.fetch_nonce(), agent.token)

    first = gateway.client.post(path, content=body, headers=headers)
    replay = gateway.client.post(path, content=body, headers=headers)

    assert first.status_code == 200
    assert replay.status_code == 403
    assert "R1: nonce not fresh: replayed" in rule_evidence(replay.json())


def test_nonce_expires_after_ttl(gateway: Gateway, agent: SignedAgent) -> None:
    nonce = agent.fetch_nonce()
    gateway.clock.advance(60)
    response = agent.invoke("fs.read_file", SAFE_READ, nonce=nonce)
    assert response.status_code == 403
    assert "R1: nonce not fresh: expired" in rule_evidence(response.json())


def test_nonce_valid_just_before_ttl(gateway: Gateway, agent: SignedAgent) -> None:
    nonce = agent.fetch_nonce()
    gateway.clock.advance(29.9)  # token (30 s) and nonce (60 s) both still live
    response = agent.invoke("fs.read_file", SAFE_READ, nonce=nonce)
    assert response.status_code == 200


def test_nonce_is_bound_to_issuing_agent(gateway: Gateway, agent: SignedAgent) -> None:
    other = gateway.register_agent("agent-bravo")
    stolen = other.fetch_nonce()
    response = agent.invoke("fs.read_file", SAFE_READ, nonce=stolen)
    assert response.status_code == 403
    assert "R1: nonce not fresh: unknown" in rule_evidence(response.json())


def test_fabricated_nonce_is_unknown(gateway: Gateway, agent: SignedAgent) -> None:
    response = agent.invoke("fs.read_file", SAFE_READ, nonce="A" * 43)
    assert response.status_code == 403
    assert "R1: nonce not fresh: unknown" in rule_evidence(response.json())


def test_invalid_signature_does_not_burn_nonce(gateway: Gateway, agent: SignedAgent) -> None:
    nonce = agent.fetch_nonce()
    impostor_key, _ = generate_keypair()
    impostor = SignedAgent(
        gateway.client, agent.agent_id, impostor_key, agent.session_id, agent.token
    )
    assert impostor.invoke("fs.read_file", SAFE_READ, nonce=nonce).status_code == 403
    assert agent.invoke("fs.read_file", SAFE_READ, nonce=nonce).status_code == 200


def test_anonymous_nonce_flood_cannot_lock_out_an_agent(
    gateway: Gateway, agent: SignedAgent
) -> None:
    mine = agent.fetch_nonce()
    for _ in range(100):
        flood = gateway.client.post("/v1/nonces", json={"agent_id": agent.agent_id})
        assert flood.status_code == 200
    assert agent.invoke("fs.read_file", SAFE_READ, nonce=mine).status_code == 200
    assert agent.invoke("fs.read_file", SAFE_READ).status_code == 200


def test_tampered_nonce_is_unknown(gateway: Gateway, agent: SignedAgent) -> None:
    nonce = agent.fetch_nonce()
    tampered = ("B" if nonce[0] == "A" else "A") + nonce[1:]
    response = agent.invoke("fs.read_file", SAFE_READ, nonce=tampered)
    assert "R1: nonce not fresh: unknown" in rule_evidence(response.json())


def test_reencoded_nonce_cannot_be_replayed(gateway: Gateway, agent: SignedAgent) -> None:
    nonce = agent.fetch_nonce()
    assert agent.invoke("fs.read_file", SAFE_READ, nonce=nonce).status_code == 200
    # 56 bytes encode to 75 characters; the last one has two unused bits.
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    twin = nonce[:-1] + alphabet[alphabet.index(nonce[-1]) ^ 1]
    response = agent.invoke("fs.read_file", SAFE_READ, nonce=twin)
    assert "R1: nonce not fresh: replayed" in rule_evidence(response.json())


def test_nonce_for_unknown_agent_is_refused(gateway: Gateway) -> None:
    response = gateway.client.post("/v1/nonces", json={"agent_id": "nobody-here"})
    assert response.status_code == 401


# ---------------------------------------------------------------- token expiry


def test_token_valid_until_just_before_ttl(gateway: Gateway, agent: SignedAgent) -> None:
    gateway.clock.advance(29.999)
    assert agent.invoke("fs.read_file", SAFE_READ).status_code == 200


def test_token_expires_exactly_at_ttl(gateway: Gateway, agent: SignedAgent) -> None:
    gateway.clock.advance(30)
    response = agent.invoke("fs.read_file", SAFE_READ)
    assert response.status_code == 403
    assert "R1: capability token expired" in rule_evidence(response.json())


def test_forged_token_is_invalid(gateway: Gateway, agent: SignedAgent) -> None:
    agent.token = "forged-" + "x" * 40
    response = agent.invoke("fs.read_file", SAFE_READ)
    assert response.status_code == 403
    assert "R1: capability token invalid" in rule_evidence(response.json())


def test_token_cannot_be_used_from_another_session(gateway: Gateway, agent: SignedAgent) -> None:
    agent.open_session()  # token still belongs to the first session
    response = agent.invoke("fs.read_file", SAFE_READ)
    assert response.status_code == 403
    assert "R1: capability token invalid" in rule_evidence(response.json())


def test_token_cannot_be_used_by_another_agent(gateway: Gateway, agent: SignedAgent) -> None:
    thief = gateway.register_agent("agent-thief")
    thief.session_id = agent.session_id
    thief.token = agent.token
    response = thief.invoke("fs.read_file", SAFE_READ)
    assert response.status_code == 403
    assert "R1: capability token invalid" in rule_evidence(response.json())


# ---------------------------------------------------------------- capability issuance


def test_scope_escalation_at_issuance_is_refused(gateway: Gateway) -> None:
    signed = gateway.register_agent("agent-narrow", scopes=["fs:read"])
    signed.open_session()
    response = signed.request_capability(["fs:read", "shell:exec"])
    assert response.status_code == 403
    assert "shell:exec" in response.json()["detail"]


def test_token_scopes_limit_tools(gateway: Gateway) -> None:
    signed = gateway.register_agent("agent-reader")
    signed.open_session()
    signed.request_capability(["fs:read"])
    response = signed.invoke("fs.write_file", {"path": "a.md", "content": "x"})
    assert response.status_code == 403
    assert any(
        e.startswith("R2: scope 'fs:write' not granted") for e in rule_evidence(response.json())
    )


def test_capability_for_foreign_session_is_refused(gateway: Gateway, agent: SignedAgent) -> None:
    other = gateway.register_agent("agent-other")
    other.session_id = agent.session_id
    assert other.request_capability(["fs:read"]).status_code == 403


def test_session_creation_requires_valid_signature(gateway: Gateway) -> None:
    signed = gateway.register_agent("agent-sess")
    signed.private_key, _ = generate_keypair()
    assert signed.signed_post("/v1/sessions", {}).status_code == 401


def test_session_creation_rejects_replayed_nonce(gateway: Gateway) -> None:
    signed = gateway.register_agent("agent-sess2")
    nonce = signed.fetch_nonce()
    assert signed.signed_post("/v1/sessions", {}, nonce=nonce).status_code == 201
    assert signed.signed_post("/v1/sessions", {}, nonce=nonce).status_code == 401


def test_invalid_json_body_is_422(gateway: Gateway, agent: SignedAgent) -> None:
    response = gateway.client.post(
        "/v1/tools/fs.read_file/invoke", content=b"{not json", headers={"x-agent-id": "x"}
    )
    assert response.status_code == 422


# -------------------------------------------------------------------- revocation


def test_session_revocation_is_immediate(gateway: Gateway, agent: SignedAgent) -> None:
    assert agent.invoke("fs.read_file", SAFE_READ).status_code == 200
    revoke = gateway.client.post(
        f"/admin/sessions/{agent.session_id}/revoke", headers=gateway.admin_headers
    )
    assert revoke.json() == {"revoked": True}
    response = agent.invoke("fs.read_file", SAFE_READ)
    assert response.status_code == 403
    assert "R1: capability token revoked" in rule_evidence(response.json())
    # A revoked session cannot mint new capabilities either.
    assert agent.request_capability(["fs:read"]).status_code == 403


def test_agent_revocation_is_immediate_and_total(gateway: Gateway, agent: SignedAgent) -> None:
    nonce = agent.fetch_nonce()
    revoke = gateway.client.post(
        f"/admin/agents/{agent.agent_id}/revoke", headers=gateway.admin_headers
    )
    assert revoke.json() == {"revoked": True}
    # Outstanding nonces were purged, the token is revoked, and new nonces are refused.
    response = agent.invoke("fs.read_file", SAFE_READ, nonce=nonce)
    assert response.status_code == 403
    evidence = rule_evidence(response.json())
    assert "R1: capability token revoked" in evidence
    assert gateway.client.post("/v1/nonces", json={"agent_id": agent.agent_id}).status_code == 401


def test_revoking_twice_is_a_noop(gateway: Gateway, agent: SignedAgent) -> None:
    url = f"/admin/sessions/{agent.session_id}/revoke"
    assert gateway.client.post(url, headers=gateway.admin_headers).json() == {"revoked": True}
    assert gateway.client.post(url, headers=gateway.admin_headers).json() == {"revoked": False}
