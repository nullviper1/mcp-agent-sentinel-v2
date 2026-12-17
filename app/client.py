"""Minimal agent-side SDK: fetch a nonce, sign the request, call the gateway.

Works with any ``httpx.Client`` (including FastAPI's ``TestClient``).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.crypto import canonical_message, sign_message
from app.schemas import SessionResponse


@dataclass
class SignedAgent:
    http: httpx.Client
    agent_id: str
    private_key: Ed25519PrivateKey
    session_id: str | None = None
    token: str | None = None
    last_nonce: str | None = field(default=None, repr=False)

    def fetch_nonce(self) -> str:
        response = self.http.post("/v1/nonces", json={"agent_id": self.agent_id})
        response.raise_for_status()
        nonce: str = response.json()["nonce"]
        return nonce

    def signed_headers(
        self, method: str, path: str, body: bytes, nonce: str, bearer: str | None
    ) -> dict[str, str]:
        message = canonical_message(
            method=method,
            path=path,
            agent_id=self.agent_id,
            nonce=nonce,
            body=body,
            bearer_token=bearer,
        )
        headers = {
            "content-type": "application/json",
            "x-agent-id": self.agent_id,
            "x-nonce": nonce,
            "x-signature": sign_message(self.private_key, message),
        }
        if bearer:
            headers["authorization"] = f"Bearer {bearer}"
        return headers

    def signed_post(
        self,
        path: str,
        payload: dict[str, Any],
        *,
        bearer: str | None = None,
        nonce: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> httpx.Response:
        body = json.dumps(payload).encode()
        nonce = nonce or self.fetch_nonce()
        self.last_nonce = nonce
        headers = self.signed_headers("POST", path, body, nonce, bearer)
        headers.update(extra_headers or {})
        return self.http.post(path, content=body, headers=headers)

    def open_session(self) -> str:
        response = self.signed_post("/v1/sessions", {})
        response.raise_for_status()
        session = SessionResponse.model_validate(response.json())
        self.session_id = session.session_id
        return session.session_id

    def request_capability(self, scopes: list[str]) -> httpx.Response:
        response = self.signed_post(
            "/v1/capabilities", {"session_id": self.session_id, "scopes": scopes}
        )
        if response.status_code == httpx.codes.CREATED:
            self.token = response.json()["token"]
        return response

    def invoke(
        self,
        tool: str,
        params: dict[str, Any],
        *,
        manifest_sha256: str | None = None,
        nonce: str | None = None,
    ) -> httpx.Response:
        extra = {"x-tool-manifest-sha256": manifest_sha256} if manifest_sha256 else None
        return self.signed_post(
            f"/v1/tools/{tool}/invoke",
            {"session_id": self.session_id, "params": params},
            bearer=self.token,
            nonce=nonce,
            extra_headers=extra,
        )
