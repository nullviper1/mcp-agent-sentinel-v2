"""Request signing primitives: Ed25519 verification, canonical messages, token helpers."""

from __future__ import annotations

import base64
import binascii
import hashlib
import secrets

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

SIGNING_CONTEXT = "mcp-agent-sentinel/v1"
TOKEN_BYTES = 32  # 256 bits of entropy -> 43 url-safe characters


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_secret(value: str) -> str:
    """Hash a high-entropy bearer secret for storage and lookup.

    Tokens and API keys carry 256 bits of entropy, so a fast hash is sufficient:
    there is nothing to brute-force, and the database never holds raw secrets.
    """
    return sha256_hex(value.encode())


def new_secret() -> str:
    """Cryptographically secure, URL-safe random secret (nonce, token or API key)."""
    return secrets.token_urlsafe(TOKEN_BYTES)


def canonical_message(
    *,
    method: str,
    path: str,
    agent_id: str,
    nonce: str,
    body: bytes,
    bearer_token: str | None,
) -> bytes:
    """Bytes an agent signs. Binds method, path, agent, nonce, body and token.

    The caller validates ``agent_id`` and ``nonce`` against strict character sets,
    so the newline separator cannot be smuggled into a field.
    """
    token_digest = sha256_hex(bearer_token.encode()) if bearer_token else "-"
    fields = [
        SIGNING_CONTEXT,
        method.upper(),
        path,
        agent_id,
        nonce,
        sha256_hex(body),
        token_digest,
    ]
    return "\n".join(fields).encode()


def decode_public_key(public_key_b64: str) -> Ed25519PublicKey:
    """Parse a base64 raw 32-byte Ed25519 public key; raises ``ValueError`` if malformed."""
    try:
        raw = base64.b64decode(public_key_b64, validate=True)
    except binascii.Error as exc:
        raise ValueError("public key is not valid base64") from exc
    if len(raw) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    return Ed25519PublicKey.from_public_bytes(raw)


def verify_signature(public_key_b64: str, message: bytes, signature_b64: str) -> bool:
    """Constant-time Ed25519 verification. Never raises on attacker-controlled input."""
    try:
        key = decode_public_key(public_key_b64)
        signature = base64.b64decode(signature_b64, validate=True)
    except (ValueError, binascii.Error):
        return False
    if len(signature) != 64:
        return False
    try:
        key.verify(signature, message)
    except InvalidSignature:
        return False
    return True


# --- client-side helpers (used by agents, tests and the benchmark) -----------------


def generate_keypair() -> tuple[Ed25519PrivateKey, str]:
    private_key = Ed25519PrivateKey.generate()
    public_raw = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return private_key, base64.b64encode(public_raw).decode()


def sign_message(private_key: Ed25519PrivateKey, message: bytes) -> str:
    return base64.b64encode(private_key.sign(message)).decode()
