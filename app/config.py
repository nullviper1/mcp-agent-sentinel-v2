"""Runtime configuration, read from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass

MIN_ADMIN_KEY_LENGTH = 32


@dataclass(frozen=True)
class Settings:
    db_path: str = "sentinel.db"
    token_ttl_seconds: int = 30
    nonce_ttl_seconds: int = 60
    history_window_seconds: int = 86_400
    bootstrap_admin_key: str | None = None
    policy_path: str | None = None

    def __post_init__(self) -> None:
        if not 1 <= self.token_ttl_seconds <= 300:
            raise ValueError("token TTL must be between 1 and 300 seconds")
        if not 1 <= self.nonce_ttl_seconds <= 600:
            raise ValueError("nonce TTL must be between 1 and 600 seconds")
        if self.history_window_seconds < 60:
            raise ValueError("history window must be at least 60 seconds")
        if self.bootstrap_admin_key is not None and (
            len(self.bootstrap_admin_key) < MIN_ADMIN_KEY_LENGTH
        ):
            raise ValueError(f"bootstrap admin key must be >= {MIN_ADMIN_KEY_LENGTH} characters")

    @classmethod
    def from_env(cls) -> Settings:
        return cls(
            db_path=os.environ.get("SENTINEL_DB_PATH", "sentinel.db"),
            token_ttl_seconds=int(os.environ.get("SENTINEL_TOKEN_TTL_SECONDS", "30")),
            nonce_ttl_seconds=int(os.environ.get("SENTINEL_NONCE_TTL_SECONDS", "60")),
            history_window_seconds=int(os.environ.get("SENTINEL_HISTORY_WINDOW_SECONDS", "86400")),
            bootstrap_admin_key=os.environ.get("SENTINEL_BOOTSTRAP_ADMIN_KEY") or None,
            policy_path=os.environ.get("SENTINEL_POLICY_PATH") or None,
        )
