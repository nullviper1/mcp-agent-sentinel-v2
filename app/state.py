"""Application state shared by all routes."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from fastapi import Request

from app.config import Settings
from app.store import Store
from engine.policy import PolicyEngine

Clock = Callable[[], float]


@dataclass(frozen=True)
class AppState:
    settings: Settings
    store: Store
    engine: PolicyEngine
    clock: Clock


def get_state(request: Request) -> AppState:
    state: AppState = request.app.state.sentinel
    return state
