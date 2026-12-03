"""Shared types for checks and results."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

PASS, FAIL, UNKNOWN = "pass", "fail", "unknown"
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass(frozen=True)
class Result:
    check_id: str
    resource: str
    status: str  # pass | fail | unknown
    detail: str = ""

    @property
    def key(self) -> str:
        return f"{self.check_id}::{self.resource}"


@dataclass(frozen=True)
class Check:
    id: str
    provider: str
    title: str
    severity: str
    guidance: str
    run: Callable[[dict], list[Result]]


def unknown(check_id: str, scope: str, why: str) -> list[Result]:
    """A check that could not see its target says so. It is not a pass."""
    return [Result(check_id, f"{scope}/*", UNKNOWN, why)]
