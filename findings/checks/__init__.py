"""Check registry."""

from __future__ import annotations

from findings.checks import digitalocean, gcp
from findings.model import Check, Result

CHECKS: list[Check] = [*gcp.CHECKS, *digitalocean.CHECKS]
BY_ID = {check.id: check for check in CHECKS}


def run_all(snapshot: dict) -> list[Result]:
    results: list[Result] = []
    for check in CHECKS:
        results.extend(check.run(snapshot))
    return results
