"""Track a finding until it is fixed.

Open findings stay open until someone resolves them. The same finding comes
back open if it returns. A check that cannot see its target is unmarked,
not a pass and not a fail.
"""

from __future__ import annotations


UNMARKED = "unmarked"


class Tracker:
    def __init__(self) -> None:
        self._state: dict[str, str] = {}

    def observe(self, key: str, present: bool | None) -> str:
        if present is None:
            self._state[key] = UNMARKED
            return UNMARKED
        current = self._state.get(key)
        if present:
            if current in (None, "resolved", UNMARKED):
                self._state[key] = "open"
            return self._state[key]
        if current == "open":
            self._state[key] = "resolved"
        elif current is None:
            self._state[key] = "clear"
        return self._state[key]

    def state(self, key: str) -> str | None:
        return self._state.get(key)
