"""Live step list for judging one change (sent to Air as an ACP `plan` update by the interface).

The brain only emits `{"type": "plan", "entries": [{"content", "status"}]}` events; the interface decides
whether and how to show them, so a client without plan support is unaffected.
"""
from __future__ import annotations

STEPS = ("Read change", "Classify", "Investigate", "Validate", "Ask operator")


class PlanTracker:
    def __init__(self, emit, title: str = ""):
        self._emit = emit
        self.title = title
        self.status = {s: "pending" for s in STEPS}

    def _entries(self) -> list[dict]:
        return [{"content": s + (f" ({self.title})" if i == 0 and self.title else ""), "status": st}
                for i, (s, st) in enumerate(self.status.items())]

    async def set(self, step: str, status: str, *, done_before: bool = True) -> None:
        """Mark `step`; earlier steps still pending/in progress are closed (steps may be skipped)."""
        if step not in self.status:
            return
        if done_before:
            for s in STEPS:
                if s == step:
                    break
                if self.status[s] in ("pending", "in_progress"):
                    self.status[s] = "completed"
        self.status[step] = status
        try:
            await self._emit({"type": "plan", "entries": self._entries()})
        except Exception:  # noqa: BLE001 - a plan update must never break judging
            pass

    async def finish(self) -> None:
        for s in STEPS:
            self.status[s] = "completed"
        await self._emit({"type": "plan", "entries": self._entries()})
