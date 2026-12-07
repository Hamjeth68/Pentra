"""Strix behind the engine contract — the baseline every Pentra engine is measured against."""

from __future__ import annotations

from engine import adapter
from engine.contract import EventSink, ScanRequest, ScanResult, StatusSink


class StrixEngine:
    name = "strix"

    async def run(
        self,
        req: ScanRequest,
        *,
        event_sink: EventSink | None = None,
        status_sink: StatusSink | None = None,
    ) -> ScanResult:
        summary = await adapter.run_scan(req, event_sink=event_sink, status_sink=status_sink)
        return ScanResult.from_summary(self.name, summary)
