"""Bounded HTTP request ring buffer with secret redaction and timed replay planning."""

from __future__ import annotations

import hashlib
import time
import uuid
from collections import deque
from typing import Mapping

from rift.models import RecordedRequest

REDACTED_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
    }
)


def redact_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Return a sanitized copy of HTTP headers with credentials redacted."""
    clean: dict[str, str] = {}
    for k, v in headers.items():
        lk = k.lower()
        if lk in REDACTED_HEADERS or "token" in lk or "secret" in lk:
            clean[k] = "<redacted>"
        else:
            clean[k] = v
    return clean


class RequestRingBuffer:
    """Fixed-capacity, time-windowed HTTP request recorder for deterministic crash replay."""

    def __init__(
        self,
        *,
        window_sec: float = 60.0,
        max_requests: int = 200,
        max_body_bytes: int = 65_536,
    ) -> None:
        self.window_sec = window_sec
        self.max_requests = max_requests
        self.max_body_bytes = max_body_bytes
        self._items: deque[RecordedRequest] = deque(maxlen=max_requests)

    def _prune(self, now_mono: float) -> None:
        cutoff = now_mono - self.window_sec
        while self._items and self._items[0].timestamp_mono < cutoff:
            self._items.popleft()

    def record(
        self,
        *,
        session_id: str,
        method: str,
        path: str,
        query_string: str,
        headers: Mapping[str, str],
        body: bytes,
        status: int,
        latency_ms: float,
    ) -> RecordedRequest:
        now_mono = time.monotonic()
        self._prune(now_mono)

        digest = hashlib.sha256(body).hexdigest()
        stored_body = body[: self.max_body_bytes]
        entry = RecordedRequest(
            request_id=f"req_{uuid.uuid4().hex[:10]}",
            session_id=session_id,
            timestamp_mono=now_mono,
            timestamp_epoch=time.time(),
            method=method.upper(),
            path=path,
            query_string=query_string,
            headers=redact_headers(headers),
            body=stored_body,
            body_sha256=digest,
            status=status,
            latency_ms=latency_ms,
        )
        self._items.append(entry)
        return entry

    def recent(self, limit: int = 25) -> list[RecordedRequest]:
        self._prune(time.monotonic())
        return list(self._items)[-limit:]

    def burst_for_session(self, session_id: str, *, limit: int = 25) -> list[RecordedRequest]:
        """Return chronological requests for a crashing session (or all recent if empty)."""
        self._prune(time.monotonic())
        matched = [r for r in self._items if r.session_id == session_id]
        if not matched:
            matched = list(self._items)
        return matched[-limit:]

    @staticmethod
    def replay_plan(
        burst: list[RecordedRequest],
        *,
        max_gap_ms: float = 150.0,
    ) -> list[tuple[float, RecordedRequest]]:
        """Build a relative-delay replay schedule (capped per gap for fast counterfactual runs)."""
        if not burst:
            return []
        plan: list[tuple[float, RecordedRequest]] = [(0.0, burst[0])]
        for prev, curr in zip(burst, burst[1:]):
            gap_ms = max(0.0, (curr.timestamp_mono - prev.timestamp_mono) * 1000.0)
            plan.append((min(gap_ms, max_gap_ms), curr))
        return plan 