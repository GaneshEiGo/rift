"""Async SQLite (WAL) Metering Ledger & Prometheus 0.0.4 Exposition Formatter.

Uses a dedicated background writer drained from a bounded non-blocking `asyncio.Queue`
(`put_nowait`) so proxy hot paths never stall on disk I/O.
"""

from __future__ import annotations

import asyncio
import json
import logging
import math
import time
import uuid
from pathlib import Path
from typing import Any

import aiosqlite

from rift.models import HealJob, IncidentRecord, MeteringEvent, TrapSession

logger = logging.getLogger("rift.metering")

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS vm_events (
    id TEXT PRIMARY KEY,
    ts_epoch REAL NOT NULL,
    vm_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    duration_ms REAL NOT NULL,
    meta_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    ts_epoch REAL NOT NULL,
    pre_crash_point_id TEXT NOT NULL,
    trigger_path TEXT NOT NULL,
    trigger_status INTEGER NOT NULL,
    session_id TEXT NOT NULL,
    status TEXT NOT NULL,
    winning_patch TEXT
);

CREATE TABLE IF NOT EXISTS heal_universes (
    job_id TEXT NOT NULL,
    universe_id TEXT NOT NULL,
    patch_name TEXT NOT NULL,
    machine_id TEXT NOT NULL,
    network_id TEXT NOT NULL,
    egress_verified_false INTEGER NOT NULL,
    fork_ms REAL NOT NULL,
    crash_count INTEGER NOT NULL,
    p50_ms REAL NOT NULL,
    p99_ms REAL NOT NULL,
    status TEXT NOT NULL,
    PRIMARY KEY (job_id, universe_id)
);

CREATE TABLE IF NOT EXISTS forensics (
    trap_id TEXT PRIMARY KEY,
    ts_epoch REAL NOT NULL,
    attacker_ip TEXT NOT NULL,
    signature TEXT NOT NULL,
    category TEXT NOT NULL,
    payload_path TEXT NOT NULL,
    point_id TEXT NOT NULL,
    clone_vm_id TEXT NOT NULL,
    network_id TEXT NOT NULL,
    egress_verified_false INTEGER NOT NULL,
    fork_ms REAL NOT NULL,
    hibernated_at_epoch REAL,
    status TEXT NOT NULL
);
"""


def percentile(values: list[float], p: float) -> float:
    """Compute exact linear-interpolated percentile (0-100)."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    k = (len(ordered) - 1) * (p / 100.0)
    lo = math.floor(k)
    hi = math.ceil(k)
    if lo == hi:
        return ordered[int(k)]
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (k - lo)


class MeteringLedger:
    """SQLite WAL metering store with non-blocking batch writer and Prometheus output."""

    def __init__(
        self,
        db_path: str | Path = "rift_metering.db",
        *,
        batch_size: int = 100,
        flush_interval_ms: int = 250,
        cost_per_active_sec_usd: float = 0.0001,
        vm_ram_mb: int = 512,
        queue_maxsize: int = 10_000,
    ) -> None:
        self.db_path = str(db_path)
        self.batch_size = batch_size
        self.flush_interval_sec = flush_interval_ms / 1000.0
        self.cost_per_active_sec_usd = cost_per_active_sec_usd
        self.vm_ram_mb = vm_ram_mb

        self._conn: aiosqlite.Connection | None = None
        self._queue: asyncio.Queue[MeteringEvent] = asyncio.Queue(maxsize=queue_maxsize)
        self._writer_task: asyncio.Task[None] | None = None
        self._stopping = False

        # In-memory fast telemetry counters for real-time TUI/Dashboard & Prometheus
        self.dropped_events_total: int = 0
        self.requests_total: int = 0
        self.exploit_shunts_total: int = 0
        self.heal_jobs_total: int = 0
        self.wake_latencies_ms: list[float] = []
        self.hibernate_latencies_ms: list[float] = []
        self.capture_latencies_ms: list[float] = []
        self.fork_latencies_ms: list[float] = []
        self.request_latencies_ms: list[float] = []

    async def start(self) -> None:
        self._conn = await aiosqlite.connect(self.db_path)
        await self._conn.execute("PRAGMA journal_mode=WAL;")
        await self._conn.execute("PRAGMA busy_timeout=5000;")
        await self._conn.execute("PRAGMA synchronous=NORMAL;")
        await self._conn.execute("PRAGMA foreign_keys=ON;")
        await self._conn.executescript(SCHEMA_SQL)
        await self._conn.commit()
        self._stopping = False
        self._writer_task = asyncio.create_task(self._writer_loop(), name="rift-metering-writer")

    async def stop(self) -> None:
        self._stopping = True
        if self._writer_task is not None:
            self._writer_task.cancel()
            try:
                await asyncio.shield(self._writer_task)
            except (asyncio.CancelledError, Exception):
                pass
            self._writer_task = None
        await self._flush_batch(drain_all=True)
        if self._conn is not None:
            await self._conn.close()
            self._conn = None

    def emit(
        self,
        vm_id: str,
        event_type: str,
        duration_ms: float = 0.0,
        meta: dict[str, Any] | None = None,
    ) -> None:
        """Non-blocking telemetry enqueue; safe to call on proxy hot path."""
        if event_type == "WAKE":
            self.wake_latencies_ms.append(duration_ms)
        elif event_type == "HIBERNATE":
            self.hibernate_latencies_ms.append(duration_ms)
        elif event_type == "CAPTURE":
            self.capture_latencies_ms.append(duration_ms)
        elif event_type == "FORK":
            self.fork_latencies_ms.append(duration_ms)
        elif event_type == "REQUEST":
            self.requests_total += 1
            self.request_latencies_ms.append(duration_ms)
            if len(self.request_latencies_ms) > 200:
                self.request_latencies_ms = self.request_latencies_ms[-200:]
        elif event_type == "EXPLOIT_SHUNT":
            self.exploit_shunts_total += 1

        event = MeteringEvent(
            event_id=f"evt_{uuid.uuid4().hex[:14]}",
            timestamp_epoch=time.time(),
            vm_id=vm_id,
            event_type=event_type,
            duration_ms=duration_ms,
            meta=meta or {},
        )
        try:
            self._queue.put_nowait(event)
        except asyncio.QueueFull:
            self.dropped_events_total += 1

    async def _writer_loop(self) -> None:
        while not self._stopping:
            await asyncio.sleep(self.flush_interval_sec)
            await self._flush_batch(drain_all=False)

    async def _flush_batch(self, *, drain_all: bool) -> None:
        if self._conn is None:
            return
        rows: list[tuple[str, float, str, str, float, str]] = []
        limit = self._queue.qsize() if drain_all else self.batch_size
        for _ in range(limit):
            try:
                ev = self._queue.get_nowait()
            except asyncio.QueueEmpty:
                break
            rows.append(
                (
                    ev.event_id,
                    ev.timestamp_epoch,
                    ev.vm_id,
                    ev.event_type,
                    ev.duration_ms,
                    json.dumps(ev.meta, separators=(",", ":")),
                )
            )
        if not rows:
            return
        try:
            await self._conn.execute("BEGIN IMMEDIATE")
            await self._conn.executemany(
                "INSERT OR IGNORE INTO vm_events (id, ts_epoch, vm_id, event_type, duration_ms, meta_json) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                rows,
            )
            await self._conn.commit()
        except Exception:
            logger.warning("Failed to flush metering batch (%d rows)", len(rows), exc_info=True)
            try:
                await self._conn.rollback()
            except Exception:
                pass

    async def save_incident(self, inc: IncidentRecord) -> None:
        if self._conn is None:
            return
        await self._conn.execute("BEGIN IMMEDIATE")
        await self._conn.execute(
            "INSERT OR REPLACE INTO incidents "
            "(id, ts_epoch, pre_crash_point_id, trigger_path, trigger_status, session_id, status, winning_patch) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                inc.incident_id,
                inc.timestamp_epoch,
                inc.pre_crash_point_id,
                inc.trigger_path,
                inc.trigger_status,
                inc.session_id,
                inc.status,
                inc.winning_patch,
            ),
        )
        await self._conn.commit()

    async def save_heal_job(self, job: HealJob) -> None:
        self.heal_jobs_total += 1
        if self._conn is None:
            return
        await self._conn.execute("BEGIN IMMEDIATE")
        for u in job.universes:
            await self._conn.execute(
                "INSERT OR REPLACE INTO heal_universes "
                "(job_id, universe_id, patch_name, machine_id, network_id, egress_verified_false, "
                "fork_ms, crash_count, p50_ms, p99_ms, status) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    job.job_id,
                    u.universe_id,
                    u.patch_name,
                    u.machine_id,
                    u.network_id,
                    1 if u.egress_verified_false else 0,
                    u.fork_ms,
                    u.crash_count,
                    u.p50_ms,
                    u.p99_ms,
                    u.status,
                ),
            )
        await self._conn.commit()

    async def save_trap(self, trap: TrapSession) -> None:
        if self._conn is None:
            return
        await self._conn.execute("BEGIN IMMEDIATE")
        await self._conn.execute(
            "INSERT OR REPLACE INTO forensics "
            "(trap_id, ts_epoch, attacker_ip, signature, category, payload_path, point_id, "
            "clone_vm_id, network_id, egress_verified_false, fork_ms, hibernated_at_epoch, status) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                trap.trap_id,
                trap.created_at_epoch,
                trap.attacker_ip,
                trap.signature,
                trap.category,
                trap.payload_path,
                trap.point_id,
                trap.clone_vm_id,
                trap.network_id,
                1 if trap.egress_verified_false else 0,
                trap.fork_ms,
                trap.hibernated_at_epoch,
                trap.status,
            ),
        )
        await self._conn.commit()

    async def list_traps(self) -> list[dict[str, Any]]:
        if self._conn is None:
            return []
        async with self._conn.execute(
            "SELECT trap_id, ts_epoch, attacker_ip, signature, category, payload_path, point_id, "
            "clone_vm_id, network_id, egress_verified_false, fork_ms, hibernated_at_epoch, status "
            "FROM forensics ORDER BY ts_epoch DESC LIMIT 50"
        ) as cur:
            rows = await cur.fetchall()
        return [
            {
                "trap_id": r[0],
                "ts_epoch": r[1],
                "attacker_ip": r[2],
                "signature": r[3],
                "category": r[4],
                "payload_path": r[5],
                "point_id": r[6],
                "clone_vm_id": r[7],
                "network_id": r[8],
                "egress_verified_false": bool(r[9]),
                "fork_ms": round(r[10], 2),
                "hibernated_at_epoch": r[11],
                "status": r[12],
            }
            for r in rows
        ]

    def compute_summary(self, active_ms: float, hibernated_ms: float) -> dict[str, Any]:
        """Compute exact compute savings, cost saved, and latency percentiles."""
        total_ms = active_ms + hibernated_ms
        savings_pct = (hibernated_ms / total_ms * 100.0) if total_ms > 0 else 0.0
        cost_saved_usd = (hibernated_ms / 1000.0) * self.cost_per_active_sec_usd
        return {
            "active_ms": round(active_ms, 2),
            "hibernated_ms": round(hibernated_ms, 2),
            "savings_pct": round(savings_pct, 2),
            "cost_saved_usd": round(cost_saved_usd, 6),
            "requests_total": self.requests_total,
            "exploit_shunts_total": self.exploit_shunts_total,
            "heal_jobs_total": self.heal_jobs_total,
            "dropped_events_total": self.dropped_events_total,
            "wake_p50_ms": round(percentile(self.wake_latencies_ms, 50), 2),
            "wake_p95_ms": round(percentile(self.wake_latencies_ms, 95), 2),
            "wake_p99_ms": round(percentile(self.wake_latencies_ms, 99), 2),
            "hibernate_p50_ms": round(percentile(self.hibernate_latencies_ms, 50), 2),
            "capture_p50_ms": round(percentile(self.capture_latencies_ms, 50), 2),
            "fork_p50_ms": round(percentile(self.fork_latencies_ms, 50), 2),
            "recent_latencies_ms": [round(x, 2) for x in self.request_latencies_ms[-30:]],
        }

    def render_prometheus(self, *, active_ms: float, hibernated_ms: float, state_name: str, in_flight: int) -> str:
        """Render spec-compliant Prometheus 0.0.4 text exposition format."""
        summary = self.compute_summary(active_ms, hibernated_ms)
        wake_buckets = [25.0, 50.0, 100.0, 150.0, 250.0, 500.0, 1000.0]

        lines = [
            "# HELP rift_active_ms_total Total milliseconds the production VM spent active.",
            "# TYPE rift_active_ms_total counter",
            f"rift_active_ms_total {summary['active_ms']:.2f}",
            "# HELP rift_hibernated_ms_total Total milliseconds the production VM spent hibernated at 0 RAM.",
            "# TYPE rift_hibernated_ms_total counter",
            f"rift_hibernated_ms_total {summary['hibernated_ms']:.2f}",
            "# HELP rift_compute_savings_percent Percentage of runtime saved via hibernation.",
            "# TYPE rift_compute_savings_percent gauge",
            f"rift_compute_savings_percent {summary['savings_pct']:.2f}",
            "# HELP rift_requests_total Total proxied HTTP requests.",
            "# TYPE rift_requests_total counter",
            f"rift_requests_total {self.requests_total}",
            "# HELP rift_in_flight_requests Current in-flight requests holding the active barrier.",
            "# TYPE rift_in_flight_requests gauge",
            f"rift_in_flight_requests {in_flight}",
            "# HELP rift_exploit_shunts_total Total exploit requests transparently shunted to egress=False clones.",
            "# TYPE rift_exploit_shunts_total counter",
            f"rift_exploit_shunts_total {self.exploit_shunts_total}",
            "# HELP rift_heal_jobs_total Total counterfactual healing jobs executed.",
            "# TYPE rift_heal_jobs_total counter",
            f"rift_heal_jobs_total {self.heal_jobs_total}",
            "# HELP rift_metering_dropped_events_total Events dropped because the metering queue was full.",
            "# TYPE rift_metering_dropped_events_total counter",
            f"rift_metering_dropped_events_total {self.dropped_events_total}",
            "# HELP rift_vm_state Current production VM lifecycle state (1 = active label).",
            "# TYPE rift_vm_state gauge",
        ]
        for s in ("RUNNING", "WAKING", "HIBERNATING", "HIBERNATED"):
            val = 1 if state_name == s else 0
            lines.append(f'rift_vm_state{{state="{s}"}} {val}')

        lines.extend(
            [
                "# HELP rift_wake_latency_ms Histogram of VM wake latencies in milliseconds.",
                "# TYPE rift_wake_latency_ms histogram",
            ]
        )
        for le in wake_buckets:
            cnt = sum(1 for x in self.wake_latencies_ms if x <= le)
            lines.append(f'rift_wake_latency_ms_bucket{{le="{le:g}"}} {cnt}')
        lines.append(f'rift_wake_latency_ms_bucket{{le="+Inf"}} {len(self.wake_latencies_ms)}')
        lines.append(f"rift_wake_latency_ms_sum {sum(self.wake_latencies_ms):.2f}")
        lines.append(f"rift_wake_latency_ms_count {len(self.wake_latencies_ms)}")

        return "\n".join(lines) + "\n"