"""Rift L7 Reverse Proxy, Single-Flight Wake Gate, Control API & Dashboard Server.

Implements RFC 9110 §7.6.1 dynamic hop-by-hop header stripping, HTTP request
smuggling guards, bounded chunked body reading, single-flight wake locking,
exploit shunting, and live Control Console endpoints.
"""

from __future__ import annotations

import asyncio
import logging
import time
from pathlib import Path
from typing import Any

import aiohttp
from aiohttp import web

from rift.config import RiftConfig
from rift.detector import ExploitDetector, QuarantineManager
from rift.healer import CounterfactualHealer
from rift.metering import MeteringLedger
from rift.models import VMState
from rift.recorder import RequestRingBuffer
from rift.state import MachineStateMachine, WakeBarrierError
from rift.virtax_client import BaseVirtaxDriver, MockVirtaxDriver, VirtaxSDKDriver

logger = logging.getLogger("rift.proxy")

STATIC_HOP_BY_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
    }
)


def strip_hop_by_hop(headers: aiohttp.CIMultiDictProxy[str] | dict[str, str]) -> dict[str, str]:
    """Strip static RFC 9110 hop-by-hop headers AND any tokens named in `Connection`."""
    dynamic_strip: set[str] = set(STATIC_HOP_BY_HOP)
    conn_vals = (
        headers.getall("Connection", [])
        if hasattr(headers, "getall")
        else [v for k, v in headers.items() if k.lower() == "connection"]
    )
    for val in conn_vals:
        for token in val.split(","):
            t = token.strip().lower()
            if t:
                dynamic_strip.add(t)

    out: dict[str, str] = {}
    for k, v in headers.items():
        lk = k.lower()
        if lk in dynamic_strip or lk.startswith("x-rift-") or lk == "content-length":
            continue
        out[k] = v
    return out


class RiftGateway:
    """Cohesive controller wiring proxy, state machine, healer, detector, and metering."""

    def __init__(
        self,
        config: RiftConfig,
        *,
        driver: BaseVirtaxDriver | None = None,
    ) -> None:
        self.config = config
        if driver is not None:
            self.driver = driver
        elif config.virtax.mock:
            self.driver = MockVirtaxDriver(backend_host=config.proxy.backend_host)
        else:
            self.driver = VirtaxSDKDriver(
                api=config.virtax.api,
                api_key=config.virtax.api_key,
                fallback_host=config.proxy.backend_host,
            )

        self.metering = MeteringLedger(
            db_path=config.metering.db_path,
            batch_size=config.metering.batch_size,
            flush_interval_ms=config.metering.flush_interval_ms,
            cost_per_active_sec_usd=config.metering.cost_per_active_sec_usd,
            vm_ram_mb=config.metering.vm_ram_mb,
        )
        self.recorder = RequestRingBuffer(
            window_sec=config.recorder.window_sec,
            max_requests=config.recorder.max_requests,
        )
        self.detector = ExploitDetector()

        self.state_machine = MachineStateMachine(
            config.virtax.machine_id,
            wake_fn=self._do_wake,
            hibernate_fn=self._do_hibernate,
            idle_timeout_sec=config.proxy.idle_timeout_sec,
            max_wake_wait_sec=config.proxy.max_wake_wait_sec,
            initial_state=VMState.RUNNING,
        )

        self.healer = CounterfactualHealer(
            self.driver,
            self.metering,
            self.recorder,
            machine_id=config.virtax.machine_id,
            net_name=config.virtax.net_name,
            backend_port=config.proxy.backend_port,
            point_interval_sec=config.healer.point_interval_sec,
            max_points=config.healer.max_points,
            branch_timeout_sec=config.healer.branch_timeout_sec,
            patches_dir=config.healer.patches_dir,
            app_patch_path=config.healer.app_patch_path,
            reload_path=config.healer.reload_path,
            is_running_fn=lambda: self.state_machine.state == VMState.RUNNING,
        )

        self.quarantine = QuarantineManager(
            self.driver,
            self.metering,
            machine_id=config.virtax.machine_id,
            net_name=config.virtax.net_name,
            trap_idle_sec=config.quarantine.trap_idle_sec,
            get_latest_point_id=self.healer.latest_point_id,
        )

        self._session: aiohttp.ClientSession | None = None
        self._bg_tasks: list[asyncio.Task[None]] = []
        self._stopping = False
        self._last_event_signal: dict[str, Any] = {
            "type": "boot",
            "ts": time.time(),
            "detail": "Rift Gateway initialized",
        }
        self._dashboard_path = Path(__file__).with_name("dashboard.html")

    async def _do_wake(self) -> float:
        wake_ms = await self.driver.wake(
            self.config.virtax.machine_id,
            timeout_sec=self.config.proxy.max_wake_wait_sec,
        )
        self.metering.emit(self.config.virtax.machine_id, "WAKE", wake_ms)
        self._last_event_signal = {
            "type": "wake",
            "ts": time.time(),
            "wake_ms": round(wake_ms, 2),
            "detail": f"Woke {self.config.virtax.machine_id} in {wake_ms:.1f}ms",
        }
        return wake_ms

    async def _do_hibernate(self) -> float:
        hib_ms = await self.driver.hibernate(self.config.virtax.machine_id)
        self.metering.emit(self.config.virtax.machine_id, "HIBERNATE", hib_ms)
        self._last_event_signal = {
            "type": "hibernate",
            "ts": time.time(),
            "hib_ms": round(hib_ms, 2),
            "detail": f"Hibernated {self.config.virtax.machine_id} (0 MB RAM)",
        }
        return hib_ms

    async def start(self) -> None:
        await self.metering.start()
        self._session = aiohttp.ClientSession(
            auto_decompress=False,
            timeout=aiohttp.ClientTimeout(
                total=self.config.proxy.upstream_timeout_sec,
                sock_connect=2.0,
            ),
        )
        self._stopping = False
        # Capture an initial clean Point so heal & quarantine always have a warm base
        try:
            await self.healer.capture_rolling_point(label="boot")
        except Exception:
            logger.warning("Initial boot point capture failed (will retry in loop)", exc_info=True)

        self._bg_tasks = [
            asyncio.create_task(self._idle_reaper_loop(), name="rift-idle-reaper"),
            asyncio.create_task(self._rolling_point_loop(), name="rift-point-loop"),
        ]

    async def stop(self) -> None:
        self._stopping = True
        for t in self._bg_tasks:
            t.cancel()
        if self._bg_tasks:
            await asyncio.gather(*self._bg_tasks, return_exceptions=True)
        self._bg_tasks.clear()
        if self._session is not None:
            await self._session.close()
            self._session = None
        await self.metering.stop()
        await self.driver.aclose()

    async def _idle_reaper_loop(self) -> None:
        while not self._stopping:
            await asyncio.sleep(0.5)
            await self.state_machine.try_hibernate_if_idle()

    async def _rolling_point_loop(self) -> None:
        while not self._stopping:
            await asyncio.sleep(self.config.healer.point_interval_sec)
            if self.state_machine.state == VMState.RUNNING:
                try:
                    await self.healer.capture_rolling_point(label="rolling")
                except Exception:
                    logger.warning("Rolling point capture skipped due to error", exc_info=True)

    async def _resolve_backend_base(self) -> str:
        ip = await self.driver.get_machine_ip(
            self.config.virtax.machine_id,
            net_name=self.config.virtax.net_name,
        )
        host = ip or self.config.proxy.backend_host
        return f"http://{host}:{self.config.proxy.backend_port}"

    async def _read_bounded_body(self, request: web.Request) -> bytes:
        max_bytes = self.config.proxy.max_body_bytes
        if request.content_length is not None and request.content_length > max_bytes:
            raise web.HTTPRequestEntityTooLarge(max_size=max_bytes, actual_size=request.content_length)

        chunks: list[bytes] = []
        total = 0
        async for chunk in request.content.iter_chunked(64 * 1024):
            total += len(chunk)
            if total > max_bytes:
                raise web.HTTPRequestEntityTooLarge(max_size=max_bytes, actual_size=total)
            chunks.append(chunk)
        return b"".join(chunks)

    def build_app(self) -> web.Application:
        app = web.Application(client_max_size=self.config.proxy.max_body_bytes)
        app.router.add_get("/rift", self.handle_dashboard)
        app.router.add_get("/rift/", self.handle_dashboard)
        app.router.add_get("/rift/metrics", self.handle_metrics)
        app.router.add_get("/rift/api/state", self.handle_api_state)
        app.router.add_post("/rift/api/heal", self.handle_api_heal)
        app.router.add_post("/rift/api/heal/apply", self.handle_api_heal_apply)
        app.router.add_post("/rift/api/hibernate", self.handle_api_hibernate)
        app.router.add_post("/rift/api/forensics/{trap_id}/wake", self.handle_api_forensics_wake)
        app.router.add_route("*", "/{tail:.*}", self.handle_proxy)
        return app

    async def handle_dashboard(self, _: web.Request) -> web.Response:
        if not self._dashboard_path.exists():
            return web.Response(status=404, text="dashboard.html not found")
        return web.Response(
            text=self._dashboard_path.read_text(encoding="utf-8"),
            content_type="text/html",
            charset="utf-8",
        )

    async def handle_metrics(self, _: web.Request) -> web.Response:
        active_ms, hib_ms = self.state_machine.snapshot_durations_ms()
        body = self.metering.render_prometheus(
            active_ms=active_ms,
            hibernated_ms=hib_ms,
            state_name=self.state_machine.state.value,
            in_flight=self.state_machine.in_flight,
        )
        return web.Response(
            text=body,
            headers={"Content-Type": "text/plain; version=0.0.4; charset=utf-8"},
        )

    async def handle_api_state(self, _: web.Request) -> web.Response:
        active_ms, hib_ms = self.state_machine.snapshot_durations_ms()
        summary = self.metering.compute_summary(active_ms, hib_ms)
        state = self.state_machine.state
        ram_mb = 0 if state == VMState.HIBERNATED else self.config.metering.vm_ram_mb

        latest_job = self.healer.latest_job()
        latest_inc = self.healer.latest_incident()
        traps = [
            {
                "trap_id": t.trap_id,
                "ts_epoch": t.created_at_epoch,
                "attacker_ip": t.attacker_ip,
                "signature": t.signature,
                "category": t.category,
                "payload_path": t.payload_path,
                "clone_vm_id": t.clone_vm_id,
                "network_id": t.network_id,
                "egress_verified_false": t.egress_verified_false,
                "fork_ms": round(t.fork_ms, 2),
                "status": t.status,
            }
            for t in reversed(list(self.quarantine.traps.values()))
        ]

        payload = {
            "vm": {
                "id": self.config.virtax.machine_id,
                "state": state.value,
                "ram_mb": ram_mb,
                "in_flight": self.state_machine.in_flight,
                "idle_sec": round(self.state_machine.idle_seconds(), 1),
                "idle_timeout_sec": self.config.proxy.idle_timeout_sec,
                "wake_count": self.state_machine.wake_count,
                "hibernate_count": self.state_machine.hibernate_count,
                "last_wake_ms": round(self.state_machine.last_wake_ms, 2),
                "mode": "mock" if self.config.virtax.mock else "live",
            },
            "metering": summary,
            "points": [
                {
                    "point_id": p.point_id,
                    "name": p.name,
                    "captured_at": p.captured_at_epoch,
                    "capture_ms": round(p.capture_ms, 2),
                    "locked": p.locked,
                }
                for p in self.healer.points[-5:]
            ],
            "latest_incident": (
                {
                    "incident_id": latest_inc.incident_id,
                    "pre_crash_point_id": latest_inc.pre_crash_point_id,
                    "trigger_path": latest_inc.trigger_path,
                    "status": latest_inc.status,
                    "winning_patch": latest_inc.winning_patch,
                }
                if latest_inc
                else None
            ),
            "latest_heal": (
                {
                    "job_id": latest_job.job_id,
                    "point_id": latest_job.point_id,
                    "status": latest_job.status.value,
                    "total_ms": latest_job.total_ms,
                    "winning_patch": latest_job.winning_patch,
                    "universes": [
                        {
                            "universe_id": u.universe_id,
                            "patch_name": u.patch_name,
                            "machine_id": u.machine_id,
                            "egress_verified_false": u.egress_verified_false,
                            "fork_ms": u.fork_ms,
                            "crash_count": u.crash_count,
                            "p50_ms": u.p50_ms,
                            "status": u.status,
                            "detail": u.detail,
                        }
                        for u in latest_job.universes
                    ],
                }
                if latest_job
                else None
            ),
            "traps": traps[:20],
            "recent_requests": [
                {
                    "id": r.request_id,
                    "method": r.method,
                    "path": f"{r.path}?{r.query_string}" if r.query_string else r.path,
                    "status": r.status,
                    "latency_ms": round(r.latency_ms, 2),
                    "ts": r.timestamp_epoch,
                }
                for r in reversed(self.recorder.recent(12))
            ],
            "last_signal": self._last_event_signal,
        }
        return web.json_response(payload)

    async def handle_api_heal(self, request: web.Request) -> web.Response:
        try:
            data = await request.json() if request.can_read_body else {}
        except Exception:
            data = {}
        apply_winner = bool(data.get("apply", False))
        prod_base = await self._resolve_backend_base()
        job = await self.healer.run_heal(apply_winner=apply_winner, prod_base_url=prod_base)
        self._last_event_signal = {
            "type": "heal",
            "ts": time.time(),
            "winner": job.winning_patch,
            "detail": f"Heal complete in {job.total_ms:.0f}ms — winner: {job.winning_patch}",
        }
        return web.json_response(
            {
                "job_id": job.job_id,
                "winning_patch": job.winning_patch,
                "total_ms": job.total_ms,
                "universes": [
                    {
                        "patch_name": u.patch_name,
                        "status": u.status,
                        "crash_count": u.crash_count,
                        "fork_ms": u.fork_ms,
                        "p50_ms": u.p50_ms,
                        "detail": u.detail,
                    }
                    for u in job.universes
                ],
            }
        )

    async def handle_api_heal_apply(self, _: web.Request) -> web.Response:
        job = self.healer.latest_job()
        if not job or not job.winning_patch:
            return web.json_response({"error": "No winning patch available. Run heal first."}, status=400)
        patches = dict(self.healer.discover_patches())
        src = patches.get(job.winning_patch)
        if not src:
            return web.json_response({"error": f"Patch {job.winning_patch} not found"}, status=404)
        prod_base = await self._resolve_backend_base()
        ok = await self.healer.promote_patch(
            patch_name=job.winning_patch,
            patch_source=src,
            prod_base_url=prod_base,
        )
        return web.json_response({"applied": ok, "patch": job.winning_patch})

    async def handle_api_hibernate(self, _: web.Request) -> web.Response:
        hib_ms = await self.state_machine.try_hibernate_if_idle(force=True)
        return web.json_response(
            {"hibernated": hib_ms is not None, "hibernate_ms": round(hib_ms, 2) if hib_ms else None}
        )

    async def handle_api_forensics_wake(self, request: web.Request) -> web.Response:
        trap_id = request.match_info["trap_id"]
        try:
            trap, wake_ms = await self.quarantine.wake_trap(trap_id)
        except KeyError:
            return web.json_response({"error": f"Trap {trap_id} not found"}, status=404)
        return web.json_response(
            {
                "trap_id": trap.trap_id,
                "clone_vm_id": trap.clone_vm_id,
                "status": trap.status,
                "wake_ms": round(wake_ms, 2),
                "exec_hint": f"vx machine exec {trap.clone_vm_id} -- sh",
            }
        )

    async def handle_proxy(self, request: web.Request) -> web.Response:
        """Four-stage L7 request pipeline: Exploit Check -> Wake Gate -> Forward -> Anomaly."""
        # Reject HTTP request smuggling attempts (dual Content-Length + Transfer-Encoding)
        if "Transfer-Encoding" in request.headers and "Content-Length" in request.headers:
            return web.Response(status=400, text="Invalid conflicting framing headers")
        if len(request.headers.getall("Content-Length", [])) > 1:
            return web.Response(status=400, text="Duplicate Content-Length headers")

        body = await self._read_bounded_body(request)
        t_req_start = time.monotonic()
        client_ip = request.remote or "127.0.0.1"
        session_id = request.headers.get("X-Session-ID", client_ip)
        full_path = f"{request.path}?{request.query_string}" if request.query_string else request.path

        # Stage 1: Exploit Inspection -> Silent Quarantine Shunt
        if self.config.quarantine.enabled:
            match = self.detector.inspect(
                path=request.path,
                query_string=request.query_string,
                headers=request.headers,
                body=body,
            )
            if match is not None:
                try:
                    trap = await self.quarantine.shunt(
                        attacker_ip=client_ip,
                        payload_path=full_path,
                        match=match,
                    )
                    self._last_event_signal = {
                        "type": "exploit",
                        "ts": time.time(),
                        "trap_id": trap.trap_id,
                        "signature": match.signature,
                        "detail": f"Shunted {match.category} to {trap.clone_vm_id} (egress=False)",
                    }
                    # Return realistic decoy response so attacker does not realize they were trapped
                    return web.json_response(
                        {
                            "status": "ok",
                            "session": trap.trap_id,
                            "message": "Request processed.",
                        },
                        status=200,
                        headers={
                            "X-Rift-State": "quarantine-shunt",
                            "X-Rift-Trap-ID": trap.trap_id,
                            "X-Rift-Egress": "false",
                        },
                    )
                except Exception as exc:
                    logger.error("Quarantine shunt failed: %s", exc)
                    # Security invariant: NEVER fall back to production on exploit shunt failure
                    return web.Response(
                        status=503,
                        text="Service temporarily unavailable",
                        headers={"X-Rift-Error": "quarantine-shunt-failed"},
                    )

        # Stage 2: Single-Flight Wake Gate
        try:
            was_woken, wait_ms = await self.state_machine.acquire_active()
        except WakeBarrierError as exc:
            return web.Response(
                status=503,
                text=str(exc),
                headers={"Retry-After": "1", "X-Rift-Error": "wake-failed"},
            )

        # Stage 3: Forward to Production VM & Record into Ring Buffer
        try:
            base_url = await self._resolve_backend_base()
            target_url = f"{base_url}{full_path}"
            fwd_headers = strip_hop_by_hop(request.headers)
            fwd_headers["X-Forwarded-For"] = client_ip
            fwd_headers["X-Forwarded-Proto"] = request.scheme
            fwd_headers["X-Forwarded-Host"] = request.host

            assert self._session is not None
            upstream_status = 502
            upstream_body = b""
            upstream_headers: dict[str, str] = {}

            # Bounded connect retry during immediate post-wake socket bring-up
            last_err: Exception | None = None
            for attempt in range(3):
                try:
                    async with self._session.request(
                        request.method,
                        target_url,
                        headers=fwd_headers,
                        data=body if body else None,
                    ) as resp:
                        upstream_status = resp.status
                        upstream_body = await resp.read()
                        upstream_headers = strip_hop_by_hop(resp.headers)
                        last_err = None
                        break
                except (aiohttp.ClientConnectorError, ConnectionResetError) as exc:
                    last_err = exc
                    if attempt < 2:
                        await asyncio.sleep(0.05)

            if last_err is not None:
                return web.Response(
                    status=502,
                    text=f"Upstream unreachable: {last_err}",
                    headers={"X-Rift-Error": "upstream-unreachable"},
                )

            total_ms = (time.monotonic() - t_req_start) * 1000.0
            self.metering.emit(self.config.virtax.machine_id, "REQUEST", total_ms, {"status": upstream_status})
            self.recorder.record(
                session_id=session_id,
                method=request.method,
                path=request.path,
                query_string=request.query_string,
                headers=dict(request.headers),
                body=body,
                status=upstream_status,
                latency_ms=total_ms,
            )

            # Stage 4: Anomaly Trigger -> Lock Pre-Crash Point
            crash_header = self.config.proxy.crash_header
            is_crash = upstream_status >= 500 and (
                upstream_headers.get(crash_header) == "1"
                or b"CRASH" in upstream_body
                or upstream_status == 500
            )
            if is_crash:
                inc = await self.healer.record_crash_incident(
                    trigger_path=full_path,
                    trigger_status=upstream_status,
                    session_id=session_id,
                )
                self._last_event_signal = {
                    "type": "crash",
                    "ts": time.time(),
                    "incident_id": inc.incident_id,
                    "point_id": inc.pre_crash_point_id,
                    "detail": f"HTTP {upstream_status} on {full_path} — locked {inc.pre_crash_point_id}",
                }
            else:
                self._last_event_signal = {
                    "type": "request",
                    "ts": time.time(),
                    "status": upstream_status,
                    "woken": was_woken,
                    "latency_ms": round(total_ms, 2),
                    "detail": f"{request.method} {full_path} -> {upstream_status} ({total_ms:.1f}ms)",
                }

            # Inject transparent Rift telemetry headers
            upstream_headers["X-Rift-State"] = "woke-from-hibernate" if was_woken else "warm-running"
            upstream_headers["X-Rift-Wake-Ms"] = f"{wait_ms:.2f}" if was_woken else "0.00"
            upstream_headers["X-Rift-VM-ID"] = self.config.virtax.machine_id

            return web.Response(
                status=upstream_status,
                body=upstream_body,
                headers=upstream_headers,
            )
        finally:
            await self.state_machine.release()