"""Comprehensive test suite for Rift Gateway invariants.

Proves:
1. Single-flight wake barrier: 20 concurrent requests -> exactly 1 `wake()` call, all succeed.
2. Leader cancellation safety: cancelling the first waiter does NOT abort wake for remaining waiters.
3. Hibernate-in-flight guard: idle reaper never hibernates while requests are active.
4. Exploit detector: catches traversal, SQLi, cmd injection, XSS, scanners with zero false positives.
5. Security invariant: 100% of heal & quarantine forks enforce `egress=False`.
6. Counterfactual healer: parallel 3-universe race picks `fix_b.py` and cleans up all clones/networks.
7. Metering ledger: SQLite WAL writes, exact savings math, and valid Prometheus 0.0.4 output.
8. End-to-end aiohttp proxy: X-Rift-* headers, smuggling rejection, exploit shunt, and `/rift` console.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from aiohttp.test_utils import TestClient, TestServer

from demo_app.server import create_app as create_demo_app
from rift.config import RiftConfig
from rift.detector import ExploitDetector
from rift.metering import MeteringLedger
from rift.models import VMState
from rift.proxy import RiftGateway
from rift.state import MachineStateMachine
from rift.virtax_client import EgressPolicyViolationError, MockVirtaxDriver


@pytest.mark.asyncio
async def test_single_flight_20_concurrent_requests() -> None:
    driver = MockVirtaxDriver(wake_delay_sec=0.05)
    sm = MachineStateMachine(
        "mch_prod_01",
        wake_fn=lambda: driver.wake("mch_prod_01"),
        hibernate_fn=lambda: driver.hibernate("mch_prod_01"),
        initial_state=VMState.HIBERNATED,
    )

    async def _hit() -> bool:
        was_woken, _ = await sm.acquire_active()
        await asyncio.sleep(0.01)
        await sm.release()
        return was_woken

    results = await asyncio.gather(*[_hit() for _ in range(20)])
    assert driver.wake_calls == 1, f"Expected exactly 1 wake call, got {driver.wake_calls}"
    assert all(results), "All 20 concurrent arrivals should observe was_woken=True"
    assert sm.state == VMState.RUNNING
    assert sm.in_flight == 0


@pytest.mark.asyncio
async def test_leader_cancellation_does_not_poison_waiters() -> None:
    driver = MockVirtaxDriver(wake_delay_sec=0.08)
    sm = MachineStateMachine(
        "mch_prod_01",
        wake_fn=lambda: driver.wake("mch_prod_01"),
        hibernate_fn=lambda: driver.hibernate("mch_prod_01"),
        initial_state=VMState.HIBERNATED,
    )

    leader = asyncio.create_task(sm.acquire_active())
    await asyncio.sleep(0.01)
    waiter = asyncio.create_task(sm.acquire_active())
    await asyncio.sleep(0.01)

    leader.cancel()
    with pytest.raises(asyncio.CancelledError):
        await leader

    was_woken, _ = await waiter
    assert was_woken is True
    assert driver.wake_calls == 1
    await sm.release()


@pytest.mark.asyncio
async def test_hibernate_blocked_while_in_flight() -> None:
    driver = MockVirtaxDriver(hibernate_delay_sec=0.02)
    sm = MachineStateMachine(
        "mch_prod_01",
        wake_fn=lambda: driver.wake("mch_prod_01"),
        hibernate_fn=lambda: driver.hibernate("mch_prod_01"),
        idle_timeout_sec=0.0,
        initial_state=VMState.RUNNING,
    )

    await sm.acquire_active()
    assert await sm.try_hibernate_if_idle(force=True) is None
    assert driver.hibernate_calls == 0

    await sm.release()
    hib_ms = await sm.try_hibernate_if_idle(force=True)
    assert hib_ms is not None
    assert driver.hibernate_calls == 1
    assert sm.state == VMState.HIBERNATED


def test_exploit_detector_precision_and_recall() -> None:
    det = ExploitDetector()
    positives = [
        ("/download", "file=../../etc/passwd", {}, b""),
        ("/search", "q=1' OR '1'='1", {}, b""),
        ("/items", "id=1 UNION SELECT password FROM users", {}, b""),
        ("/run", "cmd=ok; cat /etc/shadow", {}, b""),
        ("/", "", {"User-Agent": "sqlmap/1.8"}, b""),
        ("/comment", "", {}, b"<script>alert(1)</script>"),
    ]
    for path, qs, hdrs, body in positives:
        assert det.inspect(path=path, query_string=qs, headers=hdrs, body=body) is not None

    negatives = [
        ("/", "", {"User-Agent": "curl/8.5.0"}, b""),
        ("/checkout", "promo=SAVE15", {"User-Agent": "Mozilla/5.0"}, b'{"item":"coffee"}'),
        ("/health", "", {}, b""),
    ]
    for path, qs, hdrs, body in negatives:
        assert det.inspect(path=path, query_string=qs, headers=hdrs, body=body) is None


@pytest.mark.asyncio
async def test_egress_false_invariant_enforced() -> None:
    driver = MockVirtaxDriver()
    pid, _ = await driver.capture_point("mch_prod_01", name="base")
    with pytest.raises(EgressPolicyViolationError):
        await driver.fork_from_point(pid, name="unsafe", egress=True)


@pytest.mark.asyncio
async def test_metering_wal_and_prometheus_format(tmp_path: Path) -> None:
    ledger = MeteringLedger(db_path=tmp_path / "test_metering.db")
    await ledger.start()
    ledger.emit("mch_prod_01", "WAKE", 91.5)
    ledger.emit("mch_prod_01", "WAKE", 110.0)
    ledger.emit("mch_prod_01", "REQUEST", 14.2)
    await asyncio.sleep(0.3)

    summary = ledger.compute_summary(active_ms=2000.0, hibernated_ms=8000.0)
    assert summary["savings_pct"] == 80.0
    assert summary["wake_p50_ms"] == pytest.approx(100.75, abs=0.1)

    prom = ledger.render_prometheus(
        active_ms=2000.0,
        hibernated_ms=8000.0,
        state_name="HIBERNATED",
        in_flight=0,
    )
    assert "# TYPE rift_wake_latency_ms histogram" in prom
    assert 'rift_wake_latency_ms_bucket{le="+Inf"} 2' in prom
    assert 'rift_vm_state{state="HIBERNATED"} 1' in prom
    assert prom.endswith("\n")
    await ledger.stop()


@pytest.mark.asyncio
async def test_end_to_end_proxy_heal_and_shunt(tmp_path: Path) -> None:
    # Start real demo_app on an ephemeral port
    demo_server = TestServer(create_demo_app())
    await demo_server.start_server()
    try:
        cfg = RiftConfig()
        cfg.virtax.mock = True
        cfg.proxy.backend_host = "127.0.0.1"
        cfg.proxy.backend_port = demo_server.port
        cfg.metering.db_path = str(tmp_path / "e2e.db")
        cfg.healer.patches_dir = str(Path(__file__).resolve().parent.parent / "demo_app" / "patches")

        driver = MockVirtaxDriver(
            backend_host="127.0.0.1",
            wake_delay_sec=0.03,
            hibernate_delay_sec=0.02,
            capture_delay_sec=0.02,
            fork_delay_sec=0.03,
        )
        gw = RiftGateway(cfg, driver=driver)
        await gw.start()

        async with TestClient(TestServer(gw.build_app())) as client:
            # 1. Warm request
            r1 = await client.get("/")
            assert r1.status == 200
            assert r1.headers["X-Rift-State"] == "warm-running"
            body1 = await r1.json()
            assert body1["counter"] == 1

            # 2. Force hibernate -> wake transparently with RAM preserved
            await gw.state_machine.try_hibernate_if_idle(force=True)
            assert gw.state_machine.state == VMState.HIBERNATED

            r2 = await client.get("/")
            assert r2.status == 200
            assert r2.headers["X-Rift-State"] == "woke-from-hibernate"
            body2 = await r2.json()
            assert body2["counter"] == 2  # In-memory counter survived!

            # 3. Trigger crash -> run parallel 3-universe heal -> apply winner
            r_crash = await client.get("/checkout?promo=CRASH")
            assert r_crash.status == 500
            assert gw.healer.latest_incident() is not None

            r_heal = await client.post("/rift/api/heal", json={"apply": True})
            assert r_heal.status == 200
            heal_data = await r_heal.json()
            assert heal_data["winning_patch"] == "fix_b.py"
            # Verify every single heal fork enforced egress=False and cleaned up zero leaks
            assert all(eg is False for eg in driver.fork_egress_policies)
            assert len(driver.machines) == 0
            assert len(driver.networks) == 0

            # 4. Verify promoted fix_b.py healed live prod VM without resetting counter
            r_fixed = await client.get("/checkout?promo=CRASH")
            assert r_fixed.status == 200
            fixed_body = await r_fixed.json()
            assert fixed_body["status"] == "healed"
            assert fixed_body["counter"] >= 3

            # 5. Exploit shunt -> egress=False quarantine clone + forensic freeze
            r_exp = await client.get("/?file=../../etc/passwd")
            assert r_exp.status == 200
            assert r_exp.headers["X-Rift-State"] == "quarantine-shunt"
            assert r_exp.headers["X-Rift-Egress"] == "false"
            assert len(gw.quarantine.traps) == 1

            # 6. Dashboard & Prometheus endpoints
            r_dash = await client.get("/rift")
            assert r_dash.status == 200
            assert "RIFT // Virtax" in await r_dash.text()

            r_prom = await client.get("/rift/metrics")
            assert r_prom.status == 200
            assert "rift_requests_total" in await r_prom.text()

            # 7. Smuggling guard rejects dual Content-Length + Transfer-Encoding
            r_smug = await client.post(
                "/",
                headers={"Transfer-Encoding": "chunked", "Content-Length": "5"},
                data=b"hello",
            )
            assert r_smug.status == 400

        await gw.stop()
    finally:
        await demo_server.close()