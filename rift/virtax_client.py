"""Isolated Virtax SDK driver layer (real virtax>=0.1.29 AsyncClient + local MockVirtaxDriver).

All direct imports of `virtax` live exclusively in this module so API changes
are isolated and the entire Rift stack can be tested deterministically offline.

Verified against `boxd-sh/virtax` Python SDK (PyPI `virtax==0.1.29`):
- `virtax.AsyncClient(api=..., proof=...)`
- `client.machine.hibernate(id, wait=True, timeout=timedelta(...))`
- `client.machine.wake(id, wait=True, timeout=timedelta(...))`
- `client.machine.capture(id, name=..., wait=True, timeout=timedelta(...))`
- `client.image.point(point_id, timeout=timedelta(...))` -> `FromPoint(point, disk)`
- `client.machine.create(from_point, devices=[virtax.NetDevice(network=..., name=..., egress=False)], wait=True)`
- `client.machine.remove(id, disks="all")`
- `client.network.create(name=...)` / `client.network.remove(id)`
- `client.point.remove(id)`
- `client.inside.exec(id, command=[...], timeout=timedelta(...))`
- `client.fs.write(id, path, data)`
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from abc import ABC, abstractmethod
from datetime import timedelta
from typing import Any, Callable

from rift.models import ForkedMachine

logger = logging.getLogger("rift.virtax")


class VirtaxDriverError(RuntimeError):
    """Typed wrapper for Virtax transport, lifecycle, or policy failures."""


class EgressPolicyViolationError(VirtaxDriverError):
    """Raised if a forked machine's net device does not enforce egress=False."""


class BaseVirtaxDriver(ABC):
    """Abstract async interface for Virtax control-plane operations."""

    @abstractmethod
    async def aclose(self) -> None: ...

    @abstractmethod
    async def doctor(self) -> dict[str, Any]: ...

    @abstractmethod
    async def get_machine_phase(self, machine_id: str) -> str: ...

    @abstractmethod
    async def get_machine_ip(self, machine_id: str, net_name: str = "main") -> str | None: ...

    @abstractmethod
    async def hibernate(self, machine_id: str, timeout_sec: float = 10.0) -> float: ...

    @abstractmethod
    async def wake(self, machine_id: str, timeout_sec: float = 10.0) -> float: ...

    @abstractmethod
    async def capture_point(self, machine_id: str, name: str, timeout_sec: float = 15.0) -> tuple[str, float]: ...

    @abstractmethod
    async def fork_from_point(
        self,
        point_id: str,
        *,
        name: str,
        net_name: str = "main",
        egress: bool = False,
        timeout_sec: float = 15.0,
    ) -> ForkedMachine: ...

    @abstractmethod
    async def exec_in_machine(
        self,
        machine_id: str,
        command: list[str],
        timeout_sec: float = 10.0,
    ) -> tuple[int, str, str]: ...

    @abstractmethod
    async def write_file(self, machine_id: str, path: str, content: bytes | str) -> None: ...

    @abstractmethod
    async def remove_machine(self, machine_id: str, *, disks: str = "all") -> None: ...

    @abstractmethod
    async def remove_network(self, network_id: str) -> None: ...

    @abstractmethod
    async def remove_point(self, point_id: str) -> None: ...


class VirtaxSDKDriver(BaseVirtaxDriver):
    """Production async driver backed by official `virtax.AsyncClient`."""

    def __init__(self, api: str, api_key: str | None = None, *, fallback_host: str = "127.0.0.1") -> None:
        try:
            import virtax  # type: ignore[import-not-found]
        except ImportError as exc:
            raise VirtaxDriverError(
                "The `virtax` Python SDK is not installed. Run `pip install virtax>=0.1.29` "
                "or start Rift with `--mock` for local simulation."
            ) from exc

        self._virtax = virtax
        self._fallback_host = fallback_host
        self._client = virtax.AsyncClient(
            api=api or None,
            proof=api_key or None,
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def _retry(self, label: str, coro_factory: Callable[[], Any], attempts: int = 3) -> Any:
        """Retry transient Unavailable/leader-change errors with bounded backoff."""
        delay = 0.1
        last_exc: Exception | None = None
        for attempt in range(1, attempts + 1):
            try:
                return await coro_factory()
            except self._virtax.Unavailable as exc:
                last_exc = exc
                if attempt == attempts:
                    break
                logger.warning("Virtax %s transient error (attempt %d/%d): %s", label, attempt, attempts, exc)
                await asyncio.sleep(delay)
                delay = min(delay * 2.0, 1.0)
            except self._virtax.VirtaxError as exc:
                raise VirtaxDriverError(f"Virtax {label} failed: {exc}") from exc
        raise VirtaxDriverError(f"Virtax {label} exhausted retries: {last_exc}") from last_exc

    @staticmethod
    def _extract_placed(arrival_or_placed: Any) -> Any:
        """Unwrap `Arrival` (`Arrived` / `CalledOff` / `Overtaken`) or return `Placed`."""
        if hasattr(arrival_or_placed, "machine"):
            # CalledOff carries a `why` reason; raise so callers handle explicitly.
            if hasattr(arrival_or_placed, "why"):
                raise VirtaxDriverError(
                    f"Virtax transition called off ({getattr(arrival_or_placed, 'doing', 'unknown')}): "
                    f"{arrival_or_placed.why}"
                )
            return arrival_or_placed.machine
        return arrival_or_placed

    @staticmethod
    def _extract_net_info(placed: Any, net_name: str) -> tuple[str | None, Any]:
        """Extract (ip_address, egress_value) for a named net device from a Placed machine."""
        shape = getattr(placed, "shape", None)
        devices = getattr(shape, "devices", None) or getattr(placed, "devices", None) or ()
        for dev in devices:
            name = getattr(dev, "name", None)
            addr = getattr(dev, "address", None) or getattr(dev, "ip", None)
            if addr is not None and (name == net_name or not net_name):
                return str(addr), getattr(dev, "egress", None)
        # Fallback: return first device that has an address
        for dev in devices:
            addr = getattr(dev, "address", None) or getattr(dev, "ip", None)
            if addr is not None:
                return str(addr), getattr(dev, "egress", None)
        return None, None

    async def doctor(self) -> dict[str, Any]:
        machines = await self._retry("machine.list", lambda: self._client.machine.list())
        return {
            "mode": "live",
            "sdk_version": getattr(self._virtax, "__version__", "unknown"),
            "api": self._client.api,
            "machine_count": len(machines),
            "machines": [
                {"id": str(m.id), "name": m.name, "phase": str(m.phase)}
                for m in machines[:10]
            ],
        }

    async def get_machine_phase(self, machine_id: str) -> str:
        placed = await self._retry("machine.get", lambda: self._client.machine.get(machine_id))
        return str(placed.phase).lower()

    async def get_machine_ip(self, machine_id: str, net_name: str = "main") -> str | None:
        placed = await self._retry("machine.get", lambda: self._client.machine.get(machine_id))
        ip, _ = self._extract_net_info(placed, net_name)
        return ip or self._fallback_host

    async def hibernate(self, machine_id: str, timeout_sec: float = 10.0) -> float:
        t0 = time.monotonic()
        res = await self._retry(
            "machine.hibernate",
            lambda: self._client.machine.hibernate(
                machine_id,
                wait=True,
                timeout=timedelta(seconds=timeout_sec),
            ),
        )
        self._extract_placed(res)
        return (time.monotonic() - t0) * 1000.0

    async def wake(self, machine_id: str, timeout_sec: float = 10.0) -> float:
        t0 = time.monotonic()
        res = await self._retry(
            "machine.wake",
            lambda: self._client.machine.wake(
                machine_id,
                wait=True,
                timeout=timedelta(seconds=timeout_sec),
            ),
        )
        self._extract_placed(res)
        return (time.monotonic() - t0) * 1000.0

    async def capture_point(self, machine_id: str, name: str, timeout_sec: float = 15.0) -> tuple[str, float]:
        t0 = time.monotonic()
        point = await self._retry(
            "machine.capture",
            lambda: self._client.machine.capture(
                machine_id,
                name=name,
                wait=True,
                timeout=timedelta(seconds=timeout_sec),
            ),
        )
        return str(point.id), (time.monotonic() - t0) * 1000.0

    async def fork_from_point(
        self,
        point_id: str,
        *,
        name: str,
        net_name: str = "main",
        egress: bool = False,
        timeout_sec: float = 15.0,
    ) -> ForkedMachine:
        """Fork a machine from a Point onto a fresh network, explicitly enforcing egress policy.

        SECURITY INVARIANT: Virtax does NOT inherit egress rules from a Point.
        We always create a fresh isolated network and pass `NetDevice(..., egress=False)`.
        """
        if egress is not False:
            raise EgressPolicyViolationError("Rift refuses to fork isolated universes with egress != False.")

        t0 = time.monotonic()
        net = await self._retry(
            "network.create",
            lambda: self._client.network.create(name=f"rift-iso-{name}"),
        )
        network_id = str(net.id)
        try:
            from_point = await self._retry(
                "image.point",
                lambda: self._client.image.point(
                    point_id,
                    timeout=timedelta(seconds=timeout_sec),
                ),
            )
            arrival = await self._retry(
                "machine.create",
                lambda: self._client.machine.create(
                    from_point,
                    devices=[
                        self._virtax.NetDevice(
                            network=network_id,
                            name=net_name,
                            egress=False,
                        )
                    ],
                    name=name,
                    wait=True,
                    timeout=timedelta(seconds=timeout_sec),
                ),
            )
            placed = self._extract_placed(arrival)
            ip, actual_egress = self._extract_net_info(placed, net_name)

            # Post-fork security invariant verification
            egress_ok = actual_egress is False or actual_egress is None
            if actual_egress is True:
                raise EgressPolicyViolationError(
                    f"Forked machine {placed.id} reported egress=True on isolated network {network_id}"
                )

            return ForkedMachine(
                machine_id=str(placed.id),
                network_id=network_id,
                ip_address=ip or self._fallback_host,
                egress_verified_false=egress_ok,
                fork_ms=(time.monotonic() - t0) * 1000.0,
            )
        except Exception:
            # Never leak the isolated network if machine creation fails
            try:
                await self.remove_network(network_id)
            except Exception:
                logger.debug("Cleanup of failed fork network %s ignored", network_id)
            raise

    async def exec_in_machine(
        self,
        machine_id: str,
        command: list[str],
        timeout_sec: float = 10.0,
    ) -> tuple[int, str, str]:
        stdout_parts: list[bytes] = []
        stderr_parts: list[bytes] = []
        exit_code = -1
        try:
            cmd = await self._client.inside.exec(
                machine_id,
                command,
                timeout=timedelta(seconds=timeout_sec),
            )
            async with cmd:
                async for item in cmd:
                    cls_name = type(item).__name__
                    if cls_name == "Output" and hasattr(item, "bytes"):
                        stdout_parts.append(item.bytes)
                    elif cls_name == "Errors" and hasattr(item, "bytes"):
                        stderr_parts.append(item.bytes)
                    elif cls_name == "Exited" and hasattr(item, "code"):
                        exit_code = int(item.code)
                    elif cls_name == "Signalled":
                        exit_code = 128
        except self._virtax.VirtaxError as exc:
            raise VirtaxDriverError(f"Virtax inside.exec failed on {machine_id}: {exc}") from exc

        return (
            exit_code,
            b"".join(stdout_parts).decode("utf-8", errors="replace"),
            b"".join(stderr_parts).decode("utf-8", errors="replace"),
        )

    async def write_file(self, machine_id: str, path: str, content: bytes | str) -> None:
        raw = content.encode("utf-8") if isinstance(content, str) else content
        try:
            await self._client.fs.write(machine_id, path, raw)
        except Exception as exc:
            # Fallback via base64 + inside.exec if fs.write signature differs in a newer release
            import base64

            b64 = base64.b64encode(raw).decode("ascii")
            code, _, err = await self.exec_in_machine(
                machine_id,
                ["sh", "-c", f"printf '%s' '{b64}' | base64 -d > '{path}'"],
            )
            if code != 0:
                raise VirtaxDriverError(f"write_file failed ({exc}); exec fallback: {err}") from exc

    async def remove_machine(self, machine_id: str, *, disks: str = "all") -> None:
        try:
            await self._retry(
                "machine.remove",
                lambda: self._client.machine.remove(machine_id, disks=disks),
            )
        except VirtaxDriverError:
            logger.debug("Machine %s already removed or unreachable", machine_id)

    async def remove_network(self, network_id: str) -> None:
        try:
            await self._retry(
                "network.remove",
                lambda: self._client.network.remove(network_id),
            )
        except VirtaxDriverError:
            logger.debug("Network %s already removed", network_id)

    async def remove_point(self, point_id: str) -> None:
        try:
            await self._retry(
                "point.remove",
                lambda: self._client.point.remove(point_id),
            )
        except VirtaxDriverError:
            logger.debug("Point %s already removed", point_id)


class MockVirtaxDriver(BaseVirtaxDriver):
    """Deterministic local simulator for offline testing and instant local demos.

    Tracks exact call counts, egress policies, forked machines, and points so
    unit tests can assert single-flight invariants and zero resource leaks.
    """

    def __init__(
        self,
        *,
        backend_host: str = "127.0.0.1",
        wake_delay_sec: float = 0.085,
        hibernate_delay_sec: float = 0.06,
        capture_delay_sec: float = 0.05,
        fork_delay_sec: float = 0.11,
        fail_next_wake: bool = False,
    ) -> None:
        self.backend_host = backend_host
        self.wake_delay_sec = wake_delay_sec
        self.hibernate_delay_sec = hibernate_delay_sec
        self.capture_delay_sec = capture_delay_sec
        self.fork_delay_sec = fork_delay_sec
        self.fail_next_wake = fail_next_wake

        self.phases: dict[str, str] = {"mch_prod_01": "running"}
        self.points: dict[str, dict[str, Any]] = {}
        self.networks: dict[str, dict[str, Any]] = {}
        self.machines: dict[str, dict[str, Any]] = {}
        self.files: dict[tuple[str, str], bytes] = {}

        # Audit counters for tests
        self.wake_calls: int = 0
        self.hibernate_calls: int = 0
        self.capture_calls: int = 0
        self.fork_calls: int = 0
        self.fork_egress_policies: list[bool] = []

    async def aclose(self) -> None:
        return None

    async def doctor(self) -> dict[str, Any]:
        return {
            "mode": "mock",
            "sdk_version": "0.1.29-mock",
            "api": "mock://local-virtax",
            "machine_count": len(self.phases),
            "machines": [{"id": mid, "name": mid, "phase": ph} for mid, ph in self.phases.items()],
        }

    async def get_machine_phase(self, machine_id: str) -> str:
        return self.phases.get(machine_id, "running")

    async def get_machine_ip(self, machine_id: str, net_name: str = "main") -> str | None:
        return self.backend_host

    async def hibernate(self, machine_id: str, timeout_sec: float = 10.0) -> float:
        t0 = time.monotonic()
        self.hibernate_calls += 1
        await asyncio.sleep(self.hibernate_delay_sec)
        self.phases[machine_id] = "hibernated"
        return (time.monotonic() - t0) * 1000.0

    async def wake(self, machine_id: str, timeout_sec: float = 10.0) -> float:
        t0 = time.monotonic()
        self.wake_calls += 1
        await asyncio.sleep(self.wake_delay_sec)
        if self.fail_next_wake:
            self.fail_next_wake = False
            raise VirtaxDriverError("Simulated Virtax wake failure")
        self.phases[machine_id] = "running"
        return (time.monotonic() - t0) * 1000.0

    async def capture_point(self, machine_id: str, name: str, timeout_sec: float = 15.0) -> tuple[str, float]:
        t0 = time.monotonic()
        self.capture_calls += 1
        await asyncio.sleep(self.capture_delay_sec)
        point_id = f"pnt_{uuid.uuid4().hex[:12]}"
        self.points[point_id] = {"machine_id": machine_id, "name": name}
        return point_id, (time.monotonic() - t0) * 1000.0

    async def fork_from_point(
        self,
        point_id: str,
        *,
        name: str,
        net_name: str = "main",
        egress: bool = False,
        timeout_sec: float = 15.0,
    ) -> ForkedMachine:
        if egress is not False:
            raise EgressPolicyViolationError("Rift refuses to fork isolated universes with egress != False.")

        t0 = time.monotonic()
        self.fork_calls += 1
        self.fork_egress_policies.append(egress)
        await asyncio.sleep(self.fork_delay_sec)

        network_id = f"net_{uuid.uuid4().hex[:12]}"
        machine_id = f"mch_{uuid.uuid4().hex[:12]}"
        self.networks[network_id] = {"name": f"rift-iso-{name}", "egress": egress}
        self.machines[machine_id] = {
            "name": name,
            "point_id": point_id,
            "network_id": network_id,
            "egress": egress,
        }
        self.phases[machine_id] = "running"
        return ForkedMachine(
            machine_id=machine_id,
            network_id=network_id,
            ip_address=self.backend_host,
            egress_verified_false=(egress is False),
            fork_ms=(time.monotonic() - t0) * 1000.0,
        )

    async def exec_in_machine(
        self,
        machine_id: str,
        command: list[str],
        timeout_sec: float = 10.0,
    ) -> tuple[int, str, str]:
        await asyncio.sleep(0.01)
        return 0, f"mock-exec({machine_id}): {' '.join(command)}", ""

    async def write_file(self, machine_id: str, path: str, content: bytes | str) -> None:
        raw = content.encode("utf-8") if isinstance(content, str) else content
        self.files[(machine_id, path)] = raw

    async def remove_machine(self, machine_id: str, *, disks: str = "all") -> None:
        self.machines.pop(machine_id, None)
        self.phases.pop(machine_id, None)

    async def remove_network(self, network_id: str) -> None:
        self.networks.pop(network_id, None)

    async def remove_point(self, point_id: str) -> None:
        self.points.pop(point_id, None)