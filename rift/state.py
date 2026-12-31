"""Race-free Single-Flight Wake Barrier and VM Lifecycle State Machine.

Guarantees:
1. Concurrent arrivals during HIBERNATED/WAKING trigger exactly ONE `wake()` call.
2. Leader cancellation/disconnect NEVER cancels the shared wake for other waiters.
3. Idle `hibernate()` NEVER fires while `in_flight > 0`.
4. Arrivals during `HIBERNATING` await `_hib_fut` before waking (no wake/hibernate race).
5. Monotonic clock (`time.monotonic()`) tracks exact `active_ms` vs `hibernated_ms`
   with live in-progress deltas at query time.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Awaitable, Callable

from rift.models import VMState

logger = logging.getLogger("rift.state")

WakeCallback = Callable[[], Awaitable[float]]
HibernateCallback = Callable[[], Awaitable[float]]
TransitionHook = Callable[[VMState, VMState, float], None]


class WakeBarrierError(RuntimeError):
    """Raised when waking a hibernated machine fails or times out."""


class MachineStateMachine:
    """Thread/task-safe lifecycle controller for a single Virtax production machine."""

    def __init__(
        self,
        machine_id: str,
        *,
        wake_fn: WakeCallback,
        hibernate_fn: HibernateCallback,
        idle_timeout_sec: float = 10.0,
        max_wake_wait_sec: float = 5.0,
        initial_state: VMState = VMState.RUNNING,
        on_transition: TransitionHook | None = None,
    ) -> None:
        self.machine_id = machine_id
        self._wake_fn = wake_fn
        self._hibernate_fn = hibernate_fn
        self.idle_timeout_sec = idle_timeout_sec
        self.max_wake_wait_sec = max_wake_wait_sec
        self._on_transition = on_transition

        self._lock = asyncio.Lock()
        self._state: VMState = initial_state
        self._in_flight: int = 0
        now = time.monotonic()
        self._last_active_mono: float = now
        self._state_entered_mono: float = now

        # Closed-interval totals (ms)
        self._active_ms_total: float = 0.0
        self._hibernated_ms_total: float = 0.0
        self._wake_count: int = 0
        self._hibernate_count: int = 0
        self._last_wake_ms: float = 0.0

        # Single-flight futures & strong task refs (prevent GC mid-flight)
        self._wake_fut: asyncio.Future[float] | None = None
        self._hib_fut: asyncio.Future[float] | None = None
        self._bg_tasks: set[asyncio.Task[None]] = set()

    @property
    def state(self) -> VMState:
        return self._state

    @property
    def in_flight(self) -> int:
        return self._in_flight

    @property
    def wake_count(self) -> int:
        return self._wake_count

    @property
    def hibernate_count(self) -> int:
        return self._hibernate_count

    @property
    def last_wake_ms(self) -> float:
        return self._last_wake_ms

    def _record_state_exit_locked(self, new_state: VMState) -> float:
        """Close the current state interval using monotonic time and switch states."""
        now = time.monotonic()
        elapsed_ms = max(0.0, (now - self._state_entered_mono) * 1000.0)
        old_state = self._state
        if old_state in (VMState.RUNNING, VMState.WAKING, VMState.BOOTING):
            self._active_ms_total += elapsed_ms
        elif old_state in (VMState.HIBERNATED, VMState.HIBERNATING):
            self._hibernated_ms_total += elapsed_ms
        self._state = new_state
        self._state_entered_mono = now
        if self._on_transition is not None and old_state != new_state:
            try:
                self._on_transition(old_state, new_state, elapsed_ms)
            except Exception:
                logger.debug("Transition hook error ignored", exc_info=True)
        return elapsed_ms

    def snapshot_durations_ms(self) -> tuple[float, float]:
        """Return (active_ms, hibernated_ms) including the live in-progress interval."""
        elapsed_ms = max(0.0, (time.monotonic() - self._state_entered_mono) * 1000.0)
        active = self._active_ms_total
        hibernated = self._hibernated_ms_total
        if self._state in (VMState.RUNNING, VMState.WAKING, VMState.BOOTING):
            active += elapsed_ms
        elif self._state in (VMState.HIBERNATED, VMState.HIBERNATING):
            hibernated += elapsed_ms
        return active, hibernated

    def idle_seconds(self) -> float:
        if self._in_flight > 0 or self._state != VMState.RUNNING:
            return 0.0
        return max(0.0, time.monotonic() - self._last_active_mono)

    def _spawn_bg(self, coro: Awaitable[None]) -> None:
        task = asyncio.create_task(coro)
        self._bg_tasks.add(task)
        task.add_done_callback(self._bg_tasks.discard)

    async def acquire_active(self, timeout_sec: float | None = None) -> tuple[bool, float]:
        """Ensure the VM is RUNNING and increment `in_flight`.

        Returns `(was_woken, wait_ms)`. Caller MUST call `await release()` in a `finally` block.
        """
        budget = timeout_sec if timeout_sec is not None else self.max_wake_wait_sec
        t0 = time.monotonic()
        was_woken = False

        while True:
            hib_fut: asyncio.Future[float] | None = None
            wake_fut: asyncio.Future[float] | None = None

            async with self._lock:
                if self._state == VMState.RUNNING:
                    self._in_flight += 1
                    self._last_active_mono = time.monotonic()
                    return was_woken, (time.monotonic() - t0) * 1000.0

                if self._state == VMState.HIBERNATING and self._hib_fut is not None:
                    hib_fut = self._hib_fut
                elif self._state in (VMState.HIBERNATED, VMState.UNKNOWN):
                    was_woken = True
                    self._record_state_exit_locked(VMState.WAKING)
                    wake_fut = asyncio.get_running_loop().create_future()
                    self._wake_fut = wake_fut
                    self._spawn_bg(self._run_wake(wake_fut, budget))
                elif self._state == VMState.WAKING and self._wake_fut is not None:
                    was_woken = True
                    wake_fut = self._wake_fut
                else:
                    # BOOTING or transient without future: wait briefly
                    await asyncio.sleep(0.01)
                    continue

            remaining = max(0.01, budget - (time.monotonic() - t0))
            if hib_fut is not None:
                try:
                    async with asyncio.timeout(remaining):
                        await asyncio.shield(hib_fut)
                except TimeoutError as exc:
                    raise WakeBarrierError("Timed out waiting for in-progress hibernate to finish") from exc
                except Exception:
                    # Hibernate itself failed; loop will re-check current state cleanly
                    pass
                continue

            assert wake_fut is not None
            try:
                async with asyncio.timeout(remaining):
                    await asyncio.shield(wake_fut)
            except TimeoutError as exc:
                raise WakeBarrierError(
                    f"Timed out waiting {budget:.2f}s for VM {self.machine_id} to wake"
                ) from exc
            except Exception as exc:
                raise WakeBarrierError(f"VM {self.machine_id} wake failed: {exc}") from exc

    async def _run_wake(self, fut: asyncio.Future[float], timeout_sec: float) -> None:
        """Detached single-flight wake executor; never poisoned by caller cancellation."""
        try:
            async with asyncio.timeout(timeout_sec):
                wake_ms = await self._wake_fn()
        except Exception as exc:
            async with self._lock:
                self._record_state_exit_locked(VMState.HIBERNATED)
                self._wake_fut = None
            if not fut.done():
                fut.set_exception(exc)
                # Retrieve exception to avoid "Future exception was never retrieved" if all waiters left
                fut.exception()
            return
        except BaseException as exc:
            async with self._lock:
                self._record_state_exit_locked(VMState.HIBERNATED)
                self._wake_fut = None
            if not fut.done():
                fut.set_exception(exc)
                fut.exception()
            raise
        else:
            async with self._lock:
                self._record_state_exit_locked(VMState.RUNNING)
                self._last_active_mono = time.monotonic()
                self._wake_count += 1
                self._last_wake_ms = wake_ms
                self._wake_fut = None
            if not fut.done():
                fut.set_result(wake_ms)

    async def release(self) -> None:
        """Decrement `in_flight` and refresh `last_active_mono`."""
        async with self._lock:
            self._in_flight = max(0, self._in_flight - 1)
            self._last_active_mono = time.monotonic()

    async def try_hibernate_if_idle(self, *, force: bool = False) -> float | None:
        """Hibernate the VM iff RUNNING, `in_flight == 0`, and idle >= `idle_timeout_sec`."""
        async with self._lock:
            if self._state != VMState.RUNNING or self._in_flight > 0:
                return None
            if not force and (time.monotonic() - self._last_active_mono) < self.idle_timeout_sec:
                return None
            self._record_state_exit_locked(VMState.HIBERNATING)
            hib_fut = asyncio.get_running_loop().create_future()
            self._hib_fut = hib_fut

        try:
            hib_ms = await self._hibernate_fn()
        except Exception as exc:
            async with self._lock:
                self._record_state_exit_locked(VMState.RUNNING)
                self._hib_fut = None
            if not hib_fut.done():
                hib_fut.set_exception(exc)
                hib_fut.exception()
            logger.warning("Hibernate failed for %s: %s", self.machine_id, exc)
            return None
        else:
            async with self._lock:
                self._record_state_exit_locked(VMState.HIBERNATED)
                self._hibernate_count += 1
                self._hib_fut = None
            if not hib_fut.done():
                hib_fut.set_result(hib_ms)
            return hib_ms