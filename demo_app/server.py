"""Stateful demo application for Rift Gateway.

Holds an in-memory counter and session ledger (proving RAM survives Virtax
hibernate/wake) and supports deterministic immutable hot-patch swaps via
POST /reload without restarting the process.
"""

from __future__ import annotations

import os
import time
from typing import Any, Callable

from aiohttp import web

PatchHandler = Callable[..., tuple[int, dict[str, Any]]]


def _default_checkout(*, counter: int, promo: str) -> tuple[int, dict[str, Any]]:
    """Deliberate deterministic bug: crashes with HTTP 500 on promo=CRASH."""
    if promo.upper() == "CRASH":
        raise ZeroDivisionError("Promo discount divisor collapsed to zero on promo=CRASH")
    return 200, {
        "status": "ok",
        "counter": counter,
        "promo": promo,
        "discount_pct": 15 if promo.upper() == "SAVE15" else 0,
    }


class AppState:
    """Owns durable in-memory state outside the hot-swappable patch policy."""

    def __init__(self) -> None:
        self.counter: int = 0
        self.started_at: float = time.time()
        self.pid: int = os.getpid()
        self.active_patch_name: str = "unpatched"
        self.policy_version: int = 0
        self.checkout_fn: PatchHandler = _default_checkout


def create_app() -> web.Application:
    app = web.Application()
    state = AppState()
    app["state"] = state

    async def handle_root(_: web.Request) -> web.Response:
        state.counter += 1
        return web.json_response(
            {
                "service": "rift-demo-app",
                "counter": state.counter,
                "pid": state.pid,
                "patch": state.active_patch_name,
                "policy_version": state.policy_version,
                "uptime_sec": round(time.time() - state.started_at, 2),
            }
        )

    async def handle_checkout(request: web.Request) -> web.Response:
        state.counter += 1
        promo = request.query.get("promo", "NONE")
        fn = state.checkout_fn  # capture snapshot once per request
        try:
            status, payload = fn(counter=state.counter, promo=promo)
            payload["patch"] = state.active_patch_name
            payload["pid"] = state.pid
            return web.json_response(payload, status=status)
        except Exception as exc:
            return web.json_response(
                {
                    "error": f"CRASH: {type(exc).__name__}: {exc}",
                    "counter": state.counter,
                    "patch": state.active_patch_name,
                },
                status=500,
                headers={"X-Rift-Crash": "1"},
            )

    async def handle_crash(request: web.Request) -> web.Response:
        # Alias for /checkout?promo=CRASH
        state.counter += 1
        fn = state.checkout_fn
        try:
            status, payload = fn(counter=state.counter, promo="CRASH")
            payload["patch"] = state.active_patch_name
            return web.json_response(payload, status=status)
        except Exception as exc:
            return web.json_response(
                {"error": f"CRASH: {exc}", "counter": state.counter},
                status=500,
                headers={"X-Rift-Crash": "1"},
            )

    async def handle_reload(request: web.Request) -> web.Response:
        """Atomic immutable snapshot swap of `checkout_fn` without losing RAM counter."""
        data = await request.json()
        patch_name = str(data.get("patch_name", "custom.py"))
        patch_source = str(data.get("patch_source", ""))
        ns: dict[str, Any] = {}
        try:
            compiled = compile(patch_source, patch_name, "exec")
            exec(compiled, ns)  # noqa: S102
            fn = ns.get("handle_checkout")
            if not callable(fn):
                return web.json_response({"error": "patch missing handle_checkout()"}, status=400)
        except Exception as exc:
            return web.json_response({"error": f"patch compile error: {exc}"}, status=400)

        # Atomic reference swap on event-loop thread
        state.checkout_fn = fn
        state.active_patch_name = patch_name
        state.policy_version += 1
        return web.json_response(
            {
                "reloaded": True,
                "patch": patch_name,
                "policy_version": state.policy_version,
                "preserved_counter": state.counter,
            }
        )

    async def handle_health(_: web.Request) -> web.Response:
        return web.json_response({"ok": True, "counter": state.counter, "patch": state.active_patch_name})

    app.router.add_get("/", handle_root)
    app.router.add_get("/checkout", handle_checkout)
    app.router.add_get("/crash", handle_crash)
    app.router.add_post("/reload", handle_reload)
    app.router.add_get("/health", handle_health)
    return app


if __name__ == "__main__":
    port = int(os.getenv("DEMO_APP_PORT", "9000"))
    web.run_app(create_app(), host="0.0.0.0", port=port)