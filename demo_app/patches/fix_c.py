"""Candidate Patch C (Wrong Return Status — STILL FAILS with HTTP 500)."""

from typing import Any


def handle_checkout(*, counter: int, promo: str) -> tuple[int, dict[str, Any]]:
    if promo.upper() == "CRASH":
        return 500, {"error": "fix_c returned 500 instead of graceful fallback", "counter": counter}
    return 200, {"status": "ok", "counter": counter, "promo": promo}