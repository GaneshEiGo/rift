"""Candidate Patch A (Naive Guard — STILL FAILS on promo=CRASH)."""

from typing import Any


def handle_checkout(*, counter: int, promo: str) -> tuple[int, dict[str, Any]]:
    # Wrong check: only guards lowercase 'crash', fails on uppercase 'CRASH'
    if promo == "crash":
        return 200, {"status": "ok", "counter": counter, "promo": promo}
    if promo.upper() == "CRASH":
        raise ZeroDivisionError("fix_a failed: case-sensitive guard missed CRASH")
    return 200, {"status": "ok", "counter": counter, "promo": promo}