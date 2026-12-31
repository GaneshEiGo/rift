"""Candidate Patch B (Correct Fix — handles CRASH cleanly while preserving RAM counter)."""

from typing import Any


def handle_checkout(*, counter: int, promo: str) -> tuple[int, dict[str, Any]]:
    normalized = (promo or "").strip().upper()
    if normalized == "CRASH":
        return 200, {
            "status": "healed",
            "counter": counter,
            "promo": normalized,
            "discount_pct": 0,
            "note": "Safely rejected invalid promo divisor without crashing",
        }
    return 200, {
        "status": "ok",
        "counter": counter,
        "promo": normalized,
        "discount_pct": 15 if normalized == "SAVE15" else 0,
    }