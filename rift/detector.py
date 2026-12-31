"""Deterministic Exploit Signature Detector & Silent Quarantine Shunt Manager.

Note: This is a transparent routing policy driven by a documented signature set,
not a general-purpose production WAF.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
import urllib.parse
import uuid
from typing import Callable, Mapping

from rift.metering import MeteringLedger
from rift.models import ExploitMatch, TrapSession
from rift.virtax_client import BaseVirtaxDriver

logger = logging.getLogger("rift.detector")

EXPLOIT_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("path_traversal_dotdot", "PATH_TRAVERSAL", re.compile(r"(\.\./|\.\.\\|%2e%2e)", re.IGNORECASE)),
    ("path_traversal_etc", "PATH_TRAVERSAL", re.compile(r"(/etc/passwd|/etc/shadow|/proc/self)", re.IGNORECASE)),
    ("sqli_union", "SQL_INJECTION", re.compile(r"\bunion\s+(all\s+)?select\b", re.IGNORECASE)),
    ("sqli_tautology", "SQL_INJECTION", re.compile(r"('\s*or\s+'?1'?\s*=\s*'?1|;\s*drop\s+table)", re.IGNORECASE)),
    ("cmd_injection", "CMD_INJECTION", re.compile(r"(;\s*(cat|id|whoami|curl|wget|sh|bash)\b|\$\([^)]+\))", re.IGNORECASE)),
    ("xss_script", "XSS", re.compile(r"(<script\b|javascript:)", re.IGNORECASE)),
)

SCANNER_USER_AGENTS = ("sqlmap", "nikto", "nmap", "masscan", "acunetix")


class ExploitDetector:
    """Fast, zero-dependency deterministic exploit detector."""

    def inspect(
        self,
        *,
        path: str,
        query_string: str,
        headers: Mapping[str, str],
        body: bytes,
    ) -> ExploitMatch | None:
        decoded_target = urllib.parse.unquote(f"{path}?{query_string}" if query_string else path)
        for sig, category, pattern in EXPLOIT_RULES:
            m = pattern.search(decoded_target)
            if m:
                return ExploitMatch(
                    signature=sig,
                    category=category,
                    location="url",
                    matched_sample=m.group(0)[:64],
                )

        ua = (headers.get("User-Agent") or headers.get("user-agent") or "").lower()
        for scanner in SCANNER_USER_AGENTS:
            if scanner in ua:
                return ExploitMatch(
                    signature=f"scanner_ua_{scanner}",
                    category="SCANNER",
                    location="header:User-Agent",
                    matched_sample=ua[:64],
                )

        if body:
            body_text = body[:8192].decode("utf-8", errors="ignore")
            decoded_body = urllib.parse.unquote(body_text)
            for sig, category, pattern in EXPLOIT_RULES:
                m = pattern.search(decoded_body)
                if m:
                    return ExploitMatch(
                        signature=sig,
                        category=category,
                        location="body",
                        matched_sample=m.group(0)[:64],
                    )

        return None


class QuarantineManager:
    """Forks isolated `egress=False` clones for trapped attackers and freezes them as forensics."""

    def __init__(
        self,
        driver: BaseVirtaxDriver,
        metering: MeteringLedger,
        *,
        machine_id: str,
        net_name: str = "main",
        trap_idle_sec: float = 15.0,
        get_latest_point_id: Callable[[], str | None],
    ) -> None:
        self._driver = driver
        self._metering = metering
        self._machine_id = machine_id
        self._net_name = net_name
        self._trap_idle_sec = trap_idle_sec
        self._get_latest_point_id = get_latest_point_id

        self.traps: dict[str, TrapSession] = {}
        self._ip_to_trap: dict[str, str] = {}
        self._bg_tasks: set[asyncio.Task[None]] = set()

    def _spawn(self, coro) -> None:
        t = asyncio.create_task(coro)
        self._bg_tasks.add(t)
        t.add_done_callback(self._bg_tasks.discard)

    async def shunt(
        self,
        *,
        attacker_ip: str,
        payload_path: str,
        match: ExploitMatch,
    ) -> TrapSession:
        """Fork a dedicated `egress=False` clone from the latest clean Point and freeze it."""
        point_id = self._get_latest_point_id()
        if not point_id:
            point_id, cap_ms = await self._driver.capture_point(
                self._machine_id,
                name=f"rift-quarantine-base-{int(time.time())}",
            )
            self._metering.emit(self._machine_id, "CAPTURE", cap_ms, {"reason": "quarantine_base"})

        trap_id = f"trap_{uuid.uuid4().hex[:8]}"
        forked = await self._driver.fork_from_point(
            point_id,
            name=trap_id,
            net_name=self._net_name,
            egress=False,  # Mandatory security invariant
        )
        self._metering.emit(
            forked.machine_id,
            "FORK",
            forked.fork_ms,
            {"kind": "quarantine", "trap_id": trap_id, "egress": False},
        )
        self._metering.emit(
            forked.machine_id,
            "EXPLOIT_SHUNT",
            forked.fork_ms,
            {"trap_id": trap_id, "signature": match.signature, "attacker_ip": attacker_ip},
        )

        # Immediately hibernate the quarantine clone to freeze attacker RAM at 0 MB host RAM
        hib_ms = await self._driver.hibernate(forked.machine_id)
        self._metering.emit(
            forked.machine_id,
            "HIBERNATE",
            hib_ms,
            {"kind": "quarantine_freeze", "trap_id": trap_id},
        )

        trap = TrapSession(
            trap_id=trap_id,
            attacker_ip=attacker_ip,
            signature=match.signature,
            category=match.category,
            payload_path=payload_path[:256],
            point_id=point_id,
            clone_vm_id=forked.machine_id,
            network_id=forked.network_id,
            egress_verified_false=forked.egress_verified_false,
            fork_ms=forked.fork_ms,
            created_at_epoch=time.time(),
            hibernated_at_epoch=time.time(),
            status="hibernated",
        )
        self.traps[trap_id] = trap
        self._ip_to_trap[attacker_ip] = trap_id
        await self._metering.save_trap(trap)
        return trap

    async def wake_trap(self, trap_id: str) -> tuple[TrapSession, float]:
        """Wake a frozen quarantine VM (~90ms) for live forensic inspection."""
        trap = self.traps.get(trap_id)
        if trap is None:
            raise KeyError(f"Unknown trap_id: {trap_id}")
        wake_ms = await self._driver.wake(trap.clone_vm_id)
        trap.status = "woken"
        self._metering.emit(
            trap.clone_vm_id,
            "WAKE",
            wake_ms,
            {"kind": "forensics_wake", "trap_id": trap_id},
        )
        await self._metering.save_trap(trap)
        return trap, wake_ms

    async def cleanup_all(self) -> int:
        """Destroy all quarantine clones and their isolated networks cleanly."""
        removed = 0
        for trap in list(self.traps.values()):
            await self._driver.remove_machine(trap.clone_vm_id, disks="all")
            await self._driver.remove_network(trap.network_id)
            removed += 1
        self.traps.clear()
        self._ip_to_trap.clear()
        return removed