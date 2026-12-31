"""Shared typed data models for Rift Gateway."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class VMState(str, Enum):
    """Lifecycle states tracked by the Rift single-flight state machine."""

    UNKNOWN = "UNKNOWN"
    BOOTING = "BOOTING"
    RUNNING = "RUNNING"
    HIBERNATING = "HIBERNATING"
    HIBERNATED = "HIBERNATED"
    WAKING = "WAKING"


class HealStatus(str, Enum):
    """Execution states for a counterfactual heal job."""

    PENDING = "pending"
    FORKING = "forking"
    PATCHING = "patching"
    REPLAYING = "replaying"
    DONE = "done"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass(frozen=True, slots=True)
class RecordedRequest:
    """Bounded, redacted HTTP request captured in the rolling ring buffer."""

    request_id: str
    session_id: str
    timestamp_mono: float
    timestamp_epoch: float
    method: str
    path: str
    query_string: str
    headers: dict[str, str]
    body: bytes
    body_sha256: str
    status: int
    latency_ms: float


@dataclass(frozen=True, slots=True)
class ExploitMatch:
    """Result of a deterministic exploit signature hit."""

    signature: str
    category: str
    location: str
    matched_sample: str


@dataclass(slots=True)
class PointRecord:
    """Tracked CoW Point captured from the production VM."""

    point_id: str
    machine_id: str
    captured_at_epoch: float
    capture_ms: float
    name: str
    locked: bool = False


@dataclass(slots=True)
class IncidentRecord:
    """Recorded production crash incident bound to a pre-crash Point."""

    incident_id: str
    timestamp_epoch: float
    pre_crash_point_id: str
    trigger_path: str
    trigger_status: int
    session_id: str
    status: str = "open"
    winning_patch: str | None = None


@dataclass(slots=True)
class UniverseResult:
    """Outcome of one isolated counterfactual replay universe."""

    universe_id: str
    patch_name: str
    machine_id: str
    network_id: str
    egress_verified_false: bool
    fork_ms: float
    replay_requests: int
    crash_count: int
    p50_ms: float
    p99_ms: float
    status: str  # "green" | "red" | "failed"
    detail: str = ""
    sample_response: str = ""


@dataclass(slots=True)
class HealJob:
    """Full counterfactual healing run across N parallel universes."""

    job_id: str
    incident_id: str
    point_id: str
    status: HealStatus
    created_at_epoch: float
    finished_at_epoch: float | None = None
    total_ms: float = 0.0
    winning_patch: str | None = None
    universes: list[UniverseResult] = field(default_factory=list)
    error: str | None = None


@dataclass(slots=True)
class TrapSession:
    """Isolated quarantine clone created for an attacker session."""

    trap_id: str
    attacker_ip: str
    signature: str
    category: str
    payload_path: str
    point_id: str
    clone_vm_id: str
    network_id: str
    egress_verified_false: bool
    fork_ms: float
    created_at_epoch: float
    hibernated_at_epoch: float | None = None
    status: str = "active"  # "active" | "hibernated" | "woken"
    commands_count: int = 1


@dataclass(frozen=True, slots=True)
class MeteringEvent:
    """Immutable telemetry event queued to the SQLite WAL ledger."""

    event_id: str
    timestamp_epoch: float
    vm_id: str
    event_type: str
    duration_ms: float
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ForkedMachine:
    """Handle returned by the Virtax driver after forking from a Point."""

    machine_id: str
    network_id: str
    ip_address: str
    egress_verified_false: bool
    fork_ms: float