"""Typed configuration loader with environment overrides and secret redaction."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


@dataclass(slots=True)
class VirtaxConfig:
    api: str = ""
    api_key: str = ""
    machine_id: str = "mch_prod_01"
    net_name: str = "main"
    mock: bool = False


@dataclass(slots=True)
class ProxyConfig:
    listen_host: str = "0.0.0.0"
    listen_port: int = 8080
    backend_host: str = "127.0.0.1"
    backend_port: int = 9000
    idle_timeout_sec: float = 10.0
    max_wake_wait_sec: float = 5.0
    max_body_bytes: int = 1_048_576
    upstream_timeout_sec: float = 15.0
    crash_header: str = "X-Rift-Crash"


@dataclass(slots=True)
class RecorderConfig:
    window_sec: float = 60.0
    max_requests: int = 200


@dataclass(slots=True)
class HealerConfig:
    point_interval_sec: float = 15.0
    max_points: int = 3
    universes: int = 3
    branch_timeout_sec: float = 8.0
    patches_dir: str = "demo_app/patches"
    app_patch_path: str = "/app/patch.py"
    reload_path: str = "/reload"


@dataclass(slots=True)
class QuarantineConfig:
    enabled: bool = True
    trap_idle_sec: float = 15.0
    egress_policy: bool = False


@dataclass(slots=True)
class MeteringConfig:
    db_path: str = "rift_metering.db"
    batch_size: int = 100
    flush_interval_ms: int = 250
    vm_ram_mb: int = 512
    vm_vcpus: int = 2
    cost_per_active_sec_usd: float = 0.0001


@dataclass(slots=True)
class RiftConfig:
    virtax: VirtaxConfig = field(default_factory=VirtaxConfig)
    proxy: ProxyConfig = field(default_factory=ProxyConfig)
    recorder: RecorderConfig = field(default_factory=RecorderConfig)
    healer: HealerConfig = field(default_factory=HealerConfig)
    quarantine: QuarantineConfig = field(default_factory=QuarantineConfig)
    metering: MeteringConfig = field(default_factory=MeteringConfig)

    def validate(self) -> None:
        if self.quarantine.egress_policy is not False:
            raise ValueError(
                "Security invariant violated: quarantine.egress_policy must be False."
            )
        if not self.virtax.mock and not self.virtax.api:
            raise ValueError(
                "VIRTAX_API (or virtax.api in config.yaml) is required when mock=false."
            )
        if self.proxy.max_body_bytes <= 0:
            raise ValueError("proxy.max_body_bytes must be positive.")
        if self.healer.max_points < 1:
            raise ValueError("healer.max_points must be >= 1.")

    def redacted_summary(self) -> dict[str, Any]:
        """Return safe config dictionary with secrets redacted for startup logs."""
        return {
            "virtax": {
                "api": self.virtax.api or "(mock)",
                "api_key": "<redacted>" if self.virtax.api_key else "(none)",
                "machine_id": self.virtax.machine_id,
                "net_name": self.virtax.net_name,
                "mock": self.virtax.mock,
            },
            "proxy": {
                "listen": f"{self.proxy.listen_host}:{self.proxy.listen_port}",
                "backend": f"{self.proxy.backend_host}:{self.proxy.backend_port}",
                "idle_timeout_sec": self.proxy.idle_timeout_sec,
                "max_wake_wait_sec": self.proxy.max_wake_wait_sec,
                "max_body_bytes": self.proxy.max_body_bytes,
            },
            "healer": {
                "point_interval_sec": self.healer.point_interval_sec,
                "max_points": self.healer.max_points,
                "universes": self.healer.universes,
                "patches_dir": self.healer.patches_dir,
            },
            "quarantine": {
                "enabled": self.quarantine.enabled,
                "egress_policy": self.quarantine.egress_policy,
            },
            "metering": {
                "db_path": self.metering.db_path,
                "vm_ram_mb": self.metering.vm_ram_mb,
            },
        }


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def load_config(path: str | Path | None = None, *, mock_override: bool | None = None) -> RiftConfig:
    """Load RiftConfig from YAML file and apply environment variable overrides."""
    data: dict[str, Any] = {}
    if path is not None:
        cfg_path = Path(path)
        if cfg_path.exists():
            with cfg_path.open("r", encoding="utf-8") as fh:
                loaded = yaml.safe_load(fh)
                if isinstance(loaded, dict):
                    data = loaded

    v_raw = data.get("virtax", {}) or {}
    p_raw = data.get("proxy", {}) or {}
    r_raw = data.get("recorder", {}) or {}
    h_raw = data.get("healer", {}) or {}
    q_raw = data.get("quarantine", {}) or {}
    m_raw = data.get("metering", {}) or {}

    mock_flag = _env_bool("RIFT_MOCK", bool(v_raw.get("mock", False)))
    if mock_override is not None:
        mock_flag = mock_override

    cfg = RiftConfig(
        virtax=VirtaxConfig(
            api=os.getenv("VIRTAX_API", str(v_raw.get("api", ""))).strip(),
            api_key=os.getenv("VIRTAX_API_KEY", "").strip(),
            machine_id=os.getenv("RIFT_MACHINE_ID", str(v_raw.get("machine_id", "mch_prod_01"))),
            net_name=os.getenv("RIFT_NET_NAME", str(v_raw.get("net_name", "main"))),
            mock=mock_flag,
        ),
        proxy=ProxyConfig(
            listen_host=os.getenv("RIFT_LISTEN_HOST", str(p_raw.get("listen_host", "0.0.0.0"))),
            listen_port=int(os.getenv("RIFT_LISTEN_PORT", p_raw.get("listen_port", 8080))),
            backend_host=os.getenv("RIFT_BACKEND_HOST", str(p_raw.get("backend_host", "127.0.0.1"))),
            backend_port=int(os.getenv("RIFT_BACKEND_PORT", p_raw.get("backend_port", 9000))),
            idle_timeout_sec=float(os.getenv("RIFT_IDLE_SECONDS", p_raw.get("idle_timeout_sec", 10.0))),
            max_wake_wait_sec=float(os.getenv("RIFT_MAX_WAKE_WAIT", p_raw.get("max_wake_wait_sec", 5.0))),
            max_body_bytes=int(p_raw.get("max_body_bytes", 1_048_576)),
            upstream_timeout_sec=float(p_raw.get("upstream_timeout_sec", 15.0)),
            crash_header=str(p_raw.get("crash_header", "X-Rift-Crash")),
        ),
        recorder=RecorderConfig(
            window_sec=float(r_raw.get("window_sec", 60.0)),
            max_requests=int(r_raw.get("max_requests", 200)),
        ),
        healer=HealerConfig(
            point_interval_sec=float(h_raw.get("point_interval_sec", 15.0)),
            max_points=int(h_raw.get("max_points", 3)),
            universes=int(h_raw.get("universes", 3)),
            branch_timeout_sec=float(h_raw.get("branch_timeout_sec", 8.0)),
            patches_dir=str(h_raw.get("patches_dir", "demo_app/patches")),
            app_patch_path=str(h_raw.get("app_patch_path", "/app/patch.py")),
            reload_path=str(h_raw.get("reload_path", "/reload")),
        ),
        quarantine=QuarantineConfig(
            enabled=bool(q_raw.get("enabled", True)),
            trap_idle_sec=float(q_raw.get("trap_idle_sec", 15.0)),
            egress_policy=bool(q_raw.get("egress_policy", False)),
        ),
        metering=MeteringConfig(
            db_path=os.getenv("RIFT_DB_PATH", str(m_raw.get("db_path", "rift_metering.db"))),
            batch_size=int(m_raw.get("batch_size", 100)),
            flush_interval_ms=int(m_raw.get("flush_interval_ms", 250)),
            vm_ram_mb=int(m_raw.get("vm_ram_mb", 512)),
            vm_vcpus=int(m_raw.get("vm_vcpus", 2)),
            cost_per_active_sec_usd=float(m_raw.get("cost_per_active_sec_usd", 0.0001)),
        ),
    )
    cfg.validate()
    return cfg