# Rift — Stateful Scale-to-Zero, Time-Travel & Quarantine Gateway for Virtax

Built by **Team Reqox (GaneshEiGo)** for the **Virtax Holiday Hackathon**.

Rift is an async L7 reverse proxy and control plane written in Python (`asyncio` + `aiohttp` + `aiosqlite`) on top of the official `virtax` Python SDK (`virtax>=0.1.29`). It composes all four Virtax primitives — **Machine**, **Disk (CoW)**, **Network (eBPF `egress=False`)**, and **Point (CoW RAM + Disk)** — into a single gateway with three core capabilities:

1. **Stateful Zero-RAM Sleep & Single-Flight Instant Wake:** Hibernates idle stateful VMs to `0% CPU / 0 MB RAM` and holds incoming HTTP requests behind a race-free `asyncio.Lock` + `asyncio.Future` single-flight barrier while waking the VM (~90ms) with live RAM intact.
2. **Time-Travel Counterfactual Crash Healing:** Maintains a rolling `Point` ring buffer and a 60-second HTTP request ring buffer. On a `500` crash, `rift heal` locks the pre-crash `Point`, forks **3 parallel `egress=False` universes**, applies candidate hot-patches without restarting the process, replays the exact crashing traffic burst concurrently, and optionally promotes the winning patch (`--apply`) to production.
3. **Silent Exploit Shunting & Forensics:** Matches deterministic exploit signatures (path traversal, SQLi, command injection, XSS, scanners) and transparently shunts the request into a disposable `egress=False` clone forked from the latest clean `Point`, then immediately hibernates the clone at 0 MB RAM as a frozen forensic artifact (`rift forensics wake <trap_id>`).
4. **Per-Millisecond Metering Ledger & Control Console:** WAL-mode SQLite metering ledger (`GET /rift/metrics` in Prometheus `0.0.4` format) + a zero-build, Swiss-minimalist live SVG Control Console at `GET /rift`.

> **Positioning Note:** Virtax natively supports wake-on-connection for HTTP hosts (`vx host create --wakes`). Rift does not claim to invent wake-on-connection; rather, Rift puts a programmable gateway in front of stateful services so the same proxy loop can coordinate request recording, parallel counterfactual crash healing, inline exploit shunting, and per-millisecond metering.

## Architecture

```text
[Client / Attacker]
       │  HTTP :8080
       ▼
┌────────────────────────────────────────────────────────────────┐
│ RIFT GATEWAY (aiohttp + Single-Flight Wake + SQLite WAL)       │
│  1. Exploit Detector (deterministic signatures)                │
│  2. Single-Flight Wake Barrier (20 reqs -> 1 machine.wake())   │
│  3. Bounded 60s Request Ring Buffer + X-Rift-* Telemetry       │
│  4. Rolling CoW Point Scheduler + Parallel Healer              │
└───────┬────────────────────────┬───────────────────────┬───────┘
        │ Normal / Wake          │ Crash 500             │ Exploit
        ▼                        ▼                       ▼
┌────────────────┐     ┌──────────────────────┐   ┌──────────────────┐
│ Production VM  │     │ 3x Parallel Forks    │   │ Quarantine Clone │
│ hibernate/wake │     │ (egress=False eBPF)  │   │ (egress=False)   │
│ 0 MB idle RAM  │     │ Hot-patch + Replay   │   │ -> hibernate()   │
└────────────────┘     └──────────────────────┘   └──────────────────┘
```

## Quick Start (Local Mock Mode — 30 Seconds)

Run the entire stack locally with zero cluster setup to verify the proxy, Control Console (`/rift`), healer, and test suite:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# Terminal 1: Start stateful demo app on :9000
python3 demo_app/server.py

# Terminal 2: Start Rift Gateway in local mock mode on :8080
rift --mock up

# Open the live SVG Control Console:
# http://127.0.0.1:8080/rift

# Terminal 3: Run the 3-act demo script
bash scripts/demo_traffic.sh
```

## Running on a Real Virtax Server (Linux KVM + Kernel >= 6.17)

```bash
# 1. Provision a Virtax microVM for demo_app
bash scripts/setup_vm.sh

# 2. Export your Virtax cluster credentials and machine ID
export VIRTAX_API="https://your-control-node"
export VIRTAX_API_KEY="your-api-key"
export RIFT_MACHINE_ID="mch_xxxxxxxxxxxx"

# 3. Verify SDK connectivity
rift doctor

# 4. Launch Rift Gateway + Live Rich TUI + Web Console
rift up

# 5. Run real-world latency benchmarks (10 iterations)
python3 scripts/benchmark.py -n 10 --out docs/benchmarks.md
```

## Verification & Tests

```bash
pytest -v
```

Tests verify:
- **Single-flight invariant:** 20 concurrent arrivals to a hibernated VM fire exactly `1` `machine.wake()` call.
- **Leader-cancellation safety:** Cancelling the first waiter does not abort wake for remaining waiters.
- **Hibernate-in-flight guard:** Idle reaper never hibernates while `in_flight > 0`.
- **Mandatory `egress=False` invariant:** Every heal universe and quarantine fork creates a fresh isolated network with `egress=False` (Virtax does not inherit egress from a `Point`).
- **Zero resource leaks:** All temporary heal clones and networks are torn down inside `AsyncExitStack` + `asyncio.shield`.
- **SQLite WAL & Prometheus `0.0.4`:** Exact savings math and valid histogram/counter/gauge exposition.

## What Was Built During the Hackathon

Everything in this repository (`rift/`, `demo_app/`, `scripts/`, `tests/`, `config.yaml`, `pyproject.toml`) was designed, engineered, and tested from scratch during the Virtax Holiday Hackathon (December 31, 2026 – January 2, 2027).
## Live Hardware Benchmarks (Virtax `/dev/kvm`)

Measured on a live single-node Virtax cluster (`worker-0`, `512 MiB` RAM, `2 vCPU`, private eBPF network `rift-prod`) via `scripts/benchmark.py`:

| Operation | p50 (ms) | p95 (ms) | Max (ms) |
| :--- | ---: | ---: | ---: |
| Hibernate (`machine.hibernate`) | 218.43 | 544.22 | 714.36 |
| Wake (`machine.wake`) | 82.75 | 305.80 | 464.96 |
| Point Capture (`machine.capture`) | 155.45 | 307.81 | 359.99 |
| CoW Fork + `egress=False` Net | 176.03 | 264.44 | 298.24 |

### End-to-End Demo Verification (`scripts/demo_traffic.sh`)

- **Total Requests / Exploit Shunts:** `5 / 1`
- **Active Time / Hibernated Time:** `15,607.1 ms` / `853.7 ms`
- **Wake Latency (p50 / p95):** `258.6 ms` / `258.6 ms`
- **Point Capture (p50):** `504.1 ms`
- **CoW Fork (p50):** `397.1 ms`
- **Estimated Cost Saved:** `$0.000085`