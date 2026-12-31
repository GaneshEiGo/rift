#!/usr/bin/env python3
"""Real-World Virtax Benchmark Harness for Rift.

Runs N iterations of hibernate, wake, point capture, and CoW fork (with egress=False)
against either a live Virtax cluster or MockVirtaxDriver, and outputs a Markdown table
of measured p50/p95/max latencies.
"""

from __future__ import annotations

import argparse
import asyncio
from pathlib import Path

from rift.config import load_config
from rift.metering import percentile
from rift.virtax_client import MockVirtaxDriver, VirtaxSDKDriver


async def run_benchmarks(iterations: int, config_path: str, mock: bool, out_md: str | None) -> str:
    cfg = load_config(config_path, mock_override=True if mock else None)
    driver = (
        MockVirtaxDriver(backend_host=cfg.proxy.backend_host)
        if cfg.virtax.mock
        else VirtaxSDKDriver(api=cfg.virtax.api, api_key=cfg.virtax.api_key)
    )
    vm_id = cfg.virtax.machine_id

    hib_ms: list[float] = []
    wake_ms: list[float] = []
    cap_ms: list[float] = []
    fork_ms: list[float] = []

    try:
        for i in range(iterations):
            h = await driver.hibernate(vm_id)
            hib_ms.append(h)

            w = await driver.wake(vm_id)
            wake_ms.append(w)

            pid, c = await driver.capture_point(vm_id, name=f"rift-bench-{i}")
            cap_ms.append(c)

            forked = await driver.fork_from_point(
                pid,
                name=f"bench-fork-{i}",
                net_name=cfg.virtax.net_name,
                egress=False,
            )
            fork_ms.append(forked.fork_ms)

            # Clean up benchmark artifacts immediately
            await driver.remove_machine(forked.machine_id, disks="all")
            await driver.remove_network(forked.network_id)
            await driver.remove_point(pid)
    finally:
        await driver.aclose()

    mode = "Mock Simulator" if cfg.virtax.mock else f"Live Virtax ({cfg.virtax.api})"
    rows = [
        ("Hibernate (`machine.hibernate`)", hib_ms),
        ("Wake (`machine.wake`)", wake_ms),
        ("Point Capture (`machine.capture`)", cap_ms),
        ("CoW Fork + `egress=False` Net", fork_ms),
    ]

    lines = [
        f"# Rift Benchmark Results ({mode}, N={iterations})",
        "",
        "| Operation | p50 (ms) | p95 (ms) | Max (ms) |",
        "| :--- | ---: | ---: | ---: |",
    ]
    for label, vals in rows:
        lines.append(
            f"| {label} | {percentile(vals, 50):.2f} | {percentile(vals, 95):.2f} | {max(vals):.2f} |"
        )
    table = "\n".join(lines) + "\n"

    if out_md:
        p = Path(out_md)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(table, encoding="utf-8")

    return table


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark Virtax primitives used by Rift.")
    parser.add_argument("-n", "--iterations", type=int, default=10, help="Number of trials per operation")
    parser.add_argument("--config", default="config.yaml", help="Path to config.yaml")
    parser.add_argument("--mock", action="store_true", help="Run against local MockVirtaxDriver")
    parser.add_argument("--out", default="docs/benchmarks.md", help="Output Markdown path")
    args = parser.parse_args()

    result = asyncio.run(run_benchmarks(args.iterations, args.config, args.mock, args.out))
    print(result)


if __name__ == "__main__":
    main()