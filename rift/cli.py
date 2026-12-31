"""Rift Click CLI and Rich Live TUI."""

from __future__ import annotations

import asyncio
import json
import signal
import sys
from pathlib import Path

import click
import httpx
from aiohttp import web
from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from rift.config import load_config
from rift.proxy import RiftGateway

console = Console()


def _render_tui(gateway: RiftGateway) -> Layout:
    active_ms, hib_ms = gateway.state_machine.snapshot_durations_ms()
    summary = gateway.metering.compute_summary(active_ms, hib_ms)
    state = gateway.state_machine.state.value
    ram_mb = 0 if state == "HIBERNATED" else gateway.config.metering.vm_ram_mb

    state_color = {
        "RUNNING": "green",
        "WAKING": "blue",
        "HIBERNATING": "yellow",
        "HIBERNATED": "bright_black",
    }.get(state, "white")

    header = Text()
    header.append("RIFT // VIRTAX GATEWAY   ", style="bold white")
    header.append(f"[{state}]", style=f"bold {state_color}")
    header.append(f"   VM: {gateway.config.virtax.machine_id}   RAM: {ram_mb} MB   ", style="cyan")
    header.append(
        f"Console: http://127.0.0.1:{gateway.config.proxy.listen_port}/rift",
        style="underline blue",
    )

    kpi_table = Table.grid(expand=True, padding=(0, 2))
    kpi_table.add_column(justify="left")
    kpi_table.add_column(justify="left")
    kpi_table.add_column(justify="left")
    kpi_table.add_column(justify="left")
    kpi_table.add_row(
        f"[bold]Saved:[/bold] [green]{summary['savings_pct']:.1f}%[/green] (${summary['cost_saved_usd']:.5f})",
        f"[bold]Wake p50:[/bold] {summary['wake_p50_ms']:.1f} ms",
        f"[bold]Requests:[/bold] {summary['requests_total']} (in-flight: {gateway.state_machine.in_flight})",
        f"[bold]Shunts:[/bold] [red]{summary['exploit_shunts_total']}[/red]  [bold]Points:[/bold] {len(gateway.healer.points)}",
    )

    req_table = Table(title="Recent Proxied Requests", expand=True, box=None)
    req_table.add_column("Method", width=7)
    req_table.add_column("Path")
    req_table.add_column("Status", width=8)
    req_table.add_column("Latency", justify="right", width=10)
    for r in reversed(gateway.recorder.recent(6)):
        st_style = "red" if r.status >= 500 else "green"
        req_table.add_row(r.method, r.path, f"[{st_style}]{r.status}[/{st_style}]", f"{r.latency_ms:.1f} ms")

    heal_table = Table(title="Latest Counterfactual Heal Matrix", expand=True, box=None)
    heal_table.add_column("Patch")
    heal_table.add_column("Fork")
    heal_table.add_column("Crashes")
    heal_table.add_column("Egress")
    heal_table.add_column("Verdict")
    job = gateway.healer.latest_job()
    if job:
        for u in job.universes:
            verdict = "[green]PASS[/green]" if u.status == "green" else "[red]FAIL[/red]"
            heal_table.add_row(
                u.patch_name,
                f"{u.fork_ms:.0f}ms",
                str(u.crash_count),
                "blocked" if u.egress_verified_false else "OPEN",
                verdict,
            )
    else:
        heal_table.add_row("-", "-", "-", "-", "No heal job run yet")

    layout = Layout()
    layout.split_column(
        Layout(Panel(header, border_style="blue"), size=3),
        Layout(Panel(kpi_table, title="Live Metering Ledger", border_style="white"), size=4),
        Layout(name="body"),
    )
    layout["body"].split_row(
        Layout(Panel(req_table, border_style="bright_black")),
        Layout(Panel(heal_table, border_style="bright_black")),
    )
    return layout


@click.group()
@click.option("--config", "config_path", default="config.yaml", show_default=True, help="Path to config.yaml")
@click.option("--mock", is_flag=True, default=False, help="Run with local MockVirtaxDriver simulator")
@click.pass_context
def main(ctx: click.Context, config_path: str, mock: bool) -> None:
    """Rift — Stateful Scale-to-Zero, Time-Travel Healing & Quarantine Gateway for Virtax."""
    ctx.ensure_object(dict)
    ctx.obj["config_path"] = config_path
    ctx.obj["mock"] = mock


@main.command()
@click.option("--no-tui", is_flag=True, default=False, help="Run without live Rich TUI")
@click.pass_context
def up(ctx: click.Context, no_tui: bool) -> None:
    """Start the Rift L7 reverse proxy, idle reaper, rolling Point loop, and dashboard."""
    cfg = load_config(ctx.obj["config_path"], mock_override=True if ctx.obj["mock"] else None)

    async def _run() -> None:
        gateway = RiftGateway(cfg)
        await gateway.start()
        app = gateway.build_app()
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, cfg.proxy.listen_host, cfg.proxy.listen_port)
        await site.start()

        stop_event = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, stop_event.set)
            except NotImplementedError:
                pass

        if no_tui or not sys.stdout.isatty():
            console.print(
                f"[bold blue]Rift Gateway[/bold blue] listening on "
                f"http://{cfg.proxy.listen_host}:{cfg.proxy.listen_port} "
                f"(Console: /rift | Metrics: /rift/metrics)"
            )
            await stop_event.wait()
        else:
            with Live(_render_tui(gateway), refresh_per_second=4, console=console) as live:
                while not stop_event.is_set():
                    live.update(_render_tui(gateway))
                    await asyncio.sleep(0.25)

        await runner.cleanup()
        await gateway.stop()

    asyncio.run(_run())


@main.command()
@click.option("--api", default="http://127.0.0.1:8080", show_default=True, help="Running Rift gateway URL")
@click.option("--apply", "apply_winner", is_flag=True, default=False, help="Promote winning patch to live prod VM")
def heal(api: str, apply_winner: bool) -> None:
    """Trigger parallel 3-universe counterfactual healing from the locked pre-crash Point."""
    resp = httpx.post(f"{api.rstrip('/')}/rift/api/heal", json={"apply": apply_winner}, timeout=30.0)
    resp.raise_for_status()
    data = resp.json()

    table = Table(title=f"Counterfactual Heal Job {data['job_id']} ({data['total_ms']} ms)")
    table.add_column("Patch", style="bold")
    table.add_column("Fork (ms)", justify="right")
    table.add_column("p50 (ms)", justify="right")
    table.add_column("Crashes", justify="right")
    table.add_column("Verdict")
    table.add_column("Detail")

    for u in data["universes"]:
        verdict = "[bold green]PASS (200)[/bold green]" if u["status"] == "green" else "[bold red]FAIL (500)[/bold red]"
        table.add_row(
            u["patch_name"],
            f"{u['fork_ms']:.1f}",
            f"{u['p50_ms']:.1f}",
            str(u["crash_count"]),
            verdict,
            u["detail"],
        )
    console.print(table)
    if data.get("winning_patch"):
        console.print(f"[bold green]Winner:[/bold green] {data['winning_patch']}" + (" (applied to prod)" if apply_winner else ""))
    else:
        console.print("[bold red]No candidate patch passed.[/bold red]")


@main.group()
def forensics() -> None:
    """Inspect and wake frozen quarantine attacker VMs."""


@forensics.command("list")
@click.option("--api", default="http://127.0.0.1:8080", show_default=True)
def forensics_list(api: str) -> None:
    """List all shunted & hibernated attacker trap sessions."""
    resp = httpx.get(f"{api.rstrip('/')}/rift/api/state", timeout=10.0)
    resp.raise_for_status()
    traps = resp.json().get("traps", [])

    table = Table(title="Quarantine Forensics (egress=False)")
    table.add_column("Trap ID", style="bold")
    table.add_column("Attacker IP")
    table.add_column("Category")
    table.add_column("Payload Path")
    table.add_column("Clone VM")
    table.add_column("Status")
    for t in traps:
        table.add_row(
            t["trap_id"],
            t["attacker_ip"],
            t["category"],
            t["payload_path"],
            t["clone_vm_id"],
            t["status"],
        )
    console.print(table)


@forensics.command("wake")
@click.argument("trap_id")
@click.option("--api", default="http://127.0.0.1:8080", show_default=True)
def forensics_wake(trap_id: str, api: str) -> None:
    """Wake a frozen forensic trap VM in ~90ms for live inspection."""
    resp = httpx.post(f"{api.rstrip('/')}/rift/api/forensics/{trap_id}/wake", timeout=15.0)
    resp.raise_for_status()
    data = resp.json()
    console.print(
        f"[bold green]Woken[/bold green] {data['trap_id']} ({data['clone_vm_id']}) in "
        f"[bold]{data['wake_ms']} ms[/bold]\nInspect with: [cyan]{data['exec_hint']}[/cyan]"
    )


@main.command()
@click.option("--api", default="http://127.0.0.1:8080", show_default=True)
def stats(api: str) -> None:
    """Print live metering ledger and latency percentiles."""
    resp = httpx.get(f"{api.rstrip('/')}/rift/api/state", timeout=10.0)
    resp.raise_for_status()
    data = resp.json()
    m = data["metering"]
    vm = data["vm"]

    table = Table(title=f"Rift Metering Ledger — {vm['id']} ({vm['state']})")
    table.add_column("Metric", style="bold")
    table.add_column("Value", justify="right")
    table.add_row("Compute Saved (%)", f"{m['savings_pct']:.2f}%")
    table.add_row("Estimated Cost Saved", f"${m['cost_saved_usd']:.6f}")
    table.add_row("Active Time (ms)", f"{m['active_ms']:.1f}")
    table.add_row("Hibernated Time (ms)", f"{m['hibernated_ms']:.1f}")
    table.add_row("Wake Latency p50 / p95 (ms)", f"{m['wake_p50_ms']:.1f} / {m['wake_p95_ms']:.1f}")
    table.add_row("Point Capture p50 (ms)", f"{m['capture_p50_ms']:.1f}")
    table.add_row("CoW Fork p50 (ms)", f"{m['fork_p50_ms']:.1f}")
    table.add_row("Total Requests / Exploit Shunts", f"{m['requests_total']} / {m['exploit_shunts_total']}")
    console.print(table)


@main.command()
@click.pass_context
def doctor(ctx: click.Context) -> None:
    """Verify Virtax SDK connectivity, credentials, and cluster machines."""
    cfg = load_config(ctx.obj["config_path"], mock_override=True if ctx.obj["mock"] else None)

    async def _check() -> None:
        gw = RiftGateway(cfg)
        try:
            info = await gw.driver.doctor()
            console.print_json(json.dumps({"config": cfg.redacted_summary(), "virtax": info}, indent=2))
        finally:
            await gw.driver.aclose()

    asyncio.run(_check())


@main.command()
@click.pass_context
def clean(ctx: click.Context) -> None:
    """Clean up local SQLite database artifacts."""
    cfg = load_config(ctx.obj["config_path"], mock_override=True if ctx.obj["mock"] else None)
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{cfg.metering.db_path}{suffix}")
        if p.exists():
            p.unlink()
            console.print(f"Removed {p}")


if __name__ == "__main__":
    main()