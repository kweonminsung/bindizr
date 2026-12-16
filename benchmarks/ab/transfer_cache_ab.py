#!/usr/bin/env python3
"""Compare cold and warm AXFR with Bindizr's transfer cache disabled and enabled.

Query Bindizr directly from the bind9 container; Benchmark 4 queries the secondary.
A zone-scoped key avoids secondary registration and cache warming by NOTIFY.
"""
from __future__ import annotations

import asyncio
import re
import statistics
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from adapters import registry  # noqa: E402
from datasets import gen_dataset  # noqa: E402
from lib import docker  # noqa: E402

ZONE_NAME = "bench.example."
RECORDS = 10_000
AXFRS = 8

QUERY_TIME = re.compile(r";; Query time: (\d+) msec")


async def create_transfer_key(adapter, zone_name: str) -> str:
    """Create this zone's transfer role and key, returned in dig's `-y` form."""
    role_name = "bench-axfr"
    async with adapter.session.post(adapter.base + "/roles", json={"name": role_name}) as response:
        if response.status != 201:
            raise RuntimeError(f"creating the transfer role failed: {response.status} {await response.text()}")

    grant = {"zone_name": zone_name.rstrip("."), "actions": ["zone:transfer"]}
    async with adapter.session.post(adapter.base + f"/roles/{role_name}/grants", json=grant) as response:
        if response.status != 201:
            raise RuntimeError(f"granting zone transfer failed: {response.status} {await response.text()}")

    body = {"name": "bench-axfr", "role_name": role_name}

    async with adapter.session.post(adapter.base + "/tsig-keys", json=body) as response:
        if response.status != 201:
            raise RuntimeError(f"creating the transfer key failed: {response.status} {await response.text()}")
        created = await response.json()

    tsig_key = created["tsig_key"]

    return f"{tsig_key['algorithm']}:{tsig_key['name']}:{created['secret']}"


def axfr_from_bind9(cid: str, transfer_key: str) -> tuple[float | None, int]:
    """Run dig AXFR inside the bind9 container; return (query_ms, record_lines)."""
    result = subprocess.run(
        ["docker", "exec", cid, "dig", "@bindizr", "-p", "53", "-y", transfer_key,
         ZONE_NAME.rstrip("."), "AXFR", "+tcp", "+time=60"],
        capture_output=True, text=True, timeout=120,
    )
    ms = None
    times = QUERY_TIME.findall(result.stdout)

    if times:
        # AXFR may span messages; dig prints one Query time — take the last.
        ms = float(times[-1])

    lines = [line for line in result.stdout.splitlines() if line and not line.startswith(";")]

    return ms, len(lines)


async def run_variant(transfer_cache: bool) -> dict:
    """Run the transfer workload with one transfer-cache configuration."""
    label = "on" if transfer_cache else "off"
    project = docker.project_name("zc")
    adapter = registry.build_adapter("bindizr", {"resources": {"sample_interval_secs": 1}}, project,
                             register_secondary=False, transfer_cache=transfer_cache)

    try:
        print(f"[transfer_cache={label}] setup...", flush=True)

        await adapter.setup()
        await adapter.create_zone(ZONE_NAME)
        transfer_key = await create_transfer_key(adapter, ZONE_NAME)

        print(f"[transfer_cache={label}] importing {RECORDS} records...", flush=True)

        await adapter.import_records(ZONE_NAME, gen_dataset.generate(RECORDS, 1337, ZONE_NAME))
        if adapter.bulk_errors:
            raise RuntimeError(f"importing the cache workload failed for {adapter.bulk_errors} records")

        bind9_cid = adapter.compose.resolve_container_id("bind9")

        if not bind9_cid:
            raise RuntimeError("bind9 container not found")

        samples: list[float] = []
        counts: list[int] = []

        for i in range(AXFRS):
            ms, record_count = axfr_from_bind9(bind9_cid, transfer_key)
            if ms is None:
                raise RuntimeError(f"AXFR failed / refused (got {record_count} record lines)")
            samples.append(ms)
            counts.append(record_count)
            print(f"  axfr #{i + 1}: {ms:.0f} ms ({record_count} lines)", flush=True)

        cold, warm = samples[0], samples[1:]

        return {
            "transfer_cache": label,
            "records": counts[0],
            "cold_ms": cold,
            "warm_mean_ms": statistics.fmean(warm),
            "warm_median_ms": statistics.median(warm),
            "warm_min_ms": min(warm),
            "all_ms": samples,
        }
    finally:
        await adapter.teardown()


async def main() -> None:
    """Compare the transfer workload with the transfer cache enabled and disabled."""
    results = [await run_variant(False), await run_variant(True)]

    off, on = results
    print("\n=== transfer_cache A/B (AXFR from bind9 -> bindizr, "
          f"{off['records']} record lines, {AXFRS} transfers) ===")
    print(f"{'metric':<18}{'off':>12}{'on':>12}{'delta':>12}")
    print("-" * 54)

    for metric in ("cold_ms", "warm_mean_ms", "warm_median_ms", "warm_min_ms"):
        off_value, on_value = off[metric], on[metric]
        delta = f"{(on_value - off_value) / off_value * 100:+.1f}%" if off_value else "n/a"
        print(f"{metric:<18}{off_value:>12.1f}{on_value:>12.1f}{delta:>12}")

    print(f"\noff samples: {[round(sample) for sample in off['all_ms']]}")
    print(f"on  samples: {[round(sample) for sample in on['all_ms']]}")


if __name__ == "__main__":
    asyncio.run(main())
