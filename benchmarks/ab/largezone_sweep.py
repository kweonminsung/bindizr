#!/usr/bin/env python3
"""Measure create TPS after bulk prepopulation at increasing zone sizes, with NOTIFY off.

The records(zone_id, name) index should keep owner-conflict lookups independent
of zone size; without it, each write scans the zone.
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from adapters import registry  # noqa: E402
from datasets import gen_dataset  # noqa: E402
from lib import docker, loadgen  # noqa: E402

ZONE_NAME = "bench.example."
SIZES = [1_000, 20_000, 50_000, 100_000]
CONCURRENCY = 16
DURATION = 6.0
WARMUP = 1.5


async def measure(adapter, prepop: int) -> dict:
    """Measure record creation throughput at one prepopulated zone size."""
    await adapter.delete_zone(ZONE_NAME)
    await adapter.create_zone(ZONE_NAME)

    pool = gen_dataset.generate(prepop, 1337)

    for index, record in enumerate(pool):
        record["name"] = f"pool{index:07d}"

    await adapter.import_records(ZONE_NAME, pool)
    if adapter.bulk_errors:
        raise RuntimeError(
            f"prepopulating {prepop} records failed for {adapter.bulk_errors} records")

    create_records = gen_dataset.generate(300_000, 4242)

    async def step(seq: int) -> bool:
        """Create one uniquely named record in the growing zone."""
        record = dict(create_records[seq % len(create_records)])
        record["name"] = f"crt{seq:08d}"
        await adapter.create_record(ZONE_NAME, record)
        return True

    recorder = await loadgen.run_closed_loop(step, CONCURRENCY, DURATION, WARMUP)

    summary = recorder.summary()

    return {"prepop": prepop, "create_tps": summary["tps"],
            "p95_ms": summary["p95_ms"], "p99_ms": summary["p99_ms"], "errors": recorder.errors}


async def main() -> None:
    """Run and print the record-creation sweep across zone sizes."""
    label = sys.argv[1] if len(sys.argv) > 1 else "build"
    adapter = registry.build_adapter("bindizr", {"resources": {"sample_interval_secs": 1}},
                                     docker.project_name("lz"), register_secondary=False)
    rows = []

    try:
        await adapter.setup()
        for size in SIZES:
            row = await measure(adapter, size)
            rows.append(row)
            print(f"[{label}] prepop={size:>7}  create_tps={row['create_tps']:>8.1f}  "
                  f"p95={row['p95_ms']:>7.1f}ms  p99={row['p99_ms']:>7.1f}ms  "
                  f"errors={row['errors']}", flush=True)
    finally:
        await adapter.teardown()

    base = rows[0]["create_tps"] or 1
    print(f"\n=== {label}: create TPS vs zone size ===")
    print(f"{'prepop':>8} {'create_tps':>12} {'vs 1k':>8} {'p95_ms':>10}")

    for row in rows:
        print(f"{row['prepop']:>8} {row['create_tps']:>12.1f} "
              f"{row['create_tps'] / base * 100:>7.0f}% {row['p95_ms']:>10.1f}")


if __name__ == "__main__":
    asyncio.run(main())
