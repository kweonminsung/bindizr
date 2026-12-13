"""Benchmark 6 — Large Zone Performance (Bindizr).

Across zone sizes, measures the lifecycle operations on a single large zone:
create, populate (bulk), export (AXFR), and delete, plus peak memory/CPU.
"""
from __future__ import annotations

import asyncio
import time

from datasets.gen_dataset import generate
from lib import dig
from lib.resources import load_sampler

# Sampled around the measured phase below, not by the orchestrator.
SELF_SAMPLES = True

# A dropped zone floors at its apex (SOA, NS, glue, closing SOA) on any system
# that keeps the zone declared and only removes its records.
APEX_LINES = 10


async def run(adapter, config, context) -> list:
    """Measure large-zone creation, import, transfer, deletion, and resource use."""
    zone_name = context["zone"]
    endpoint = adapter.xfr_endpoint()
    rows = []

    for size in config["sizes"]:
        sampler = load_sampler(adapter, config)
        with sampler:
            await adapter.delete_zone(zone_name)

            # Wait for the delete to reach the XFR endpoint before recreating: the
            # secondary drops the zone via the catalog seconds later, and the new
            # low serial would otherwise collide with the stale copy it still holds.
            drop_deadline = time.monotonic() + 30
            dropped = False

            while time.monotonic() < drop_deadline:
                if await dig.zone_is_cleared(zone_name, endpoint.host, endpoint.port, APEX_LINES):
                    dropped = True
                    break
                await asyncio.sleep(1.0)

            # Recreating over a zone the secondary still serves measures the stale
            # copy, which a descending BENCH_SIZES would report as the new size.
            if not dropped:
                print(f'  [FAIL] b06: secondary still serves the old zone '
                      f'for size {size}')
                rows.append({
                    "system": context["label"],
                    "size": size,
                    "status": "FAILED",
                    "error": "delete timeout: secondary still serves the old zone",
                })

                continue

            started = time.monotonic()

            await adapter.create_zone(zone_name)

            create_secs = time.monotonic() - started

            records = generate(size, config["seed"], zone_name)
            started = time.monotonic()

            await adapter.import_records(zone_name, records)
            if adapter.bulk_errors:
                raise RuntimeError(f"populating the large zone failed for {adapter.bulk_errors} records")

            populate_secs = time.monotonic() - started

            # The secondary pulls asynchronously (import_records returns after
            # commit+NOTIFY, not after the transfer lands), so poll until the count
            # covers the set before timing the export; scale the bound with size.
            deadline = time.monotonic() + max(120, size / 500)
            previous_count = -1
            propagated = False

            while time.monotonic() < deadline:
                count = await dig.count_axfr_records(zone_name, endpoint.host, endpoint.port)
                if count is not None and count >= size and count == previous_count:
                    propagated = True
                    break
                previous_count = count
                await asyncio.sleep(1.0)

            # A timed-out poll means the secondary never received the full zone;
            # exporting anyway would time a stale transfer and label it this size.
            if not propagated:
                print(f'  [FAIL] b06: zone not fully transferable within deadline '
                      f'for size {size}')
                rows.append({
                    "system": context["label"],
                    "size": size,
                    "status": "FAILED",
                    "error": "propagation timeout: zone not fully transferable",
                })

                continue

            try:
                transfer = await dig.axfr(zone_name, endpoint.host, endpoint.port)
            except dig.TransferError as error:
                rows.append({
                    "system": context["label"],
                    "size": size,
                    "status": "FAILED",
                    "error": str(error),
                })
                continue

            started = time.monotonic()

            await adapter.delete_zone(zone_name)

            delete_secs = time.monotonic() - started
        resource_usage = sampler.summary()

        rows.append({
            "system": context["label"],
            "size": size,
            "create_secs": round(create_secs, 3),
            "populate_secs": round(populate_secs, 3),
            "export_secs": round(transfer.seconds, 3),
            "export_mb": round(transfer.output_bytes / 1024**2, 2),
            "delete_secs": round(delete_secs, 3),
            "peak_mem_mb": resource_usage.get("peak_mem_mb"),
            "peak_cpu_pct": resource_usage.get("peak_cpu_pct"),
        })

    return rows
