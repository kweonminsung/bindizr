"""Measure IXFR from a baseline serial after each change batch has propagated.

Report transfer size so an AXFR fallback remains visible.
"""
from __future__ import annotations

import asyncio
import time

from datasets import gen_dataset
from lib import dig

# Fallbacks used only when the config lacks the ixfr_* keys; a normal run
# overrides both from settings.yaml (ixfr_change_sizes / ixfr_baseline).
CHANGE_SIZES = [1, 10, 100, 1000, 10000]
BASELINE = 1000


async def _query_serial(zone_name, host, port):
    """Query a zone's SOA serial from the transfer endpoint."""
    ok, _, output = await dig.query(zone_name, "SOA", host, port)

    if ok and len(output.split()) >= 3:
        try:
            return int(output.split()[2])
        except ValueError:
            return None

    return None


async def run(adapter, config, context) -> list:
    """Measure incremental transfers after each configured change batch propagates."""
    zone_name = context["zone"]
    endpoint = adapter.xfr_endpoint()
    change_sizes = config.get("ixfr_change_sizes", CHANGE_SIZES)
    baseline = config.get("ixfr_baseline", BASELINE)

    await adapter.delete_zone(zone_name)
    await adapter.create_zone(zone_name)
    await adapter.import_records(zone_name, gen_dataset.generate(baseline, config["seed"], zone_name))
    if adapter.bulk_errors:
        raise RuntimeError(f"preparing the IXFR baseline failed for {adapter.bulk_errors} records")

    # Wait for the baseline to reach the secondary before reading serials:
    # reading a pre-baseline serial would request IXFR from a serial with no
    # delta history, a spurious full-AXFR outlier.
    deadline = time.monotonic() + max(60, baseline / 500)
    previous_count = -1
    propagated = False

    while time.monotonic() < deadline:
        count = await dig.count_axfr_records(zone_name, endpoint.host, endpoint.port)
        if count is not None and count >= baseline and count == previous_count:
            propagated = True
            break
        previous_count = count
        await asyncio.sleep(1.0)

    if not propagated:
        print(f'  [FAIL] b05: baseline not fully transferable within deadline '
              f'for {context["label"]}')
        return [{
            "system": context["label"],
            "changes": change_count,
            "status": "FAILED",
            "error": "baseline propagation timeout: zone not fully transferable",
        } for change_count in change_sizes]

    rows = []
    change_pool = gen_dataset.generate(sum(change_sizes) + baseline, config["seed"] + 50, zone_name)
    change_index = 0

    for change_count in change_sizes:
        # Retry a transient SOA miss rather than defaulting: a made-up base
        # serial has no delta history behind it and forces a full AXFR.
        base_serial = None

        for _ in range(10):
            base_serial = await _query_serial(zone_name, endpoint.host, endpoint.port)
            if base_serial is not None:
                break
            await asyncio.sleep(0.5)

        if base_serial is None:
            rows.append({
                "system": context["label"],
                "changes": change_count,
                "status": "FAILED",
                "error": "could not read base serial",
            })
            continue

        batch = []

        for _ in range(change_count):
            record = dict(change_pool[change_index % len(change_pool)])
            record["name"] = f"ixfr{change_index:07d}"
            batch.append(record)
            change_index += 1

        await adapter.import_records(zone_name, batch)
        if adapter.bulk_errors:
            raise RuntimeError(f"preparing the IXFR change batch failed for {adapter.bulk_errors} records")

        # Hold until the serial and the record count both stop moving: an
        # unchanged serial answers IXFR with a tiny "up-to-date" SOA, and the
        # first bump may cover only one of a chunked batch's transactions.
        deadline = time.monotonic() + 120
        propagated = False
        previous_observation = None

        while time.monotonic() < deadline:
            current_serial = await _query_serial(zone_name, endpoint.host, endpoint.port)
            count = await dig.count_axfr_records(zone_name, endpoint.host, endpoint.port)

            if (current_serial is not None and current_serial > base_serial
                    and count is not None and (current_serial, count) == previous_observation):
                propagated = True
                break

            previous_observation = (current_serial, count)

            await asyncio.sleep(1.0)

        if not propagated:
            print(f"  [FAIL] b05: serial did not advance within 120s for {change_count}-change IXFR")
            rows.append({
                "system": context["label"],
                "changes": change_count,
                "status": "FAILED",
                "error": "propagation timeout: serial did not advance within 120s",
            })

            continue

        try:
            transfer = await dig.ixfr(zone_name, endpoint.host, endpoint.port, base_serial)
        except dig.TransferError as error:
            rows.append({
                "system": context["label"],
                "changes": change_count,
                "status": "FAILED",
                "error": str(error),
            })
            continue
        seconds = transfer.seconds

        rows.append({
            "system": context["label"],
            "changes": change_count,
            "transfer_secs": round(seconds, 4),
            "transfer_bytes": transfer.output_bytes,
            "records": transfer.records,
            "records_per_sec": round(transfer.records / seconds, 1) if seconds else 0,
            "transfer_kind": transfer.kind,
            "true_ixfr": transfer.kind == "ixfr",
            "ixfr_supported": adapter.supports_ixfr,
        })

    return rows
