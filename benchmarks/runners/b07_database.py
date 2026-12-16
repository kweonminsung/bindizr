"""Compare CRUD TPS, latency, resources and bulk scaling across Bindizr backends.

Own adapter setup/teardown (`adapter=None`); report CRUD by backend and bulk by backend/size.
"""
from __future__ import annotations

import time

from adapters import registry
from datasets import gen_dataset
from lib import loadgen
from lib import resources

# Sampled around the measured phase below, not by the orchestrator.
SELF_SAMPLES = True


def _mem_split(resource_usage: dict, backend: str) -> tuple[float | None, float | None]:
    """Return Bindizr and database container memory peaks separately.

    SQLite runs in-process, so its database container share is zero when sampled.
    """
    if not resource_usage.get("samples"):
        return None, None
    by_service = {}

    for name, mb in resource_usage.get("mem_by_container", {}).items():
        # docker container names are "<project>-<service>-<index>".
        parts = name.rsplit("-", 2)
        by_service[parts[-2] if len(parts) == 3 else name] = mb

    service = {"mysql": "mysql", "postgresql": "postgres"}.get(backend)
    return by_service.get("bindizr"), 0.0 if service is None else by_service.get(service)


async def _bench_backend(adapter, config, zone_name, label, pairing) -> dict:
    """Measure create/read throughput, latency, and resource use for one backend."""
    crud_config = config["crud"]
    concurrency, duration_secs, warmup_secs = (
        crud_config["concurrency"], min(crud_config["duration_secs"], 15), crud_config["warmup_secs"]
    )
    pool_size = min(crud_config["records_prepopulate"], 2000)

    # Populate the read workload's record pool before resource sampling starts.
    await adapter.create_zone(zone_name)

    pool = gen_dataset.generate(pool_size, config["seed"] + 1)
    handles = []

    for index, record in enumerate(pool):
        record["name"] = f"pool{index:07d}"
        handles.append(await adapter.create_record(zone_name, record))

    # The resource window includes create-data preparation and both warmups.
    sampler = resources.load_sampler(adapter, config)
    with sampler:
        create_records = gen_dataset.generate(200_000, config["seed"] + 3)

        async def create_step(seq):
            """Create one uniquely named record for the measured workload."""
            record = dict(create_records[seq % len(create_records)])
            record["name"] = f"crt{seq:08d}"
            await adapter.create_record(zone_name, record)
            return True

        async def read_step(seq):
            """Read one existing record for the measured workload."""
            return await adapter.get_record(zone_name, handles[seq % len(handles)])

        # Measure create and read separately, each with its own unrecorded warmup.
        create_recorder = await loadgen.run_closed_loop(create_step, concurrency, duration_secs, warmup_secs)
        read_recorder = await loadgen.run_closed_loop(read_step, concurrency, duration_secs, warmup_secs)
    resource_usage = sampler.summary()

    create_summary, read_summary = create_recorder.summary(), read_recorder.summary()
    bindizr_mem, db_mem = _mem_split(resource_usage, label)

    return {
        "system": pairing,
        "backend": label,
        "create_tps": create_summary["tps"],
        "read_tps": read_summary["tps"],
        "create_p95_ms": create_summary["p95_ms"],
        "read_p95_ms": read_summary["p95_ms"],
        "error_rate": round(
            (create_recorder.errors + read_recorder.errors) / max(create_recorder.total + read_recorder.total, 1), 5
        ),
        "peak_mem_mb": resource_usage.get("peak_mem_mb"),
        "bindizr_peak_mem_mb": bindizr_mem,
        "db_peak_mem_mb": db_mem,
        "avg_cpu_pct": resource_usage.get("avg_cpu_pct"),
    }


async def _bulk_backend(adapter, config, zone_name, backend, size, pairing) -> dict:
    """Import `size` records into a fresh zone via the backend and time it,
    sampling the DB container's resource usage."""
    await adapter.delete_zone(zone_name)
    await adapter.create_zone(zone_name)

    records = gen_dataset.generate(size, config["seed"], zone_name)

    sampler = resources.load_sampler(adapter, config)
    with sampler:
        started = time.monotonic()

        await adapter.import_records(zone_name, records)

        elapsed = time.monotonic() - started
    resource_usage = sampler.summary()

    # Adapters count failures instead of raising, so rate off what landed —
    # a fast total failure would otherwise top the chart.
    failed = getattr(adapter, "bulk_errors", 0)
    imported = max(size - failed, 0)

    bindizr_mem, db_mem = _mem_split(resource_usage, backend)

    return {
        "system": pairing,
        "backend": backend,
        "size": size,
        "import_secs": round(elapsed, 3),
        "records_per_sec": round(imported / elapsed, 1) if elapsed else 0,
        "import_errors": failed,
        "peak_mem_mb": resource_usage.get("peak_mem_mb"),
        "bindizr_peak_mem_mb": bindizr_mem,
        "db_peak_mem_mb": db_mem,
        "avg_cpu_pct": resource_usage.get("avg_cpu_pct"),
    }


async def run(_adapter, config, context) -> list:
    """Compare CRUD and bulk import performance across database backends."""
    zone_name = context["zone"]
    pairing = context["label"]
    rows = []
    # The system key selects which secondary runs beside Bindizr; the backend
    # comparison is the same either way, so the four pairings should agree.
    system = context["system"]

    for backend in config["databases"]:
        project = f'{context["project"]}-db-{backend}'
        adapter = None
        phase = "setup"
        try:
            # Isolate database write throughput from NOTIFY/XFR cost.
            adapter = registry.build_adapter(system, config, project, db_type=backend,
                                             register_secondary=False)
            print(f"    backend {backend}: setup...", flush=True)

            await adapter.setup()
            phase = "measurement"
            crud_result = await _bench_backend(adapter, config, zone_name, backend, pairing)

            rows.append(crud_result)
            print(f"    backend {backend} (crud): {crud_result}", flush=True)

            for size in config.get("db_bulk_sizes", []):
                bulk_result = await _bulk_backend(adapter, config, zone_name, backend, size,
                                           pairing)
                rows.append(bulk_result)
                print(f"    backend {backend} (bulk {size}): {bulk_result}", flush=True)
        except Exception as error:
            print(f"    backend {backend} FAILED: {error}")
            rows.append({"system": pairing, "backend": backend,
                         "status": "FAILED", "phase": phase, "error": str(error)})
        finally:
            if adapter is not None:
                try:
                    await adapter.teardown()
                except Exception as error:
                    print(f"    backend {backend} teardown FAILED: {error}")
                    rows.append({"system": pairing, "backend": backend, "status": "FAILED",
                                 "phase": "teardown", "error": str(error)})

    return rows
