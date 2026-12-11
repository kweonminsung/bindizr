"""Write through Bindizr's HTTP API and query its catalog-configured BIND9 secondary.

Bindizr stays outside the DNS query path.
"""
from __future__ import annotations

import asyncio
import os
from pathlib import Path

import aiohttp

from adapters.base import DnsAdapter, Endpoint
from lib import docker, zonefile

HERE = Path(__file__).resolve().parent

# Attempts per chunk in the bulk/import paths before it is counted as failed.
POST_ATTEMPTS = 4


class BindizrAdapter(DnsAdapter):
    key = "bindizr"
    #: Secondary implementation selected by subclasses.
    secondary_service = "bind9"
    supports_ixfr = True
    supports_zone_import = True
    # Each chunk is one transaction with one serial bump and NOTIFY;
    # bound its size to limit memory and transfer traffic.
    bulk_chunk = 2000
    import_chunk = 5000

    def __init__(self, config: dict, project: str, db_type: str | None = None,
                 register_secondary: bool = True,
                 notify_batch_ms: int | None = None,
                 transfer_cache: bool | None = None,
                 log_level: str | None = None):
        """Initialize the adapter with its benchmark configuration and project."""
        super().__init__(config, project)
        # B07 selects each backend explicitly; other runs use the environment.
        db_type = db_type or os.environ.get("BENCH_BINDIZR_DB_TYPE", "sqlite")
        self.db_type = db_type
        # Include networked DB containers in B07's resource measurements.
        self.resource_services = ["bindizr", self.secondary_service]

        if db_type == "mysql":
            self.resource_services.append("mysql")
        elif db_type == "postgresql":
            self.resource_services.append("postgres")

        self.register_secondary = register_secondary
        # None => Bindizr's own defaults (0 / true); see compose.yml.
        self.notify_batch_ms = notify_batch_ms if notify_batch_ms is not None else int(
            os.environ.get("BENCH_BINDIZR_NOTIFY_BATCH_MS", "0"))
        self.transfer_cache = transfer_cache if transfer_cache is not None else (
            os.environ.get("BENCH_BINDIZR_TRANSFER_CACHE", "true").lower() == "true")
        # Raise to "debug" to surface the server's per-stage timing lines
        # (event=record_bulk_create_timing / event=zone_import_timing).
        self.log_level = log_level or os.environ.get("BENCH_BINDIZR_LOG_LEVEL", "info")
        # Overridable so JSON-bulk and zone-import can be compared at matched
        # chunk sizes rather than at their differing defaults.
        self.bulk_chunk = int(os.environ.get("BENCH_BINDIZR_BULK_CHUNK", str(self.bulk_chunk)))
        self.import_chunk = int(os.environ.get("BENCH_BINDIZR_IMPORT_CHUNK", str(self.import_chunk)))
        self.session: aiohttp.ClientSession | None = None
        env = {"BINDIZR_DATABASE_TYPE": db_type,
               "BINDIZR_DNS_NOTIFY_BATCH_MS": str(self.notify_batch_ms),
               "BINDIZR_LOGGING_LEVEL": self.log_level}

        # A zero record budget is how the transfer cache is turned off.
        if not self.transfer_cache:
            env["BINDIZR_DNS_TRANSFER_CACHE_MAX_RECORDS"] = "0"

        profiles = []

        if db_type == "mysql":
            profiles.append("mysql")
        elif db_type == "postgresql":
            profiles.append("postgres")

        if self.secondary_service != "bind9":
            profiles.append(self.secondary_service)

        if profiles:
            env["COMPOSE_PROFILES"] = ",".join(profiles)

        self.compose = docker.Compose(HERE / "compose.yml", project, env=env)
        api_port = self.compose.configure_host_port("BINDIZR_API_HOST_PORT", 18000)
        self._dns_port = self.compose.configure_host_port("BINDIZR_DNS_HOST_PORT", 15353)
        self.base = f"http://localhost:{api_port}"

    async def setup(self) -> None:
        """Start the benchmark system and wait for it to become ready."""
        # A networked backend waits on its own: bindizr exits when the DB host
        # does not resolve yet, and that exit alone fails a shared `up --wait`.
        db_service = {"mysql": "mysql", "postgresql": "postgres"}.get(self.db_type)

        if db_service:
            await self.compose.up(db_service, wait=True)

        await self.compose.up("bindizr", self.secondary_service, wait=True)
        self.session = aiohttp.ClientSession()

        await self._wait_api()

        # Write-throughput runs omit secondary registration to suppress NOTIFY.
        if self.register_secondary:
            await self._register_secondary()

    async def _register_secondary(self) -> None:
        """Register the secondary service so it receives NOTIFY and may transfer."""
        body = {"name": self.secondary_service, "address": f"{self.secondary_service}:53"}
        async with self.session.post(self.base + "/secondaries", json=body) as response:
            if response.status != 201:
                raise RuntimeError(f"registering the secondary failed: {response.status} {await response.text()}")

    async def _wait_api(self, timeout: int = 60) -> None:
        """Wait until the system API is ready."""
        for _ in range(timeout * 2):
            try:
                async with self.session.get(self.base + "/", timeout=aiohttp.ClientTimeout(total=2)) as response:
                    if response.status == 200:
                        return
            except Exception:
                pass
            await asyncio.sleep(0.5)

        raise RuntimeError("Bindizr API did not become ready")

    async def teardown(self) -> None:
        """Stop the benchmark system and release its resources."""
        try:
            if self.session:
                await self.session.close()
        finally:
            await self.compose.down()

    async def create_zone(self, zone_name: str) -> None:
        """Create the zone used by the benchmark, with the NS records its secondary needs."""
        stripped_zone_name = zone_name.rstrip(".")
        body = {
            "name": stripped_zone_name,
            "mname": f"ns1.{stripped_zone_name}.",
            "rname": f"admin@{stripped_zone_name}",
            "default_ttl": 3600,
        }

        async with self.session.post(self.base + "/zones", json=body) as response:
            if response.status not in (200, 201, 409):
                raise RuntimeError(f"create_zone failed: {response.status} {await response.text()}")

        # Ensure the apex NS and glue BIND9 needs, matching other seed zones.
        for record in ({"name": "@", "type": "NS", "value": f"ns1.{stripped_zone_name}."},
                    {"name": "ns1", "type": "A", "value": "127.0.0.1"}):
            body = {**record, "zone_name": stripped_zone_name, "ttl": 3600}
            async with self.session.post(self.base + "/records", json=body) as response:
                if response.status not in (200, 201, 409):
                    raise RuntimeError(
                        f"create_zone {record['type']} failed: {response.status} {await response.text()}")

    async def delete_zone(self, zone_name: str) -> None:
        """Remove the benchmark zone and its records."""
        async with self.session.delete(self.base + f"/zones/{zone_name.rstrip('.')}") as response:
            if response.status == 200:
                return
            if response.status == 404:
                try:
                    data = await response.json()
                except (aiohttp.ContentTypeError, ValueError):
                    data = None
                if isinstance(data, dict) and data.get("code") == "ZONE_NOT_FOUND":
                    return
            raise RuntimeError(f"delete_zone {response.status}: {await response.text()}")

    def _build_record_request(self, zone_name: str, record: dict) -> dict:
        """Build a bindizr record request from a benchmark record."""
        return {**self._build_record_fields(record), "zone_name": zone_name.rstrip(".")}

    async def create_record(self, zone_name: str, record: dict) -> str:
        """Create a record and return its adapter-specific handle."""
        async with self.session.post(self.base + "/records", json=self._build_record_request(zone_name, record)) as response:
            if response.status not in (200, 201):
                raise RuntimeError(f"create_record {response.status}: {await response.text()}")
            data = await response.json()
            return str(data["record"]["id"])

    async def get_record(self, zone_name: str, handle: str) -> bool:
        """Check whether the record identified by the handle is present."""
        async with self.session.get(self.base + f"/records/{handle}") as response:
            await response.read()
            return response.status == 200

    async def update_record(self, zone_name: str, handle: str, record: dict) -> bool:
        """Replace the record identified by the handle with the supplied value."""
        body = self._build_record_fields(record)
        async with self.session.put(self.base + f"/records/{handle}", json=body) as response:
            await response.read()
            return response.status == 200

    async def delete_record(self, zone_name: str, handle: str) -> bool:
        """Delete the record identified by the handle."""
        async with self.session.delete(self.base + f"/records/{handle}") as response:
            await response.read()
            return response.status == 200

    def _build_record_fields(self, record: dict) -> dict:
        """Build one record entry for the bindizr bulk API."""
        item = {
            "name": record["name"],
            "type": record["type"],
            "value": record["value"],
            "ttl": record.get("ttl", 3600),
        }

        if "priority" in record:
            item["priority"] = record["priority"]

        return item

    async def _post_json_with_retry(self, url: str, body: dict) -> dict | None:
        """Return the JSON response object, or None after exhausting retries."""
        delay = 0.05

        for attempt in range(POST_ATTEMPTS):
            try:
                async with self.session.post(url, json=body) as response:
                    if response.status in (200, 201):
                        data = await response.json()
                        if isinstance(data, dict):
                            return data
            except Exception:
                pass

            if attempt < POST_ATTEMPTS - 1:
                await asyncio.sleep(delay)
                delay = min(delay * 2, 1.0)

        return None

    async def import_records(self, zone_name: str, records: list[dict]) -> None:
        """Bulk-insert via Bindizr's `/records/bulk` API in single-transaction
        chunks (each chunk bumps the serial once and sends one NOTIFY)."""
        self.bulk_errors = 0
        url = self.base + "/records/bulk"

        for start in range(0, len(records), self.bulk_chunk):
            chunk = records[start:start + self.bulk_chunk]
            body = {"zone_name": zone_name.rstrip("."),
                    "records": [self._build_record_fields(record) for record in chunk]}
            if await self._post_json_with_retry(url, body) is None:
                self.bulk_errors += len(chunk)

    async def import_zone_file(self, zone_name: str, records: list[dict]) -> None:
        """Import records as BIND zone-file text via `/zones/{name}/import`
        (append mode), chunked so large sets don't build one giant request."""
        self.import_errors = 0
        url = self.base + f"/zones/{zone_name.rstrip('.')}/import"

        for start in range(0, len(records), self.import_chunk):
            chunk = records[start:start + self.import_chunk]
            content = "\n".join(zonefile.build_record_line(record) for record in chunk) + "\n"
            body = {"content": content, "mode": "append"}
            data = await self._post_json_with_retry(url, body)
            if data is None or not data.get("applied"):
                self.import_errors += len(chunk)

    def dns_endpoint(self) -> Endpoint:
        """Return the DNS endpoint that serves the managed zone."""
        return Endpoint("127.0.0.1", self._dns_port)
