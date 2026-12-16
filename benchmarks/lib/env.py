"""Capture the test environment (hardware, OS, software/DB versions)."""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
from pathlib import Path

import yaml

from lib.docker import is_arm_override_enabled

SYSTEMS_DIR = Path(__file__).resolve().parent.parent / "systems"


def _read_command_output(args: list[str]) -> str:
    """Capture command output for environment metadata."""
    try:
        return subprocess.run(
            args, text=True, capture_output=True, timeout=15
        ).stdout.strip()
    except Exception:
        return ""


def _load_compose_images() -> dict[str, str]:
    """Read service images from Compose, applying ARM overrides and excluding seed scaffolding."""
    images: dict[str, str] = {}

    for compose in sorted(SYSTEMS_DIR.glob("*/compose.yml")):
        files = [compose]
        override = compose.with_name("compose.arm.yml")

        if is_arm_override_enabled() and override.exists():
            files.append(override)

        for file in files:
            try:
                with open(file) as source_file:
                    services = (yaml.safe_load(source_file) or {}).get("services") or {}
            except Exception:
                continue

            for name, service in services.items():
                image = (service or {}).get("image")
                if image and name != "seed":
                    images[name] = image

    if "bindizr" in images:
        images["bindizr"] += " (built from source)"

    return dict(sorted(images.items()))


def _read_cpu_model() -> str:
    """Read the host CPU model for the benchmark report."""
    try:
        with open("/proc/cpuinfo") as source_file:
            for line in source_file:
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass

    return platform.processor() or "unknown"


def _read_mem_total_gb() -> float:
    """Read the host memory capacity in GiB."""
    try:
        with open("/proc/meminfo") as source_file:
            for line in source_file:
                if line.startswith("MemTotal"):
                    kb = int(line.split()[1])
                    return round(kb / 1024 / 1024, 1)
    except OSError:
        pass

    return 0.0


def collect(config: dict) -> dict:
    """Collect hardware, software, and benchmark settings for the report."""
    free = shutil.disk_usage("/").free

    return {
        "hardware": {
            "cpu": _read_cpu_model(),
            "cpu_cores": os.cpu_count(),
            "memory_gb": _read_mem_total_gb(),
            "storage_free_gb": round(free / 1024**3, 1),
        },
        "os": {
            "platform": platform.platform(),
            "kernel": platform.release(),
        },
        "docker": {
            "version": _read_command_output(["docker", "version", "--format", "{{.Server.Version}}"]),
            "compose": _read_command_output(["docker", "compose", "version", "--short"]),
        },
        "software": _load_compose_images(),
        "config": {
            "seed": config.get("seed"),
            "sizes": config.get("sizes"),
            "crud_concurrency": config.get("crud", {}).get("concurrency"),
            "crud_duration_secs": config.get("crud", {}).get("duration_secs"),
            "repeats": int(config.get("repeats", 1)),
        },
        "limits": {
            # Per-SUT-container resource caps applied via compose deploy.resources.
            "cpus": os.environ.get("BENCH_CPU_LIMIT", "4"),
            "memory": os.environ.get("BENCH_MEM_LIMIT", "4g"),
        },
    }
