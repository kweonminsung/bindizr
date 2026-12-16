"""Measure successful TPS, total request rate and latency percentiles.

Failed requests affect error rate, never latency percentiles; latencies use seconds.
"""
from __future__ import annotations

import statistics
import dataclasses


def _percentile(data: list[float], percent: float) -> float:
    """Interpolate a percentile from sorted samples, returning zero when no sample exists."""
    if not data:
        return 0.0
    position = (len(data) - 1) * (percent / 100.0)
    lower = int(position)
    upper = min(lower + 1, len(data) - 1)
    return data[lower] + (data[upper] - data[lower]) * (position - lower)


@dataclasses.dataclass
class LatencyRecorder:
    latencies_ms: list[float] = dataclasses.field(default_factory=list)
    errors: int = 0
    started_at: float | None = None
    ended_at: float | None = None

    def track_latency(self, latency_secs: float, ok: bool = True) -> None:
        """Count a request, retaining its successful latency or incrementing errors."""
        if ok:
            self.latencies_ms.append(latency_secs * 1000.0)
        else:
            self.errors += 1

    @property
    def count(self) -> int:
        """Return the number of successful measured requests."""
        return len(self.latencies_ms)

    @property
    def total(self) -> int:
        """Return the total number of successful and failed requests."""
        return self.count + self.errors

    @property
    def elapsed_secs(self) -> float:
        """Return the measured duration in seconds."""
        if self.started_at is None or self.ended_at is None:
            return 0.0
        return max(self.ended_at - self.started_at, 1e-9)

    def summary(self) -> dict[str, float]:
        """Summarize throughput, error rate, and successful-request latency."""
        tps = self.count / self.elapsed_secs if self.elapsed_secs else 0.0
        samples = sorted(self.latencies_ms)

        return {
            "count": self.count,
            "errors": self.errors,
            "tps": round(tps, 2),
            "rps": round(self.total / self.elapsed_secs, 2) if self.elapsed_secs else 0.0,
            "error_rate": round(self.errors / self.total, 5) if self.total else 0.0,
            "p50_ms": round(_percentile(samples, 50), 3),
            "p95_ms": round(_percentile(samples, 95), 3),
            "p99_ms": round(_percentile(samples, 99), 3),
            "max_ms": round(max(self.latencies_ms), 3) if self.latencies_ms else 0.0,
            "mean_ms": round(statistics.fmean(self.latencies_ms), 3) if self.latencies_ms else 0.0,
        }
