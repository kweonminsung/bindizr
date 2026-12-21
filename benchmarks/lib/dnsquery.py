"""Drive query and resource benchmarks with raw DNS packets over per-worker UDP sockets.

Uses no external dependencies or per-request `dig` processes.
"""
from __future__ import annotations

import asyncio
import itertools
import socket
import struct
import time

from .metrics import LatencyRecorder

QTYPE = {"A": 1, "AAAA": 28, "CNAME": 5, "TXT": 16, "MX": 15}


def build_query(qid: int, name: str, qtype: int = 1) -> bytes:
    """Encode an authoritative DNS query for the requested name and type."""
    header = struct.pack(">HHHHHH", qid & 0xFFFF, 0x0000, 1, 0, 0, 0)  # RD=0 (auth)
    qname = b"".join(
        bytes([len(part)]) + part.encode() for part in name.rstrip(".").split(".")
    ) + b"\x00"
    question = qname + struct.pack(">HH", qtype, 1)
    return header + question


def _ancount(response: bytes) -> int:
    """Read the answer count from a DNS response header."""
    if len(response) < 12:
        return 0
    return struct.unpack(">H", response[6:8])[0]


async def query_load(server: str, port: int, names: list[str], qtype: int,
                     concurrency: int, duration_secs: float,
                     warmup_secs: float = 0.0) -> LatencyRecorder:
    """Measure UDP DNS query throughput and latency with a fixed worker pool."""
    recorder = LatencyRecorder()
    clock = time.monotonic
    warmup_until = clock() + warmup_secs
    measure_end = warmup_until + duration_secs
    recorder.started_at = warmup_until
    loop = asyncio.get_event_loop()
    counter = itertools.count()
    name_count = len(names)

    async def worker() -> None:
        """Issue sequential DNS queries on one UDP socket and record their results."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        sock.connect((server, port))

        try:
            while True:
                now = clock()

                if now >= measure_end:
                    return

                seq = next(counter)
                name = names[seq % name_count]
                query_data = build_query(seq, name, qtype)
                started = clock()
                ok = False

                try:
                    await loop.sock_sendall(sock, query_data)

                    # Discard replies to earlier queries: one timed-out query
                    # would otherwise leave every later read off by one, since
                    # the socket is reused for the worker's whole run.
                    while True:
                        response = await asyncio.wait_for(
                            loop.sock_recv(sock, 512), timeout=2.0)
                        if response[:2] == query_data[:2]:
                            break

                    ok = _ancount(response) > 0
                except Exception:
                    ok = False

                # Keep warmup replies out of both latency and throughput samples.
                finished = clock()

                if finished >= warmup_until:
                    recorder.track_latency(finished - started, ok=ok)
        finally:
            sock.close()

    await asyncio.gather(*[worker() for _ in range(concurrency)])

    recorder.ended_at = clock()

    return recorder
