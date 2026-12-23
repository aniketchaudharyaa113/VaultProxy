#!/usr/bin/env python3
"""VaultProxy load and time-bounded soak check tool (synthetic data only)."""

from __future__ import annotations

import argparse
import asyncio
import json
import time
from pathlib import Path
from typing import Any, NamedTuple

import httpx


class Result(NamedTuple):
    status_code: int
    latency_ms: float


async def send_request(
    client: httpx.AsyncClient, url: str, headers: dict[str, str], payload: dict[str, Any]
) -> Result:
    t0 = time.perf_counter()
    try:
        resp = await client.post(url, json=payload, headers=headers)
        latency = (time.perf_counter() - t0) * 1000.0
        return Result(resp.status_code, latency)
    except httpx.HTTPError:
        latency = (time.perf_counter() - t0) * 1000.0
        return Result(503, latency)


def _summarize(concurrency: int, results: list[Result], elapsed_s: float) -> dict[str, Any]:
    latencies = sorted(r.latency_ms for r in results)
    c200 = sum(1 for r in results if r.status_code == 200)
    c429 = sum(1 for r in results if r.status_code == 429)
    c503 = sum(1 for r in results if r.status_code == 503)
    c_other = len(results) - (c200 + c429 + c503)
    p50 = latencies[int(len(latencies) * 0.50)] if latencies else 0.0
    p95 = latencies[min(int(len(latencies) * 0.95), len(latencies) - 1)] if latencies else 0.0
    rps = (len(results) / elapsed_s) if elapsed_s > 0 else 0.0
    return {
        "concurrency": concurrency,
        "total": len(results),
        "elapsed_s": round(elapsed_s, 3),
        "rps": round(rps, 2),
        "count_200": c200,
        "count_429": c429,
        "count_503": c503,
        "count_other": c_other,
        "p50_ms": round(p50, 2),
        "p95_ms": round(p95, 2),
    }


async def run_concurrency_level(
    url: str,
    headers: dict[str, str],
    payload: dict[str, Any],
    num_requests: int,
    concurrency: int,
    duration_s: float = 0.0,
) -> dict[str, Any]:
    sem = asyncio.Semaphore(concurrency)
    results: list[Result] = []
    t_start = time.perf_counter()

    async with httpx.AsyncClient(timeout=30.0) as client:
        if duration_s > 0:
            deadline = t_start + duration_s

            async def soak_worker() -> None:
                while time.perf_counter() < deadline:
                    res = await send_request(client, url, headers, payload)
                    results.append(res)

            await asyncio.gather(*(soak_worker() for _ in range(concurrency)))
        else:
            async def worker() -> None:
                async with sem:
                    res = await send_request(client, url, headers, payload)
                    results.append(res)

            await asyncio.gather(*(worker() for _ in range(num_requests)))

    elapsed = time.perf_counter() - t_start
    return _summarize(concurrency, results, elapsed)


async def main() -> None:
    parser = argparse.ArgumentParser(description="VaultProxy Load & Soak Check Tool")
    parser.add_argument(
        "--url",
        default="http://127.0.0.1:8000/v1/chat/completions",
        help="Target endpoint",
    )
    parser.add_argument("--token", default="", help="Vault auth token if required")
    parser.add_argument(
        "--requests", type=int, default=20, help="Number of requests per level (count mode)"
    )
    parser.add_argument(
        "--duration",
        type=float,
        default=0.0,
        help="Soak duration in seconds per level (overrides --requests when > 0)",
    )
    parser.add_argument(
        "--levels", nargs="+", type=int, default=[1, 5, 10, 20], help="Concurrency levels"
    )
    parser.add_argument(
        "--json-out",
        default="",
        help="Optional path to write a machine-readable JSON summary (no PII)",
    )
    args = parser.parse_args()

    headers = {"Content-Type": "application/json"}
    if args.token:
        headers["Authorization"] = f"Bearer {args.token}"

    payload = {
        "model": "gpt-4o",
        "messages": [
            {
                "role": "user",
                "content": "Synthetic load test with PAN ABCPB1234F and GSTIN 27AAPFU0939F1ZV.",
            }
        ],
    }

    mode = f"soak ({args.duration}s/level)" if args.duration > 0 else f"count ({args.requests} req/level)"
    print(f"Running load check against {args.url} [{mode}]")
    print(
        f"{'Concurrency':<12} | {'Total':<6} | {'200':<5} | {'429':<5} | {'503':<5} | "
        f"{'p50 (ms)':<9} | {'p95 (ms)':<9} | {'RPS':<7}"
    )
    print("-" * 82)

    summaries: list[dict[str, Any]] = []
    for level in args.levels:
        stats = await run_concurrency_level(
            args.url, headers, payload, args.requests, level, duration_s=args.duration
        )
        summaries.append(stats)
        print(
            f"{stats['concurrency']:<12} | {stats['total']:<6} | {stats['count_200']:<5} | "
            f"{stats['count_429']:<5} | {stats['count_503']:<5} | {stats['p50_ms']:<9.2f} | "
            f"{stats['p95_ms']:<9.2f} | {stats['rps']:<7.2f}"
        )

    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_data = {
            "url": args.url,
            "mode": mode,
            "levels": summaries,
        }
        out_path.write_text(json.dumps(out_data, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote JSON summary to {out_path}")


if __name__ == "__main__":
    asyncio.run(main())
