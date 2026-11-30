#!/usr/bin/env python3
"""
ESP-ADBLOCK DNS Stress Test
Sends concurrent UDP :53 DNS queries sampled from lists/sources.json (or all domains)
plus clean domains to benchmark ESP32 throughput (QPS), block accuracy, packet drops,
and latency percentiles (P50 / P95 / P99).

Examples:
  python scripts/stress_test.py --server 192.168.100.250
  python scripts/stress_test.py --server 192.168.100.250 --count 2000 --workers 12
  python scripts/stress_test.py --server 192.168.100.250 --all --workers 16
  python scripts/stress_test.py --server 192.168.100.250 --offline --count 500
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import random
import socket
import statistics
import struct
import sys
import threading
import time
from pathlib import Path

# Reuse exact domain parser & allowlist loader from build_blocklist.py
SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
from build_blocklist import fetch_url, load_allowlist, parse_domain_line, remove_allowlisted

BUILTIN_ADS = [
    "ad.doubleclick.net",
    "pagead2.googlesyndication.com",
    "google-analytics.com",
    "ads.facebook.com",
    "an.facebook.com",
    "ads-api.tiktok.com",
    "analytics.tiktok.com",
    "ads.twitter.com",
    "advertising.amazon.com",
    "aax-us-east.amazon-adsystem.com",
    "telemetry.microsoft.com",
    "teams.events.data.microsoft.com",
    "ads.yahoo.com",
    "adservice.google.com",
    "pixel.advertising.com",
    "track.hubspot.com",
    "tr.snapchat.com",
    "metrics.icloud.com",
    "app-measurement.com",
    "adcolony.com",
]

CLEAN_DOMAINS = [
    "adblock.lan",
    "google.com",
    "github.com",
    "cloudflare.com",
    "wikipedia.org",
    "stackoverflow.com",
    "python.org",
    "mozilla.org",
]


def build_dns_query(domain: str, txid: int) -> bytes:
    pkt = bytearray(struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0))
    for label in domain.split("."):
        b = label.encode("ascii", errors="ignore")[:63]
        pkt.append(len(b))
        pkt.extend(b)
    pkt.append(0)
    pkt.extend(struct.pack("!HH", 1, 1))  # QTYPE=A, QCLASS=IN
    return bytes(pkt)


def query_one(server: str, domain: str, timeout: float, txid: int) -> tuple[str, float]:
    """Returns (status, latency_ms) where status is 'BLOCKED', 'ALLOWED', or 'TIMEOUT'."""
    pkt = build_dns_query(domain, txid)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    t0 = time.perf_counter()
    try:
        sock.sendto(pkt, (server, 53))
        resp, _ = sock.recvfrom(512)
        ms = (time.perf_counter() - t0) * 1000.0
        if len(resp) < 12:
            return "TIMEOUT", ms
        rcode = resp[3] & 0x0F
        ancount = struct.unpack("!H", resp[6:8])[0]
        if rcode == 3:
            return "BLOCKED", ms
        if ancount > 0 and resp[-4:] == b"\x00\x00\x00\x00":
            return "BLOCKED", ms
        return "ALLOWED", ms
    except OSError:
        return "TIMEOUT", (time.perf_counter() - t0) * 1000.0
    finally:
        sock.close()


def load_domains_from_sources(sources_path: Path, allowlist_path: Path) -> list[str]:
    cfg = json.loads(sources_path.read_text(encoding="utf-8"))
    allowlist = load_allowlist(allowlist_path)
    domains: set[str] = set()
    exceptions: set[str] = set()

    for src in cfg.get("domain_sources", []):
        if not src.get("enabled", True):
            continue
        print(f"[FETCH] {src['name']}...")
        try:
            text = fetch_url(src["url"], timeout=30)
            for line in text.splitlines():
                dom, is_exc = parse_domain_line(line)
                if dom:
                    if is_exc:
                        exceptions.add(dom)
                    else:
                        domains.add(dom)
        except Exception as exc:
            print(f"        [WARN] Skipped {src['name']}: {exc}", file=sys.stderr)

    domains = remove_allowlisted(domains, allowlist | exceptions)
    return list(domains)


def percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(len(sorted_vals) * pct / 100.0))
    return sorted_vals[idx]


def main() -> int:
    parser = argparse.ArgumentParser(description="ESP-ADBLOCK DNS Stress Test")
    parser.add_argument("--server", default="192.168.100.250", help="ESP32 IP (default: 192.168.100.250)")
    parser.add_argument("--sources", default="lists/sources.json", help="Path to sources.json")
    parser.add_argument("--allowlist", default="lists/allowlist.txt", help="Path to allowlist.txt")
    parser.add_argument("--count", type=int, default=500, help="Number of ad domains to test (default: 500)")
    parser.add_argument("--all", action="store_true", help="Test ALL domains loaded from sources (warning: 370k+ queries!)")
    parser.add_argument("--workers", type=int, default=8, help="Concurrent worker threads (default: 8)")
    parser.add_argument("--clean-pct", type=int, default=10, help="Percent of clean domains mixed in (default: 10)")
    parser.add_argument("--timeout", type=float, default=1.5, help="Per-query UDP timeout in sec (default: 1.5)")
    parser.add_argument("--offline", action="store_true", help="Use built-in 20 ad domains without fetching lists")
    args = parser.parse_args()

    if args.offline:
        ad_pool = list(BUILTIN_ADS)
    else:
        ad_pool = load_domains_from_sources(Path(args.sources), Path(args.allowlist))
        if not ad_pool:
            print("[WARN] Falling back to built-in ad list.")
            ad_pool = list(BUILTIN_ADS)

    print(f"[POOL] Loaded {len(ad_pool):,} blocked domains from lists")

    # Build workload: (domain, expect_blocked)
    tasks: list[tuple[str, bool]] = []
    if args.all:
        random.shuffle(ad_pool)
        tasks = [(d, True) for d in ad_pool]
    else:
        if len(ad_pool) >= args.count:
            chosen = random.sample(ad_pool, args.count)
        else:
            chosen = [ad_pool[i % len(ad_pool)] for i in range(args.count)]
        tasks = [(d, True) for d in chosen]

    clean_count = int(len(tasks) * max(0, min(50, args.clean_pct)) / 100)
    for i in range(clean_count):
        tasks.append((CLEAN_DOMAINS[i % len(CLEAN_DOMAINS)], False))
    random.shuffle(tasks)

    total = len(tasks)
    print(f"\n[RUN] Stress testing {args.server}:53 with {total:,} queries ({args.workers} concurrent workers)...")

    lock = threading.Lock()
    done = 0
    ad_ok = 0
    ad_miss = 0
    clean_ok = 0
    clean_fp = 0
    timeouts = 0
    lat_blk: list[float] = []
    lat_ok: list[float] = []
    missed_samples: list[str] = []

    t_start = time.perf_counter()
    last_print = t_start

    def worker(item: tuple[int, tuple[str, bool]]):
        nonlocal done, ad_ok, ad_miss, clean_ok, clean_fp, timeouts, last_print
        idx, (dom, expect_blk) = item
        status, ms = query_one(args.server, dom, args.timeout, (idx + 1) & 0xFFFF)

        with lock:
            done += 1
            if status == "TIMEOUT":
                timeouts += 1
            elif expect_blk:
                if status == "BLOCKED":
                    ad_ok += 1
                    lat_blk.append(ms)
                else:
                    ad_miss += 1
                    if len(missed_samples) < 10:
                        missed_samples.append(dom)
            else:
                if status == "ALLOWED":
                    clean_ok += 1
                    lat_ok.append(ms)
                else:
                    clean_fp += 1

            now = time.perf_counter()
            if done == total or (now - last_print) >= 0.5:
                last_print = now
                qps = done / max(0.001, now - t_start)
                pct = done * 100.0 / total
                print(f"\r  Progress: {done:,}/{total:,} ({pct:5.1f}%) | {qps:6.1f} qps | drops: {timeouts}", end="", flush=True)

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        list(pool.map(worker, enumerate(tasks)))

    elapsed = time.perf_counter() - t_start
    lat_blk.sort()
    lat_ok.sort()

    total_ads = ad_ok + ad_miss
    total_clean = clean_ok + clean_fp

    print("\n\n================ STRESS TEST SUMMARY ================")
    print(f"  Target ESP32   : {args.server}:53")
    print(f"  Total Queries  : {total:,} in {elapsed:.2f}s ({total / max(0.001, elapsed):.1f} qps)")
    print(f"  Packet Drops   : {timeouts:,} ({timeouts * 100.0 / max(1, total):.2f}%)")
    if total_ads:
        print(f"  Ad Block Rate  : {ad_ok:,}/{total_ads:,} ({ad_ok * 100.0 / total_ads:.2f}%)")
    if total_clean:
        print(f"  Clean Allowed  : {clean_ok:,}/{total_clean:,} (false positives: {clean_fp})")
    if lat_blk:
        print(
            f"  Block Latency  : avg={statistics.mean(lat_blk):.1f}ms  "
            f"p50={percentile(lat_blk, 50):.1f}ms  p95={percentile(lat_blk, 95):.1f}ms  "
            f"p99={percentile(lat_blk, 99):.1f}ms  max={lat_blk[-1]:.1f}ms"
        )
    if lat_ok:
        print(
            f"  Clean Latency  : avg={statistics.mean(lat_ok):.1f}ms  "
            f"p50={percentile(lat_ok, 50):.1f}ms  p95={percentile(lat_ok, 95):.1f}ms  "
            f"max={lat_ok[-1]:.1f}ms"
        )
    if missed_samples:
        print(f"  Unblocked Ads  : {', '.join(missed_samples)}")
    print("=====================================================")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
