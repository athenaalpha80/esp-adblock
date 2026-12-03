#!/usr/bin/env python3
"""
ESP-ADBLOCK Binary Blocklist Compiler
Fetches domain & IP adblock/threat lists, normalizes, deduplicates,
prunes redundant subdomains, hashes domains to 48-bit values with a
precomputed 2048-bucket index, and writes an ultra-compact .bin file
for ESP32-WROOM-32 (4MB flash).

Binary Format (EADB v1, Little-Endian):
  Header (64 bytes):
    char[4]   magic          = "EADB"
    uint16    version        = 1
    uint16    bucket_bits    = 11 (2048 buckets)
    uint32    build_ts       = UTC unix timestamp
    uint32    domain_count   = number of 6-byte domain hashes
    uint32    ip_count       = number of 4-byte IPv4 addresses
    uint32    payload_crc32  = IEEE CRC32 of everything after header
    uint32    total_bytes    = total file size in bytes
    uint32    source_count   = number of successfully fetched sources
    char[32]  label          = null-terminated build label
  Payload:
    uint32[2049] bucket_offsets  (prefix sum of domain indices per 11-bit bucket)
    uint8[6 * domain_count]      (sorted ascending 48-bit hashes, little-endian)
    uint32[ip_count]             (sorted ascending IPv4 big-endian uint32 values)
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import struct
import sys
import time
import urllib.request
import zlib
from pathlib import Path
from typing import Iterable, Set

MAGIC = b"EADB"
VERSION = 1
BUCKET_BITS = 11
NUM_BUCKETS = 1 << BUCKET_BITS  # 2048
HEADER_SIZE = 64

DOMAIN_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
HOSTS_PREFIXES = ("0.0.0.0", "127.0.0.1", "::", "::1")


def hash_domain_48(domain: str) -> int:
    """FNV-1a 64-bit + Murmur3 fmix64 finalizer truncated to 48 bits.
    Must match C++ hashDomain48() bit-for-bit.
    """
    h = 0xCBF29CE484222325
    for b in domain.encode("ascii"):
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    h ^= h >> 33
    h = (h * 0xFF51AFD7ED558CCD) & 0xFFFFFFFFFFFFFFFF
    h ^= h >> 33
    h = (h * 0xC4CEB9FE1A85EC53) & 0xFFFFFFFFFFFFFFFF
    h ^= h >> 33
    return h & 0xFFFFFFFFFFFF


def fetch_url(url: str, timeout: int = 45) -> str:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "ESP-ADBLOCK-Compiler/1.0 (+https://github.com)"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="ignore")


def parse_domain_line(line: str) -> tuple[str | None, bool]:
    """Parse a line from hosts, plain domain, wildcard, or Adblock/ABP syntax.
    Returns (domain_or_none, is_exception).
    """
    s = line.strip()
    if not s or s[0] in ("#", "!", "[", "/"):
        return None, False

    # Strip inline comments
    for marker in ("#", "!"):
        idx = s.find(marker)
        if idx != -1:
            s = s[:idx].strip()
    if not s:
        return None, False

    # ABP exception rule: @@||example.com^
    if s.startswith("@@||"):
        rest = s[4:]
        dom = rest.split("^", 1)[0].split("$", 1)[0].strip().lower().rstrip(".")
        if DOMAIN_RE.match(dom):
            return dom, True
        return None, False

    # ABP block rule: ||example.com^ or ||example.com^$important
    if s.startswith("||"):
        rest = s[2:]
        if "$" in rest:
            base, opts = rest.split("$", 1)
            # Skip rules with modifiers that restrict to non-DNS paths/types
            opts_l = opts.lower()
            if any(k in opts_l for k in ("domain=", "badfilter", "denyallow")):
                return None, False
            rest = base
        if "/" in rest or "*" in rest:
            return None, False
        dom = rest.split("^", 1)[0].strip().lower().rstrip(".")
        if DOMAIN_RE.match(dom):
            return dom, False
        return None, False

    # Wildcard syntax: *.example.com
    if s.startswith("*."):
        dom = s[2:].strip().lower().rstrip(".")
        if DOMAIN_RE.match(dom):
            return dom, False
        return None, False

    # Hosts format: 0.0.0.0 example.com  OR  plain domain
    parts = s.split()
    candidate = ""
    if len(parts) >= 2 and parts[0] in HOSTS_PREFIXES:
        candidate = parts[1]
    elif len(parts) == 1:
        candidate = parts[0]
    else:
        return None, False

    dom = candidate.strip().lower().rstrip(".")
    if dom.startswith("www.") and len(dom) > 4:
        # Keep as-is; pruning will remove www.x.com if x.com is also blocked
        pass
    if DOMAIN_RE.match(dom):
        return dom, False
    return None, False


def parse_ip_line(line: str) -> int | None:
    s = line.strip()
    if not s or s[0] in ("#", "!", ";"):
        return None
    token = s.split()[0]
    if "/" in token:
        ip_part, prefix = token.split("/", 1)
        if prefix != "32":
            return None
        token = ip_part
    try:
        ip = ipaddress.IPv4Address(token)
        if ip.is_private or ip.is_loopback or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            return None
        return int(ip)
    except ValueError:
        return None


def prune_redundant_subdomains(domains: Set[str]) -> Set[str]:
    """Remove any domain whose parent suffix is already blocked.
    Since ESP32 matches suffixes, blocking 'doubleclick.net' automatically
    blocks 'ad.doubleclick.net', saving huge flash space!
    """
    pruned: Set[str] = set()
    for dom in domains:
        parts = dom.split(".")
        redundant = False
        # Check proper parent suffixes (e.g., for a.b.c.com check b.c.com, c.com)
        for i in range(1, len(parts) - 1):
            parent = ".".join(parts[i:])
            if parent in domains:
                redundant = True
                break
        if not redundant:
            pruned.add(dom)
    return pruned


def load_allowlist(path: Path) -> Set[str]:
    allowed: Set[str] = set()
    if not path.exists():
        return allowed
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = line.strip().lower().rstrip(".")
        if s and not s.startswith("#"):
            allowed.add(s)
    return allowed


def remove_allowlisted(domains: Set[str], allowlist: Set[str]) -> Set[str]:
    """Ensure no allowlisted domain or its ancestor is blocked."""
    blocked_ancestors: Set[str] = set()
    for a in allowlist:
        parts = a.split(".")
        for i in range(len(parts) - 1):
            blocked_ancestors.add(".".join(parts[i:]))
    return domains - blocked_ancestors


def build_binary(
    domains: list[str],
    ips: Iterable[int],
    source_count: int,
    max_bytes: int,
    label: str,
) -> tuple[bytes, dict]:
    sorted_ips = sorted(set(ips))

    # Enforce flash partition size cap in source-priority order BEFORE sorting hashes
    fixed_overhead = HEADER_SIZE + (NUM_BUCKETS + 1) * 4
    avail = max_bytes - fixed_overhead
    ip_bytes = len(sorted_ips) * 4
    if ip_bytes > avail // 5:
        sorted_ips = sorted_ips[: (avail // 5) // 4]
        ip_bytes = len(sorted_ips) * 4

    max_domains = (avail - ip_bytes) // 6
    truncated_domains = 0
    if len(domains) > max_domains:
        truncated_domains = len(domains) - max_domains
        domains = domains[:max_domains]

    # Hash & deduplicate 48-bit hashes
    sorted_hashes = sorted({hash_domain_48(d) for d in domains})

    # Build 2048-bucket prefix index on top 11 bits of 48-bit hash (h >> 37)
    shift = 48 - BUCKET_BITS  # 37
    bucket_counts = [0] * NUM_BUCKETS
    for h in sorted_hashes:
        bucket_counts[h >> shift] += 1

    bucket_offsets = [0] * (NUM_BUCKETS + 1)
    running = 0
    for i in range(NUM_BUCKETS):
        bucket_offsets[i] = running
        running += bucket_counts[i]
    bucket_offsets[NUM_BUCKETS] = running

    # Pack payload
    payload = bytearray()
    payload.extend(struct.pack(f"<{NUM_BUCKETS + 1}I", *bucket_offsets))

    # Pack 6-byte little-endian hashes
    for h in sorted_hashes:
        payload.extend(h.to_bytes(6, "little"))

    # Pack 4-byte IPv4 integers (little-endian uint32 representing network value)
    if sorted_ips:
        payload.extend(struct.pack(f"<{len(sorted_ips)}I", *sorted_ips))

    payload_crc32 = zlib.crc32(payload) & 0xFFFFFFFF
    total_bytes = HEADER_SIZE + len(payload)
    build_ts = int(time.time())

    label_bytes = label.encode("ascii", errors="ignore")[:31]
    label_padded = label_bytes + b"\x00" * (32 - len(label_bytes))

    header = struct.pack(
        "<4sHHIIIIII32s",
        MAGIC,
        VERSION,
        BUCKET_BITS,
        build_ts,
        len(sorted_hashes),
        len(sorted_ips),
        payload_crc32,
        total_bytes,
        source_count,
        label_padded,
    )
    assert len(header) == HEADER_SIZE

    blob = bytes(header) + bytes(payload)
    meta = {
        "version": VERSION,
        "build_timestamp": build_ts,
        "build_date": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(build_ts)),
        "label": label_bytes.decode("ascii"),
        "domain_count": len(sorted_hashes),
        "ip_count": len(sorted_ips),
        "truncated_domains": truncated_domains,
        "source_count": source_count,
        "total_bytes": total_bytes,
        "size_mb": round(total_bytes / (1024 * 1024), 3),
        "payload_crc32": f"0x{payload_crc32:08X}",
        "sha256": hashlib.sha256(blob).hexdigest(),
    }
    return blob, meta


def main() -> int:
    parser = argparse.ArgumentParser(description="Build ESP-ADBLOCK .bin blocklist")
    parser.add_argument("--sources", default="lists/sources.json", help="Sources JSON file")
    parser.add_argument("--allowlist", default="lists/allowlist.txt", help="Allowlist file")
    parser.add_argument("--out", default="dist/blocklist.bin", help="Output .bin path")
    parser.add_argument("--manifest", default="dist/manifest.json", help="Output manifest JSON")
    parser.add_argument("--max-bytes", type=int, default=0, help="Override max binary size in bytes")
    parser.add_argument("--label", default="", help="Build label (default: YYYY-MM-DD)")
    args = parser.parse_args()

    cfg = json.loads(Path(args.sources).read_text(encoding="utf-8"))
    max_bytes = args.max_bytes or int(cfg.get("max_bytes", 2500000))
    label = args.label or time.strftime("%Y-%m-%d", time.gmtime())

    allowlist = load_allowlist(Path(args.allowlist))
    domains_ordered: list[str] = []
    domains: Set[str] = set()
    exceptions: Set[str] = set()
    ips: Set[int] = set()
    raw_domain_lines = 0
    raw_ip_lines = 0
    ok_sources = 0

    for src in cfg.get("domain_sources", []):
        if not src.get("enabled", True):
            continue
        name = src["name"]
        url = src["url"]
        print(f"[FETCH] {name}: {url}")
        try:
            text = fetch_url(url)
            before = len(domains)
            for line in text.splitlines():
                dom, is_exc = parse_domain_line(line)
                if dom:
                    if is_exc:
                        exceptions.add(dom)
                    else:
                        raw_domain_lines += 1
                        if dom not in domains:
                            domains.add(dom)
                            domains_ordered.append(dom)
            ok_sources += 1
            print(f"        +{len(domains) - before:,} new unique domains (total: {len(domains):,})")
        except Exception as exc:
            print(f"        [WARN] Failed to fetch {name}: {exc}", file=sys.stderr)

    for src in cfg.get("ip_sources", []):
        if not src.get("enabled", True):
            continue
        name = src["name"]
        url = src["url"]
        print(f"[FETCH] {name}: {url}")
        try:
            text = fetch_url(url)
            before = len(ips)
            for line in text.splitlines():
                ip_val = parse_ip_line(line)
                if ip_val is not None:
                    raw_ip_lines += 1
                    ips.add(ip_val)
            ok_sources += 1
            print(f"        +{len(ips) - before:,} new unique IPs (total: {len(ips):,})")
        except Exception as exc:
            print(f"        [WARN] Failed to fetch {name}: {exc}", file=sys.stderr)

    if ok_sources == 0 or not domains:
        print("[ERROR] No domains collected from any source!", file=sys.stderr)
        return 1

    print(f"\n[OPT] Raw domain entries parsed : {raw_domain_lines:,}")
    print(f"[OPT] After exact deduplication : {len(domains):,}")

    # Apply local allowlist (exact + ancestors) and upstream @@ exceptions (exact only,
    # so narrow AdGuard subdomain rules like @@||pagead.l.doubleclick.net^ never strip root doubleclick.net!)
    domains = remove_allowlisted(domains, allowlist)
    domains -= exceptions
    print(f"[OPT] After allowlist filter    : {len(domains):,}")

    # Prune redundant subdomains while keeping source-priority order
    before_prune = len(domains)
    domains = prune_redundant_subdomains(domains)
    ordered_final = [d for d in domains_ordered if d in domains]
    print(f"[OPT] After subdomain pruning   : {len(ordered_final):,} (-{before_prune - len(ordered_final):,} redundant)")

    blob, meta = build_binary(ordered_final, ips, ok_sources, max_bytes, label)

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(blob)

    manifest_path = Path(args.manifest)
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")

    print(f"\n[DONE] Wrote {out_path} ({meta['total_bytes']:,} bytes / {meta['size_mb']} MB)")
    print(f"       Domains : {meta['domain_count']:,} (truncated: {meta['truncated_domains']:,})")
    print(f"       IPs     : {meta['ip_count']:,}")
    print(f"       CRC32   : {meta['payload_crc32']}")
    print(f"       SHA256  : {meta['sha256'][:16]}...")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
