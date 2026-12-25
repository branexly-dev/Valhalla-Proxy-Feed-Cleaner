#!/usr/bin/env python3
"""Standalone Stage-0 public proxy list cleaner (stdlib only).

Fetches public proxy list URLs and public JSON directory APIs, normalizes
entries to `<proto>://<ip>:<port>`, removes private/bogon IPs, non-proxy admin
ports, and published cloud/datacenter IP ranges, deduplicates (preferring
explicit protocol tags over bare `ip:port`), and writes:
  - `<out_dir>/candidates.txt.gz`
  - `<out_dir>/manifest.json`

Strictly passive list processing: performs ZERO outbound proxy probing or scanning.
"""
from __future__ import annotations

import argparse
import bisect
import concurrent.futures
import gzip
import hashlib
import ipaddress
import json
import re
import socket
import struct
import sys
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"
)

# Non-proxy administrative, remote-access, email, file-share, and database ports.
NON_PROXY_ADMIN_PORTS: frozenset[int] = frozenset({
    20, 21, 22, 23, 25, 53, 67, 68, 69, 110, 111, 123, 135, 137, 138, 139,
    143, 161, 162, 389, 445, 465, 514, 587, 636, 993, 995, 1433, 1521, 2049,
    2375, 2376, 3306, 3389, 5432, 5672, 5900, 5901, 5985, 5986, 6379, 9200,
    9300, 11211, 27017, 27018,
})

# Top countries for public directory API sharding (avoiding single-country dominance).
SHARD_COUNTRIES: tuple[str, ...] = (
    "US", "BR", "IN", "ID", "VN", "RU", "TR", "MX", "TH", "PH",
    "AR", "CO", "PL", "UA", "BD", "PK", "EG", "ZA", "CL", "PE",
    "EC", "VE", "MY", "KZ", "RO", "CZ", "HU", "BG", "RS", "GR",
    "IT", "ES", "PT", "GB", "FR", "DE", "CA", "KR", "JP", "TW",
)

TOP_24_COUNTRIES: tuple[str, ...] = (
    "BR", "IN", "ID", "VN", "US", "TR", "MX", "TH", "PH", "AR", "CO", "PK",
    "BD", "RU", "UA", "ZA", "EG", "CL", "PE", "PL", "RO", "IT", "ES", "KR",
)

# Public authoritative cloud/datacenter IP range feeds (no credentials required).
CLOUD_CIDR_SOURCES: tuple[tuple[str, str], ...] = (
    ("aws", "https://ip-ranges.amazonaws.com/ip-ranges.json"),
    ("gcp", "https://www.gstatic.com/ipranges/cloud.json"),
    ("oci", "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json"),
    ("cloudflare", "https://www.cloudflare.com/ips-v4"),
    ("fastly", "https://api.fastly.com/public-ip-list"),
    ("google_bot", "https://developers.google.com/static/search/apis/ipranges/googlebot.json"),
)

_IP_PORT_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})[:\s]+(\d{2,5})")
_PROTO_PRIO = {"socks5": 3, "socks4": 2, "http": 1}


def _http_get_bytes(url: str, timeout: float = 12.0, max_bytes: int = 16 * 1024 * 1024) -> bytes:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "*/*", "Connection": "close"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read(max_bytes)


def _merge_intervals(intervals: list[tuple[int, int]]) -> tuple[list[int], list[int]]:
    if not intervals:
        return [], []
    intervals.sort()
    merged: list[tuple[int, int]] = [intervals[0]]
    for start, end in intervals[1:]:
        ps, pe = merged[-1]
        if start <= pe + 1:
            if end > pe:
                merged[-1] = (ps, end)
        else:
            merged.append((start, end))
    return [a for a, _ in merged], [b for _, b in merged]


def load_cloud_cidr_ranges() -> tuple[list[int], list[int], int]:
    """Fetch public cloud/CDN IPv4 prefixes and merge into fast bisect intervals."""
    raw_prefixes: list[str] = []
    loaded_sources = 0

    for name, url in CLOUD_CIDR_SOURCES:
        try:
            body = _http_get_bytes(url, timeout=15.0, max_bytes=12 * 1024 * 1024).decode("utf-8", errors="ignore")
            found = 0
            if name == "aws":
                for row in json.loads(body).get("prefixes", []):
                    p = row.get("ip_prefix")
                    if p:
                        raw_prefixes.append(str(p))
                        found += 1
            elif name in ("gcp", "google_bot"):
                for row in json.loads(body).get("prefixes", []):
                    p = row.get("ipv4Prefix")
                    if p:
                        raw_prefixes.append(str(p))
                        found += 1
            elif name == "oci":
                for reg in json.loads(body).get("regions", []):
                    for row in reg.get("cidrs", []):
                        p = row.get("cidr")
                        if p and ":" not in str(p):
                            raw_prefixes.append(str(p))
                            found += 1
            elif name == "cloudflare":
                for ln in body.splitlines():
                    ln = ln.strip()
                    if ln and "." in ln and "/" in ln:
                        raw_prefixes.append(ln)
                        found += 1
            elif name == "fastly":
                for p in json.loads(body).get("addresses", []):
                    if p and "." in str(p):
                        raw_prefixes.append(str(p))
                        found += 1
            if found > 0:
                loaded_sources += 1
        except Exception:
            continue

    intervals: list[tuple[int, int]] = []
    for p in raw_prefixes:
        try:
            net = ipaddress.IPv4Network(p, strict=False)
            intervals.append((int(net.network_address), int(net.broadcast_address)))
        except ValueError:
            continue
    starts, ends = _merge_intervals(intervals)
    print(f"[cidr] loaded {len(starts):,} merged IPv4 cloud/CDN intervals from {loaded_sources}/{len(CLOUD_CIDR_SOURCES)} feeds", flush=True)
    return starts, ends, loaded_sources


def _is_in_intervals(ip_int: int, starts: list[int], ends: list[int]) -> bool:
    if not starts:
        return False
    idx = bisect.bisect_right(starts, ip_int) - 1
    return idx >= 0 and ip_int <= ends[idx]


def _is_public_ipv4(ip_int: int) -> bool:
    b0 = (ip_int >> 24) & 0xFF
    b1 = (ip_int >> 16) & 0xFF
    if b0 in (0, 10, 127) or b0 >= 224:
        return False
    if b0 == 100 and 64 <= b1 <= 127:
        return False
    if b0 == 169 and b1 == 254:
        return False
    if b0 == 172 and 16 <= b1 <= 31:
        return False
    if b0 == 192 and b1 == 168:
        return False
    if b0 == 192 and b1 == 0 and ((ip_int >> 8) & 0xFF) in (0, 2):
        return False
    if b0 == 198 and b1 in (18, 19):
        return False
    if b0 == 198 and b1 == 51 and ((ip_int >> 8) & 0xFF) == 100:
        return False
    if b0 == 203 and b1 == 0 and ((ip_int >> 8) & 0xFF) == 113:
        return False
    return True


def normalize_line(line: str, default_proto: str = "http") -> tuple[str, int, int, str, bool] | None:
    """Return (ip, ip_int, port, proto, explicit_proto) or None."""
    s = line.strip()
    if not s or s[0] in "#/*" or "Website=" in s or "Support us" in s or "Proxy list" in s:
        return None
    explicit = False
    proto = "http" if default_proto == "mixed" else default_proto
    if "://" in s:
        lhs, rest = s.split("://", 1)
        p_raw = lhs.strip().lower()
        if p_raw == "https":
            p_raw = "http"
        if p_raw in ("http", "socks4", "socks5"):
            proto = p_raw
            explicit = True
    else:
        rest = s
        if default_proto in ("http", "socks4", "socks5"):
            explicit = True

    m = _IP_PORT_RE.search(rest)
    if not m:
        return None
    ip, port_s = m.group(1), m.group(2)
    try:
        port = int(port_s)
        if not (1 <= port <= 65535):
            return None
        ip_int = struct.unpack("!I", socket.inet_aton(ip))[0]
    except (OSError, ValueError):
        return None
    if not _is_public_ipv4(ip_int):
        return None
    return ip, ip_int, port, proto, explicit


def parse_feeds_file(path: Path) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split(None, 1)
        if len(parts) == 2 and parts[0].lower() in ("http", "socks4", "socks5", "mixed"):
            proto, url = parts[0].lower(), parts[1].strip()
        else:
            proto, url = "mixed", s
        if url.startswith(("https://", "http://")) and url not in seen:
            seen.add(url)
            out.append((proto, url))
    return out


def _extract_json_or_text_lines(raw_bytes: bytes, url: str) -> list[str]:
    text = raw_bytes.decode("utf-8", errors="ignore")
    stripped = text.lstrip()
    if stripped.startswith(("{", "[")) and (url.endswith(".json") or "api" in url.lower()):
        try:
            obj = json.loads(stripped)
            lines: list[str] = []
            items: list[Any] = []
            if isinstance(obj, list):
                items = obj
            elif isinstance(obj, dict):
                for key in ("data", "proxies", "results", "list"):
                    if isinstance(obj.get(key), list):
                        items = obj[key]
                        break
            for row in items:
                if isinstance(row, str):
                    lines.append(row)
                elif isinstance(row, dict):
                    p_str = str(row.get("proxy") or "").strip()
                    if "://" in p_str:
                        lines.append(p_str)
                        continue
                    ip = str(row.get("ip") or row.get("host") or "").strip()
                    port = row.get("port")
                    addr = str(row.get("addr") or "").strip()
                    protos = row.get("protocols")
                    proto = (protos[0] if isinstance(protos, list) and protos else row.get("protocol") or "http")
                    proto = str(proto).lower()
                    if proto == "https":
                        proto = "http"
                    if ip and port:
                        lines.append(f"{proto}://{ip}:{port}")
                    elif addr and ":" in addr:
                        lines.append(f"{proto}://{addr}")
            if lines:
                return lines
        except Exception:
            pass
    return text.splitlines()


def fetch_feed(proto: str, url: str) -> tuple[bool, int, list[tuple[str, int, int, str, bool]]]:
    try:
        raw = _http_get_bytes(url, timeout=12.0, max_bytes=16 * 1024 * 1024)
        lines = _extract_json_or_text_lines(raw, url)
        parsed: list[tuple[str, int, int, str, bool]] = []
        for ln in lines:
            row = normalize_line(ln, default_proto=proto)
            if row is not None:
                parsed.append(row)
        return True, len(lines), parsed
    except Exception:
        return False, 0, []


def build_extra_api_tasks() -> list[tuple[str, str]]:
    tasks: list[tuple[str, str]] = []
    # GeoNode public JSON API pages (last checked newest first)
    for page in range(1, 31):
        tasks.append(("mixed", f"https://proxylist.geonode.com/api/proxy-list?limit=500&page={page}&sort_by=lastChecked&sort_type=desc"))
    # CheckerProxy daily archives (today + yesterday UTC)
    today = datetime.now(timezone.utc).date()
    for offset in (0, 1):
        day = (today - timedelta(days=offset)).isoformat()
        tasks.append(("mixed", f"https://checkerproxy.net/api/archive/{day}"))
    # ProxyScrape v4 global + country shards
    base_v4 = "https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&proxy_format=protocolipport&format=json"
    tasks.append(("mixed", base_v4))
    for cc in SHARD_COUNTRIES[:20]:
        tasks.append(("mixed", f"{base_v4}&country={cc}"))
    # ProxyScrape v2 country x protocol shards
    for cc in SHARD_COUNTRIES:
        for proto in ("http", "socks5", "socks4"):
            tasks.append((proto, f"https://api.proxyscrape.com/v2/?request=displayproxies&protocol={proto}&timeout=10000&country={cc}&ssl=all&anonymity=all"))
    # VMHeaven + Proxifly country directories
    for cc in SHARD_COUNTRIES:
        for proto in ("http", "socks5", "socks4"):
            tasks.append((proto, f"https://raw.githubusercontent.com/vmheaven/VMHeaven.io-Free-Proxy-List/refs/heads/main/Country/{cc}/{proto}.txt"))
        tasks.append(("mixed", f"https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/countries/{cc}/data.txt"))
    # GeoNode + HProxy top-24 country shards
    for cc in TOP_24_COUNTRIES:
        tasks.append(("mixed", f"https://proxylist.geonode.com/api/proxy-list?limit=500&page=1&filterByCountry={cc}&sort_by=lastChecked&sort_type=desc"))
        tasks.append(("mixed", f"https://hproxy.com/api/proxy-list?format=txt&country={cc}&limit=5000"))
    return tasks


def main() -> int:
    ap = argparse.ArgumentParser(description="Build deduplicated public proxy candidate bundle")
    ap.add_argument("--feeds", type=Path, default=Path("feeds.txt"))
    ap.add_argument("--out-dir", type=Path, default=Path("dist"))
    ap.add_argument("--workers", type=int, default=24)
    ap.add_argument("--skip-extra-apis", action="store_true")
    ap.add_argument("--skip-cidrs", action="store_true")
    ap.add_argument("--limit-feeds", type=int, default=0)
    args = ap.parse_args()

    tasks = parse_feeds_file(args.feeds)
    if not args.skip_extra_apis:
        seen_u = {u for _, u in tasks}
        for pr, u in build_extra_api_tasks():
            if u not in seen_u:
                seen_u.add(u)
                tasks.append((pr, u))
    if args.limit_feeds > 0:
        tasks = tasks[: args.limit_feeds]

    starts, ends, cidr_sources_ok = ([], [], 0) if args.skip_cidrs else load_cloud_cidr_ranges()

    raw_lines = 0
    sources_ok = 0
    sources_failed = 0
    admin_port_dropped = 0
    dc_dropped = 0
    # Keyed by (ip_int, port) -> (priority_rank, explicit_flag, proto, ip_str)
    dedup: dict[tuple[int, int], tuple[int, int, str, str]] = {}

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(4, min(48, args.workers))) as ex:
        futs = [ex.submit(fetch_feed, pr, u) for pr, u in tasks]
        for fut in concurrent.futures.as_completed(futs):
            ok, n_raw, rows = fut.result()
            if ok:
                sources_ok += 1
            else:
                sources_failed += 1
            raw_lines += n_raw
            for ip, ip_int, port, proto, explicit in rows:
                if port in NON_PROXY_ADMIN_PORTS:
                    admin_port_dropped += 1
                    continue
                if _is_in_intervals(ip_int, starts, ends):
                    dc_dropped += 1
                    continue
                k = (ip_int, port)
                rank = (1 if explicit else 0, _PROTO_PRIO.get(proto, 0))
                prev = dedup.get(k)
                if prev is None or (rank[0], rank[1]) > (prev[1], prev[0]):
                    dedup[k] = (rank[1], rank[0], proto, ip)

    # Sort deterministically by IP/port so gzip compression stays optimal & reproducible.
    ordered_lines = [
        f"{proto}://{ip}:{port}"
        for (_ip_int, port), (_p, _e, proto, ip) in sorted(dedup.items())
    ]

    args.out_dir.mkdir(parents=True, exist_ok=True)
    bundle_path = args.out_dir / "candidates.txt.gz"
    payload = ("\n".join(ordered_lines) + "\n").encode("utf-8")
    with gzip.open(bundle_path, "wb", compresslevel=9) as gz:
        gz.write(payload)

    sha256_gz = hashlib.sha256(bundle_path.read_bytes()).hexdigest()
    manifest = {
        "schema": "public-proxy-feed-cleaner.v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "raw_lines": raw_lines,
        "unique_count": len(ordered_lines),
        "admin_port_dropped": admin_port_dropped,
        "cloud_dc_dropped": dc_dropped,
        "cloud_cidr_sources_ok": cidr_sources_ok,
        "sources_total": len(tasks),
        "sources_ok": sources_ok,
        "sources_failed": sources_failed,
        "bundle_bytes_gz": bundle_path.stat().st_size,
        "bundle_bytes_plain": len(payload),
        "sha256": sha256_gz,
    }
    (args.out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2), flush=True)
    return 0 if ordered_lines else 1


if __name__ == "__main__":
    sys.exit(main())
