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

# Top countries for public directory API sharding (broad global balance — breaks single-country skew).
SHARD_COUNTRIES: tuple[str, ...] = (
    "US", "BR", "IN", "ID", "VN", "RU", "TR", "MX", "TH", "PH",
    "AR", "CO", "PL", "UA", "BD", "PK", "EG", "ZA", "CL", "PE",
    "EC", "VE", "MY", "KZ", "RO", "CZ", "HU", "BG", "RS", "GR",
    "IT", "ES", "PT", "GB", "FR", "DE", "CA", "KR", "JP", "TW",
    "NL", "SE", "CH", "AT", "BE", "IE", "AU", "NZ", "KE", "NG",
    "GH", "MA", "DO", "CR", "PA", "GT", "UY", "PY", "BO", "SV",
)

TOP_24_COUNTRIES: tuple[str, ...] = (
    "US", "GB", "DE", "FR", "CA", "NL", "BR", "MX", "CO", "AR",
    "CL", "PE", "TR", "ES", "IT", "PT", "PL", "RO", "IN", "PH",
    "TH", "KR", "JP", "ZA", "KE", "NG", "EG", "BD", "PK", "DO",
    "ID", "VN",
)

# Public authoritative cloud/datacenter/hosting/VPN IPv4 range feeds (zero credentials required).
CLOUD_CIDR_SOURCES: tuple[tuple[str, str], ...] = (
    ("aws", "https://ip-ranges.amazonaws.com/ip-ranges.json"),
    ("gcp", "https://www.gstatic.com/ipranges/cloud.json"),
    ("oci", "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json"),
    ("cloudflare", "https://www.cloudflare.com/ips-v4"),
    ("fastly", "https://api.fastly.com/public-ip-list"),
    ("google_bot", "https://developers.google.com/static/search/apis/ipranges/googlebot.json"),
    ("digitalocean", "https://www.digitalocean.com/geo/google.csv"),
    ("linode", "https://geoip.linode.com/"),
    ("x4bnet_dc", "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt"),
    ("x4bnet_vpn", "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt"),
    ("jhassine_dc", "https://raw.githubusercontent.com/jhassine/server-ip-addresses/master/data/datacenters.txt"),
)

_IP_PORT_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})[:\s]+(\d{2,5})")
_PROTO_PRIO = {"socks5": 3, "socks4": 2, "http": 1}


def _http_get_bytes(url: str, timeout: float = 12.0, max_bytes: int = 16 * 1024 * 1024) -> bytes:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "*/*", "Accept-Encoding": "gzip", "Connection": "close"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read(max_bytes)
        enc = str(resp.headers.get("Content-Encoding") or "").lower()
        if "gzip" in enc:
            try:
                data = gzip.decompress(data)
            except Exception:
                pass
        return data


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
            elif name in ("digitalocean", "linode"):
                for ln in body.splitlines():
                    s = ln.strip()
                    if not s or s.startswith("#"):
                        continue
                    p = s.split(",", 1)[0].strip()
                    if p and "." in p and "/" in p and ":" not in p:
                        raw_prefixes.append(p)
                        found += 1
            elif name in ("x4bnet_dc", "x4bnet_vpn", "jhassine_dc"):
                for ln in body.splitlines():
                    s = ln.strip().split("#", 1)[0].strip()
                    if s and "." in s and "/" in s and ":" not in s:
                        raw_prefixes.append(s)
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


_HTML_ROW_RE = re.compile(r"<tr[^>]*>\s*<td[^>]*>\s*(\d{1,3}(?:\.\d{1,3}){3})\s*</td>\s*<td[^>]*>\s*(\d{2,5})\s*</td>(.*?)</tr>", re.I | re.S)
_PROXYDB_HREF_RE = re.compile(r'href="/(\d{1,3}(?:\.\d{1,3}){3})/(\d{2,5})#(socks5|socks4|https|http)"', re.I)
_ADV_ROW_RE = re.compile(r'data-pt="([^"]+)"[^>]*data-copy="(\d{1,3}(?:\.\d{1,3}){3}:\d{2,5})"', re.I)
_HIDEMY_PROTO_RE = re.compile(r"<td[^>]*>\s*(HTTP|HTTPS|SOCKS4|SOCKS5)\s*</td>", re.I)


def _extract_json_or_text_lines(raw_bytes: bytes, url: str) -> list[str]:
    text = raw_bytes.decode("utf-8", errors="ignore")
    stripped = text.lstrip()
    if stripped.startswith(("{", "[")):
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
                    if row.get("alive") is False:
                        continue
                    p_str = str(row.get("proxy") or "").strip()
                    if "://" in p_str:
                        if p_str.lower().startswith("https://"):
                            p_str = "http://" + p_str.split("://", 1)[1]
                        lines.append(p_str)
                        continue
                    ip = str(row.get("ip") or row.get("host") or "").strip()
                    port = row.get("port")
                    addr = str(row.get("addr") or "").strip()
                    if "://" in addr:
                        if addr.lower().startswith("https://"):
                            addr = "http://" + addr.split("://", 1)[1]
                        lines.append(addr)
                        continue
                    raw_protos = row.get("protocols")
                    proto_list = raw_protos if (isinstance(raw_protos, list) and raw_protos) else [row.get("protocol") or "http"]
                    seen_pr: set[str] = set()
                    for pr_raw in proto_list:
                        proto = str(pr_raw).lower().strip()
                        if proto == "https":
                            proto = "http"
                        if proto not in ("http", "socks4", "socks5") or proto in seen_pr:
                            continue
                        seen_pr.add(proto)
                        if ip and port:
                            lines.append(f"{proto}://{ip}:{port}")
                        elif addr and ":" in addr:
                            lines.append(f"{proto}://{addr}")
            if lines:
                return lines
        except Exception:
            pass
    # Parse high-yield HTML proxy directories cleanly (zero decoy hidden port 12)
    url_l = url.lower()
    if "proxydb.net" in url_l:
        pdb_lines = [
            f"{('http' if pr_r.lower() == 'https' else pr_r.lower())}://{ip_r}:{pt_r}"
            for ip_r, pt_r, pr_r in _PROXYDB_HREF_RE.findall(text)
        ]
        if pdb_lines:
            return pdb_lines
    if "advanced.name" in url_l:
        adv_lines: list[str] = []
        for pt_raw, pair in _ADV_ROW_RE.findall(text):
            pt_l = pt_raw.lower()
            pr_a = "socks5" if "socks5" in pt_l else ("socks4" if "socks4" in pt_l else "http")
            adv_lines.append(f"{pr_a}://{pair}")
        if adv_lines:
            return adv_lines
    if "my-proxy.com" in url_l:
        pr_mp = "socks5" if "socks-5" in url_l else ("socks4" if "socks-4" in url_l else "http")
        mp_lines = [f"{pr_mp}://{ip_m}:{pt_m}" for ip_m, pt_m in _IP_PORT_RE.findall(text) if pt_m.isdigit() and int(pt_m) >= 80]
        if mp_lines:
            return mp_lines
    # Parse HTML proxy tables (`<tr><td>IP</td><td>PORT</td>...</tr>`)
    if "<td" in stripped[:20000].lower() or "<tr" in stripped[:20000].lower():
        html_lines: list[str] = []
        is_socks_site = "socks-proxy.net" in url_l
        is_hidemy = "hidemy.name" in url_l
        for m in _HTML_ROW_RE.finditer(text):
            ip_h, port_h, tail_h = m.group(1), m.group(2), m.group(3)
            if is_hidemy:
                pm = _HIDEMY_PROTO_RE.search(tail_h)
                pr_h = pm.group(1).lower() if pm else "http"
                html_lines.append(f"{('http' if pr_h == 'https' else pr_h)}://{ip_h}:{port_h}")
            elif is_socks_site:
                tl = tail_h.lower()
                pr_h = "socks5" if "socks5" in tl else ("socks4" if "socks4" in tl else "socks5")
                html_lines.append(f"{pr_h}://{ip_h}:{port_h}")
            else:
                html_lines.append(f"http://{ip_h}:{port_h}")
        if html_lines:
            return html_lines
    return text.splitlines()


def fetch_feed(proto: str, url: str) -> tuple[bool, int, str, list[tuple[str, int, int, str, bool]]]:
    try:
        raw = _http_get_bytes(url, timeout=12.0, max_bytes=16 * 1024 * 1024)
        lines = _extract_json_or_text_lines(raw, url)
        parsed: list[tuple[str, int, int, str, bool]] = []
        for ln in lines:
            row = normalize_line(ln, default_proto=proto)
            if row is not None:
                parsed.append(row)
        return True, len(lines), ("ok" if len(lines) > 0 else "empty"), parsed
    except Exception as exc:
        return False, 0, type(exc).__name__, []


_VMHEAVEN_EMPTY_SHARDS: frozenset[tuple[str, str]] = frozenset({
    ("AU", "socks4"),
    ("BE", "socks4"),
    ("BE", "socks5"),
    ("BO", "socks5"),
    ("CH", "socks4"),
    ("CR", "socks5"),
    ("DO", "socks5"),
    ("EC", "socks5"),
    ("EG", "socks4"),
    ("EG", "socks5"),
    ("GH", "socks4"),
    ("GH", "socks5"),
    ("GR", "socks5"),
    ("GT", "socks5"),
    ("IE", "socks4"),
    ("IE", "socks5"),
    ("MA", "http"),
    ("MA", "socks4"),
    ("MA", "socks5"),
    ("NZ", "socks4"),
    ("PE", "socks5"),
    ("PT", "socks5"),
    ("PY", "socks5"),
    ("RS", "socks5"),
    ("SV", "http"),
    ("SV", "socks4"),
    ("SV", "socks5"),
    ("UY", "http"),
})

def build_extra_api_tasks() -> list[tuple[str, str]]:
    tasks: list[tuple[str, str]] = []
    # ProxyScrape v4 global (single call covers all countries without 429 rate-limiting)
    base_v4 = "https://api.proxyscrape.com/v4/free-proxy-list/get?request=display_proxies&proxy_format=protocolipport&format=json"
    tasks.append(("mixed", base_v4))
    # Extra zero-auth public regional & protocol tables (non-ID diversity boost)
    for proto, url in (
        ("http", "https://free-proxy-list.net/"),
        ("http", "https://www.sslproxies.org/"),
        ("http", "https://www.us-proxy.org/"),
        ("mixed", "https://www.socks-proxy.net/"),
        ("http", "https://www.proxy-list.download/api/v1/get?type=https"),
        ("socks4", "https://www.proxy-list.download/api/v1/get?type=socks4"),
        ("socks5", "https://www.proxy-list.download/api/v1/get?type=socks5"),
        ("mixed", "https://proxydb.net/?protocol=socks5"),
        ("mixed", "https://proxydb.net/?protocol=http"),
        ("mixed", "https://advanced.name/freeproxy"),
        ("mixed", "https://hidemy.name/en/proxy-list/"),
        ("socks5", "https://www.my-proxy.com/free-socks-5-proxy.html"),
        ("socks4", "https://www.my-proxy.com/free-socks-4-proxy.html"),
        ("http", "https://www.my-proxy.com/free-proxy-list.html"),
        ("http", "https://www.my-proxy.com/free-proxy-list-2.html"),
        ("http", "https://www.89ip.cn/tqdl.html?num=100"),
    ):
        tasks.append((proto, url))
    # VMHeaven + Proxifly country directories (GitHub raw — no API rate-limit)
    for cc in SHARD_COUNTRIES:
        # Only probe previously-verified active VMHeaven shards (others return empty 0-line files).
        # Proxifly stays enabled across all SHARD_COUNTRIES.
        tasks.append(("mixed", f"https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/countries/{cc}/data.txt"))
        for proto in ("http", "socks5", "socks4"):
            if (cc, proto) in _VMHEAVEN_EMPTY_SHARDS:
                continue
            tasks.append((proto, f"https://raw.githubusercontent.com/vmheaven/VMHeaven.io-Free-Proxy-List/refs/heads/main/Country/{cc}/{proto}.txt"))
    # HProxy expanded non-ID country shards (capped safely vs API limits)
    for cc in TOP_24_COUNTRIES:
        tasks.append(("mixed", f"https://hproxy.com/api/proxy-list?format=txt&country={cc}&limit=5000"))
    return tasks


def fetch_geonode_polite(max_pages: int = 40) -> tuple[int, int, list[tuple[str, int, int, str, bool]]]:
    """Fetch up to `max_pages` of GeoNode sequentially with gentle pacing & immediate 429 stop-early.

    Recovers 2x more fresh GeoNode candidates than static 20-page bursts without tripping HTTP 429 storms.
    """
    import time as _t_gn
    ok_p = 0
    fail_p = 0
    rows: list[tuple[str, int, int, str, bool]] = []
    page = 1
    retries_429 = 0
    while page <= max(1, int(max_pages)):
        url = f"https://proxylist.geonode.com/api/proxy-list?limit=500&page={page}&sort_by=lastChecked&sort_type=desc"
        try:
            raw = _http_get_bytes(url, timeout=12.0, max_bytes=8 * 1024 * 1024)
            lines = _extract_json_or_text_lines(raw, url)
            if not lines:
                break
            ok_p += 1
            for ln in lines:
                r = normalize_line(ln, default_proto="mixed")
                if r is not None:
                    rows.append(r)
            page += 1
            retries_429 = 0
            _t_gn.sleep(0.25)
        except Exception as exc:
            if "429" in str(exc):
                if retries_429 < 1:
                    retries_429 += 1
                    _t_gn.sleep(2.0)
                    continue
                break
            fail_p += 1
            page += 1
            if fail_p >= 3:
                break
    return ok_p, fail_p, rows


def _load_prev_bundle_keys(prev_url: str) -> set[tuple[int, int]]:
    if not prev_url:
        return set()
    prev_keys: set[tuple[int, int]] = set()
    try:
        raw_gz = _http_get_bytes(prev_url, timeout=20.0, max_bytes=32 * 1024 * 1024)
        txt = gzip.decompress(raw_gz).decode("utf-8", errors="ignore")
        for ln in txt.splitlines():
            row = normalize_line(ln)
            if row is not None:
                prev_keys.add((row[1], row[2]))
        print(f"[delta] loaded {len(prev_keys):,} previous keys for fresh-first sorting", flush=True)
    except Exception as exc:
        print(f"[delta] previous bundle unavailable ({type(exc).__name__}); using standard order", flush=True)
    return prev_keys


def _interleave_by_slash16(items: list[tuple[int, int, str, str]]) -> list[str]:
    """Round-robin across /16 prefixes so one subnet never monopolizes the top of the bundle."""
    buckets: dict[int, list[tuple[int, str, str]]] = {}
    for ip_int, port, proto, ip_s in sorted(items):
        buckets.setdefault(ip_int >> 16, []).append((port, proto, ip_s))
    keys = sorted(buckets.keys())
    idxs = {k: 0 for k in keys}
    out: list[str] = []
    while True:
        added = False
        for k in keys:
            i = idxs[k]
            b = buckets[k]
            if i < len(b):
                port, proto, ip_s = b[i]
                out.append(f"{proto}://{ip_s}:{port}")
                idxs[k] = i + 1
                added = True
        if not added:
            break
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="Build deduplicated public proxy candidate bundle")
    ap.add_argument("--feeds", type=Path, default=Path("feeds.txt"))
    ap.add_argument("--out-dir", type=Path, default=Path("dist"))
    ap.add_argument("--workers", type=int, default=48)
    ap.add_argument("--prev-bundle-url", default="")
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
    prev_keys = _load_prev_bundle_keys(str(args.prev_bundle_url or "").strip())

    raw_lines = 0
    sources_ok = 0
    sources_failed = 0
    dead_urls: list[str] = []
    admin_port_dropped = 0
    dc_dropped = 0
    # Keyed by (ip_int, port) -> (priority_rank, explicit_flag, proto, ip_str)
    dedup: dict[tuple[int, int], tuple[int, int, str, str]] = {}

    def _fetch_tagged(item: tuple[str, str]) -> tuple[str, bool, int, str, list[tuple[str, int, int, str, bool]]]:
        pr, u = item
        ok, n_raw, reason, rows = fetch_feed(pr, u)
        return u, ok, n_raw, reason, rows

    fail_reasons: dict[str, str] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(4, min(64, args.workers))) as ex:
        futs = [ex.submit(_fetch_tagged, it) for it in tasks]
        for fut in concurrent.futures.as_completed(futs):
            u, ok, n_raw, reason, rows = fut.result()
            if ok and n_raw > 0:
                sources_ok += 1
            else:
                sources_failed += 1
                dead_urls.append(u)
                fail_reasons[u] = reason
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

    if not args.skip_extra_apis and args.limit_feeds == 0:
        gn_ok, gn_fail, gn_rows = fetch_geonode_polite(40)
        sources_ok += gn_ok
        sources_failed += gn_fail
        raw_lines += len(gn_rows)
        for ip, ip_int, port, proto, explicit in gn_rows:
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
        print(f"[geonode] polite 40p fetch: ok={gn_ok} fail={gn_fail} rows={len(gn_rows):,}", flush=True)

    if not args.skip_cidrs and cidr_sources_ok == 0:
        print("[cidr] ERROR: 0 cloud CIDR feeds loaded; aborting publish to protect Watch from DC flood", flush=True)
        return 1

    # Fresh-first delta ordering: newly discovered entries go straight to the top
    # (interleaved by /16), AND old_items are ALSO /16-interleaved so low /8s never starve LATAM/APAC!
    if prev_keys:
        new_items: list[tuple[int, int, str, str]] = []
        old_items: list[tuple[int, int, str, str]] = []
        for (ip_int, port), (_p, _e, proto, ip_s) in dedup.items():
            if (ip_int, port) not in prev_keys:
                new_items.append((ip_int, port, proto, ip_s))
            else:
                old_items.append((ip_int, port, proto, ip_s))
        ordered_lines = _interleave_by_slash16(new_items) + _interleave_by_slash16(old_items)
        new_since_last = len(new_items)
    else:
        ordered_lines = _interleave_by_slash16([
            (ip_int, port, proto, ip)
            for (ip_int, port), (_p, _e, proto, ip) in dedup.items()
        ])
        new_since_last = len(ordered_lines)

    args.out_dir.mkdir(parents=True, exist_ok=True)
    bundle_path = args.out_dir / "candidates.txt.gz"
    payload = ("\n".join(ordered_lines) + "\n").encode("utf-8")
    with gzip.open(bundle_path, "wb", compresslevel=9) as gz:
        gz.write(payload)

    sha256_gz = hashlib.sha256(bundle_path.read_bytes()).hexdigest()
    manifest = {
        "schema": "public-proxy-feed-cleaner.v2",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "raw_lines": raw_lines,
        "unique_count": len(ordered_lines),
        "new_since_last_run": new_since_last,
        "admin_port_dropped": admin_port_dropped,
        "cloud_dc_dropped": dc_dropped,
        "cloud_cidr_sources_ok": cidr_sources_ok,
        "sources_total": len(tasks) + (0 if (args.skip_extra_apis or args.limit_feeds != 0) else 40),
        "sources_ok": sources_ok,
        "sources_failed": sources_failed,
        "bundle_bytes_gz": bundle_path.stat().st_size,
        "bundle_bytes_plain": len(payload),
        "sha256": sha256_gz,
    }
    (args.out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (args.out_dir / "source_stats.json").write_text(
        json.dumps(
            {
                "generated_at": manifest["generated_at"],
                "dead_count": len(dead_urls),
                "dead_urls": sorted(dead_urls)[:500],
                "reasons": {u: fail_reasons.get(u, "unknown") for u in sorted(dead_urls)[:500]},
            },
            indent=2,
        ) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(manifest, indent=2), flush=True)
    return 0 if ordered_lines else 1


if __name__ == "__main__":
    sys.exit(main())
