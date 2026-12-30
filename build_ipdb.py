#!/usr/bin/env python3
"""Public Zero-Secret Daily IP/ASN/Datacenter/VPN Prefix Compiler (G5).

Downloads 100% public, zero-auth open-source BGP/ASN, PeeringDB, Cloud, Datacenter,
VPN, Tor, IPsum threat, RFC 8805 anonymizer, and APNIC eyeball registries on GitHub's
free Linux runner, resolves nested intervals cleanly, and outputs a compact
SHA-256-signed `ip_prefixes_v1.json.gz` + `ipdb_manifest.json` snapshot.

Strictly secret-free, zero credentials, zero proxy probing.
"""
from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import ipaddress
import json
import os
import re
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

USER_AGENT = "PublicIPPrefixCompiler/1.0 (+https://github.com/branexly-dev/Valhalla-Proxy-Feed-Cleaner)"

FEEDS: dict[str, list[str]] = {
    "origin_asn": [
        "https://raw.githubusercontent.com/sapics/ip-location-db/main/origin-asn/origin-asn-ipv4.csv",
        "https://github.com/sapics/ip-location-db/releases/download/latest/origin-asn-ipv4.csv",
    ],
    "peeringdb_net": [
        "https://www.peeringdb.com/api/net",
    ],
    "datacenter_cidrs": [
        "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt",
    ],
    "vps_cidrs": [
        "https://raw.githubusercontent.com/the-furry-hubofeverything/vps-ranges/main/ip.txt",
    ],
    "vpn_cidrs": [
        "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt",
    ],
    "tor_exits": [
        "https://check.torproject.org/torbulkexitlist",
    ],
    "ipsum_threat": [
        "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
    ],
    "google_prefetch_geofeed": [
        "https://www.gstatic.com/chrome/prefetchproxy/prefetch_proxy_geofeed",
    ],
    "apple_private_relay_geofeed": [
        "https://mask-api.icloud.com/egress-ip-ranges.csv",
    ],
    "apnic_aspop": [
        "https://stats.labs.apnic.net/aspop/?format=json",
    ],
    "bad_asn_list": [
        "https://raw.githubusercontent.com/brianhama/bad-asn-list/master/bad-asn-list.csv",
    ],
    "x4b_dc_asns": [
        "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/input/datacenter/ASN.txt",
    ],
    "aws_cidrs": ["https://ip-ranges.amazonaws.com/ip-ranges.json"],
    "gcp_cidrs": ["https://www.gstatic.com/ipranges/cloud.json"],
    "oci_cidrs": ["https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json"],
    "cloudflare_cidrs": ["https://www.cloudflare.com/ips-v4"],
    "fastly_cidrs": ["https://api.fastly.com/public-ip-list"],
    "digitalocean_cidrs": ["https://www.digitalocean.com/geo/google.csv"],
    "linode_cidrs": ["https://geoip.linode.com/"],
    "jhassine_dc": ["https://raw.githubusercontent.com/jhassine/server-ip-addresses/master/data/datacenters.txt"],
}


def _ip_to_int(ip_str: str) -> int:
    parts = ip_str.strip().split(".")
    if len(parts) != 4:
        return -1
    try:
        a, b, c, d = int(parts[0]), int(parts[1]), int(parts[2]), int(parts[3])
        if 0 <= a <= 255 and 0 <= b <= 255 and 0 <= c <= 255 and 0 <= d <= 255:
            return (a << 24) | (b << 16) | (c << 8) | d
    except ValueError:
        pass
    return -1


def _cidr_to_range(cidr_str: str) -> tuple[int, int] | None:
    s = cidr_str.strip()
    if not s or ":" in s:
        return None
    try:
        net = ipaddress.IPv4Network(s, strict=False)
        return int(net.network_address), int(net.broadcast_address)
    except ValueError:
        return None


def _build_disjoint_intervals(raw: list[tuple[int, int, Any]]) -> tuple[list[int], list[int], list[Any]]:
    """Resolve nested/overlapping IPv4 intervals identically to HeimdallCore.FastIntervalIndex."""
    if not raw:
        return [], [], []
    raw.sort(key=lambda x: (x[0], -x[1]))
    out_s: list[int] = []
    out_e: list[int] = []
    out_p: list[Any] = []
    stack: list[tuple[int, int, Any]] = []
    cur_s, cur_e, cur_p = raw[0]

    for nxt_s, nxt_e, nxt_p in raw[1:]:
        while True:
            if nxt_s > cur_e:
                out_s.append(cur_s)
                out_e.append(cur_e)
                out_p.append(cur_p)
                if stack:
                    cur_s, cur_e, cur_p = stack.pop()
                    continue
                cur_s, cur_e, cur_p = nxt_s, nxt_e, nxt_p
                break
            else:
                if cur_s < nxt_s:
                    out_s.append(cur_s)
                    out_e.append(nxt_s - 1)
                    out_p.append(cur_p)
                if nxt_e < cur_e:
                    stack.append((nxt_e + 1, cur_e, cur_p))
                    cur_s, cur_e, cur_p = nxt_s, nxt_e, nxt_p
                elif nxt_e == cur_e:
                    cur_s, cur_e, cur_p = nxt_s, nxt_e, nxt_p
                else:
                    # Trim/drop shadowed outer tails on stack so bisect_right stays strictly sorted & disjoint
                    while stack and stack[-1][0] <= nxt_e:
                        ss, se, sp = stack.pop()
                        if se > nxt_e:
                            stack.append((nxt_e + 1, se, sp))
                            break
                    cur_s, cur_e, cur_p = nxt_s, nxt_e, nxt_p
                break

    if cur_s <= cur_e:
        out_s.append(cur_s)
        out_e.append(cur_e)
        out_p.append(cur_p)
    while stack:
        rs, re_, rp = stack.pop()
        if rs <= re_:
            out_s.append(rs)
            out_e.append(re_)
            out_p.append(rp)
    return out_s, out_e, out_p


def _fetch_first(urls: list[str], timeout: float = 25.0) -> bytes:
    for url in urls:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = resp.read(80 * 1024 * 1024)
                if len(data) > 64:
                    return data
        except Exception:
            continue
    return b""


def _parse_cidrs_from_bytes(name: str, raw: bytes) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    if not raw:
        return out
    text = raw.decode("utf-8", errors="ignore")
    if name in ("aws_cidrs", "gcp_cidrs", "oci_cidrs", "fastly_cidrs"):
        try:
            doc = json.loads(text)
            if name == "aws_cidrs":
                cands = [r.get("ip_prefix") for r in doc.get("prefixes", []) if r.get("ip_prefix")]
            elif name == "gcp_cidrs":
                cands = [r.get("ipv4Prefix") for r in doc.get("prefixes", []) if r.get("ipv4Prefix")]
            elif name == "oci_cidrs":
                cands = [c.get("cidr") for reg in doc.get("regions", []) for c in reg.get("cidrs", []) if c.get("cidr")]
            else:
                cands = list(doc.get("addresses", []))
            for c in cands:
                rng = _cidr_to_range(str(c))
                if rng:
                    out.append(rng)
            return out
        except Exception:
            return out
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        tok = s.split(",", 1)[0].split()[0].strip()
        if "/" not in tok:
            continue
        rng = _cidr_to_range(tok)
        if rng:
            out.append(rng)
    return out


def _intern_label_index(starts: list[int], ends: list[int], payloads: list[str]) -> dict[str, Any]:
    labels: list[str] = []
    lmap: dict[str, int] = {}
    lidx: list[int] = []
    for p in payloads:
        ps = str(p)
        idx = lmap.get(ps)
        if idx is None:
            idx = len(labels)
            lmap[ps] = idx
            labels.append(ps)
        lidx.append(idx)
    return {"starts": starts, "ends": ends, "labels": labels, "label_idx": lidx}


def _intern_asn_index(starts: list[int], ends: list[int], payloads: list[tuple[int, str]]) -> dict[str, Any]:
    orgs: list[str] = []
    omap: dict[str, int] = {}
    asns: list[int] = []
    oidx: list[int] = []
    for asn, org in payloads:
        asns.append(int(asn))
        os_s = str(org or "")
        idx = omap.get(os_s)
        if idx is None:
            idx = len(orgs)
            omap[os_s] = idx
            orgs.append(os_s)
        oidx.append(idx)
    return {"starts": starts, "ends": ends, "asns": asns, "orgs": orgs, "org_idx": oidx}


def main() -> int:
    ap = argparse.ArgumentParser(description="Compile public IP/ASN/DC/VPN prefix snapshot")
    ap.add_argument("--out-dir", default="dist_ipdb")
    args = ap.parse_args()
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    t0 = time.monotonic()

    fetched: dict[str, bytes] = {}
    with ThreadPoolExecutor(max_workers=10) as ex:
        futs = {name: ex.submit(_fetch_first, urls) for name, urls in FEEDS.items()}
        for name, fut in futs.items():
            try:
                fetched[name] = fut.result(timeout=40)
            except Exception:
                fetched[name] = b""

    feed_ok = {k: len(v) for k, v in fetched.items() if len(v) > 64}
    print(f"[ipdb] fetched {len(feed_ok)}/{len(FEEDS)} public feeds in {time.monotonic()-t0:.1f}s", flush=True)

    # 1. Origin ASN table
    asn_raw: list[tuple[int, int, tuple[int, str]]] = []
    if fetched.get("origin_asn"):
        for row in csv.reader(fetched["origin_asn"].decode("utf-8", errors="ignore").splitlines()):
            if len(row) < 3:
                continue
            s_i = _ip_to_int(row[0])
            e_i = _ip_to_int(row[1])
            if s_i < 0 or e_i < s_i:
                continue
            try:
                asn_val = int(row[2].strip().lstrip("ASas"))
            except ValueError:
                continue
            org = row[3].strip() if len(row) > 3 else ""
            asn_raw.append((s_i, e_i, (asn_val, org)))
    asn_s, asn_e, asn_p = _build_disjoint_intervals(asn_raw)

    # 2. PeeringDB map
    peeringdb_map: dict[str, dict[str, Any]] = {}
    if fetched.get("peeringdb_net"):
        try:
            pdb = json.loads(fetched["peeringdb_net"].decode("utf-8", errors="ignore"))
            for item in pdb.get("data", []):
                asn_v = item.get("asn")
                if not asn_v:
                    continue
                peeringdb_map[str(int(asn_v))] = {
                    "name": str(item.get("name") or ""),
                    "info_type": str(item.get("info_type") or ""),
                    "info_scope": str(item.get("info_scope") or ""),
                }
        except Exception:
            pass

    # 3. Datacenter + VPS + Cloud CIDRs
    dc_raw: list[tuple[int, int, str]] = []
    for k, lbl in (
        ("datacenter_cidrs", "x4b_datacenter"),
        ("vps_cidrs", "vps_range"),
        ("aws_cidrs", "aws_cloud"),
        ("gcp_cidrs", "gcp_cloud"),
        ("oci_cidrs", "oci_cloud"),
        ("cloudflare_cidrs", "cloudflare_cdn"),
        ("fastly_cidrs", "fastly_cdn"),
        ("digitalocean_cidrs", "digitalocean_cloud"),
        ("linode_cidrs", "linode_cloud"),
        ("jhassine_dc", "jhassine_datacenter"),
    ):
        for s_i, e_i in _parse_cidrs_from_bytes(k, fetched.get(k, b"")):
            dc_raw.append((s_i, e_i, lbl))
    dc_s, dc_e, dc_p = _build_disjoint_intervals(dc_raw)

    # 4. VPN CIDRs
    vpn_raw: list[tuple[int, int, str]] = [
        (s_i, e_i, "x4b_vpn") for s_i, e_i in _parse_cidrs_from_bytes("vpn_cidrs", fetched.get("vpn_cidrs", b""))
    ]
    vpn_s, vpn_e, vpn_p = _build_disjoint_intervals(vpn_raw)

    # 5. Anonymizers (Google Prefetch + Apple Private Relay)
    anon_raw: list[tuple[int, int, str]] = []
    for k, lbl in (("google_prefetch_geofeed", "google_prefetch"), ("apple_private_relay_geofeed", "apple_private_relay")):
        for s_i, e_i in _parse_cidrs_from_bytes(k, fetched.get(k, b"")):
            anon_raw.append((s_i, e_i, lbl))
    anon_s, anon_e, anon_p = _build_disjoint_intervals(anon_raw)

    # 6. Tor exits & IPsum threats
    tor_exits: list[int] = []
    if fetched.get("tor_exits"):
        for ln in fetched["tor_exits"].decode("utf-8", errors="ignore").splitlines():
            v = _ip_to_int(ln)
            if v >= 0:
                tor_exits.append(v)
    tor_exits = sorted(set(tor_exits))

    ipsum_threats: dict[str, int] = {}
    if fetched.get("ipsum_threat"):
        for ln in fetched["ipsum_threat"].decode("utf-8", errors="ignore").splitlines():
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            parts = s.split()
            if len(parts) >= 2:
                v = _ip_to_int(parts[0])
                try:
                    cnt = int(parts[1])
                except ValueError:
                    cnt = 1
                if v >= 0 and cnt >= 2:
                    ipsum_threats[str(v)] = cnt

    # 7. Curated DC ASNs (x4b_dc_asns), APNIC Eyeball ASNs, and Bad ASN List (exact Heimdall parity)
    x4b_banned_asns: set[int] = set()
    if fetched.get("x4b_dc_asns"):
        for ln in fetched["x4b_dc_asns"].decode("utf-8", errors="ignore").splitlines():
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            m = re.search(r"(\d+)", s)
            if m:
                x4b_banned_asns.add(int(m.group(1)))

    eyeball_asns: set[int] = set()
    if fetched.get("apnic_aspop"):
        raw_ap = fetched["apnic_aspop"].decode("utf-8", errors="ignore")
        parsed_json = False
        try:
            data = json.loads(raw_ap)
            items = data if isinstance(data, list) else data.get("data", [])
            for r in items:
                if not isinstance(r, dict):
                    continue
                m = re.search(r"(\d+)", str(r.get("asn") or r.get("as") or ""))
                if m:
                    asn_v = int(m.group(1))
                    if asn_v > 0 and asn_v not in x4b_banned_asns:
                        eyeball_asns.add(asn_v)
            parsed_json = len(eyeball_asns) > 0
        except Exception:
            parsed_json = False
        if not parsed_json:
            for m in re.finditer(r"\bAS(\d+)\b", raw_ap, re.IGNORECASE):
                asn_v = int(m.group(1))
                if asn_v > 0 and asn_v not in x4b_banned_asns:
                    eyeball_asns.add(asn_v)

    banned_asns: set[int] = set(x4b_banned_asns)
    if fetched.get("bad_asn_list") and eyeball_asns:
        for row in csv.reader(fetched["bad_asn_list"].decode("utf-8", errors="ignore").splitlines()):
            if not row or not row[0]:
                continue
            cell = row[0].strip()
            if cell.startswith("#"):
                continue
            m = re.fullmatch(r"(?:AS)?(\d+)", cell, re.IGNORECASE)
            if m:
                asn_v = int(m.group(1))
                if asn_v > 0 and asn_v not in eyeball_asns:
                    banned_asns.add(asn_v)

    # Fail closed if core authoritative tables returned empty (never overwrite good ipdb-latest release!)
    if len(asn_s) < 10_000 or len(eyeball_asns) < 1_000 or len(peeringdb_map) < 1_000:
        print(
            f"[ipdb] ERROR: incomplete critical feed(s): asn={len(asn_s)} eyeball={len(eyeball_asns)} pdb={len(peeringdb_map)}; aborting publish",
            flush=True,
        )
        return 1

    now_dt = datetime.now(timezone.utc)
    doc = {
        "schema_version": 1,
        "generated_at": now_dt.isoformat(),
        "generated_at_epoch": round(now_dt.timestamp(), 1),
        "idx_asn": _intern_asn_index(asn_s, asn_e, asn_p),
        "idx_datacenter": _intern_label_index(dc_s, dc_e, dc_p),
        "idx_vpn": _intern_label_index(vpn_s, vpn_e, vpn_p),
        "idx_anonymizers": _intern_label_index(anon_s, anon_e, anon_p),
        "peeringdb_map": peeringdb_map,
        "tor_exits": tor_exits,
        "ipsum_threats": ipsum_threats,
        "eyeball_asns": sorted(eyeball_asns),
        "banned_asns": sorted(banned_asns),
    }

    raw_json = json.dumps(doc, separators=(",", ":")).encode("utf-8")
    gz_bytes = gzip.compress(raw_json, compresslevel=6)
    sha_hex = hashlib.sha256(gz_bytes).hexdigest()

    bundle_p = out_dir / "ip_prefixes_v1.json.gz"
    bundle_p.write_bytes(gz_bytes)
    manifest = {
        "schema_version": 1,
        "generated_at": now_dt.isoformat(),
        "generated_at_epoch": round(now_dt.timestamp(), 1),
        "sha256": sha_hex,
        "bundle_bytes_gz": len(gz_bytes),
        "bundle_bytes_raw": len(raw_json),
        "feeds_ok": len(feed_ok),
        "feeds_total": len(FEEDS),
        "counts": {
            "asn_intervals": len(asn_s),
            "dc_intervals": len(dc_s),
            "vpn_intervals": len(vpn_s),
            "anon_intervals": len(anon_s),
            "peeringdb_asns": len(peeringdb_map),
            "tor_exits": len(tor_exits),
            "ipsum_threats": len(ipsum_threats),
            "eyeball_asns": len(eyeball_asns),
            "banned_asns": len(banned_asns),
        },
        "elapsed_s": round(time.monotonic() - t0, 2),
    }
    (out_dir / "ipdb_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"[ipdb] compiled {bundle_p.name} ({len(gz_bytes):,} B gz, sha256={sha_hex[:16]}...) counts={manifest['counts']}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
