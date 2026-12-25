# Valhalla-Proxy-Feed-Cleaner

Standalone, secret-free Stage-0 cleaner for **public** proxy lists.

## What it does
Every 30 minutes (or on manual **Actions -> Run workflow**), GitHub Actions runs `clean.py` to:
1. Fetch public proxy list URLs from `feeds.txt` and public directory APIs.
2. Normalize lines to `<http|socks4|socks5>://<ip>:<port>`.
3. Drop private/bogon IPs, non-proxy admin ports, and published cloud/CDN IPv4 prefixes (AWS, GCP, OCI, Cloudflare, Fastly, Googlebot).
4. Deduplicate entries (preferring explicit protocol tags) and publish `candidates.txt.gz` + `manifest.json` (with SHA-256) to the rolling `latest` Release.

## Safety guarantees
- Zero secrets, zero API keys, zero private endpoints.
- **Zero proxy probing or outbound scanning** — strictly passive text fetching and deduplication.
- Note: GitHub pauses scheduled workflows on public repos after 60 days without a repository push; click **Re-enable** in the Actions tab if paused (downstream consumers should fall back to local harvesting when `manifest.json` is older than 3 hours).
