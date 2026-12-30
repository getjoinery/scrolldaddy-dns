# scrolldaddy-dns

DNS-over-HTTPS (DoH) and DNS-over-TLS (DoT) server for the ScrollDaddy content filtering platform. Written in Go. Reads each Joinery site's devices and filtering rules over HTTPS, downloads the blocklists they name, and enforces per-device blocking rules on every DNS query.

---

## How It Works

Each user device is assigned a unique 32-character hex **resolver UID**. The device sends all DNS queries through one of:

- **DoH:** `https://dns.scrolldaddy.app/resolve/{uid}` (standard RFC 8484, GET or POST)
- **DoT:** `{uid}.dns.scrolldaddy.app:853` (SNI-based routing)

On each query the server:
1. Looks up the device in its in-memory cache by UID
2. Determines which of the device's blocks are active (always-on, or scheduled for now)
3. Checks the query domain against custom allow rules → custom block rules → category blocklists → service blocks
4. Returns NXDOMAIN if blocked, or forwards to an upstream resolver (Cloudflare/Google) if not
5. Cache hit: returns a cached DNS response with decremented TTLs (bypasses upstream entirely)

Devices, blocks and rules come from each Joinery site's `dns_filtering/resolver_snapshot` API action, read with a key the site's "DNS server access" panel issues to this server (see [Sites](#sites)). Every 60 seconds the server asks each site for its snapshot, sending the version it holds; an unchanged site answers in a few bytes. The snapshot also names the blocklist sources, which this server downloads itself, each URL on its own, every 24 hours. No restart is required for config changes.

The last good snapshot of each site and the last good copy of each blocklist are kept on disk in `/var/lib/scrolldaddy/cache/`, so a restarted server filters from its first query even while every site is unreachable.

Feature toggles (DNS response cache, query logging) are controlled by a JSON config file at `/etc/scrolldaddy/dns.json`, read at startup.

---

## Package Structure

```
cmd/dns/main.go              Entry point. Wires all components together.
internal/
  config/config.go           Environment variable loading, JSON feature config, and validation.
  snapshot/snapshot.go       HTTPS client for a site's resolver_snapshot action (IPv4 only).
  source/source.go           Keeps the cache filled: polls sites, refreshes blocklists, reports /health.
  blocklist/blocklist.go     Downloads and parses blocklists (the site's parse_line(), ported).
  store/store.go             Disk cache of snapshots and blocklists, written atomically.
  cache/
    cache.go                 In-memory store: devices, blocks, blocklists (one set per URL), last-seen.
    services.go              Hardcoded service→domain mappings (LinkedIn, Facebook, etc.)
  dnscache/dnscache.go       TTL-aware DNS response cache (bypasses upstream on cache hit).
  querylog/querylog.go       Per-device flat file query logger (async, non-blocking).
  resolver/resolver.go       Core DNS resolution logic and filtering decisions.
  doh/handler.go             HTTP handlers: DoH GET/POST, /health, /device/{uid}/seen, /stats, /reload, /test, /device/{uid}/log, /device/{uid}/log/purge.
  dot/server.go              DoT server: SNI-based UID extraction, TLS termination.
  upstream/upstream.go       UDP/TCP forwarding to upstream DNS resolvers.
  logger/logger.go           Leveled logger (debug/info/warn/error).
caddy/                       The Caddy the installer carries: its own module (main.go, go.mod,
                             go.sum) pinning Caddy and caddy-dns/cloudflare.
```

---

## Building

```bash
# Development build (local architecture)
make build

# With version tag
make build VERSION=1.2.3

# Cross-compile for Linux amd64 (for deployment)
GOOS=linux GOARCH=amd64 go build -ldflags "-X main.version=1.2.3" -o scrolldaddy-dns ./cmd/dns/

# Run tests
make test
```

---

## Configuration

Configuration comes from two sources: **environment variables** (core settings) and a **JSON feature config file** (runtime-toggleable features).

### Environment Variables

Typically loaded from `/etc/scrolldaddy/scrolldaddy.env`.

| Variable | Default | Required | Description |
|----------|---------|----------|-------------|
| `SCD_JOINERY_SITES` | — | **yes** | The sites this server filters for: comma-separated `https://base\|public_key\|secret_key` entries, one per site. See [Sites](#sites). |
| `SCD_CACHE_DIR` | `/var/lib/scrolldaddy/cache` | — | Where the last good snapshots and blocklists are kept |
| `SCD_DOH_PORT` | `8053` | — | HTTP port for DoH (Caddy proxies 443 → this) |
| `SCD_DOT_PORT` | `853` | — | TCP port for DoT |
| `SCD_DOT_CERT_FILE` | — | for DoT | Path to TLS certificate (wildcard `*.dns.scrolldaddy.app`) |
| `SCD_DOT_KEY_FILE` | — | for DoT | Path to TLS private key |
| `SCD_DOT_BASE_DOMAIN` | — | for DoT | Base domain for SNI routing (e.g. `dns.scrolldaddy.app`) |
| `SCD_UPSTREAM_PRIMARY` | `1.1.1.1:53` | — | Primary upstream DNS resolver |
| `SCD_UPSTREAM_SECONDARY` | `8.8.8.8:53` | — | Fallback upstream DNS resolver |
| `SCD_RELOAD_INTERVAL` | `60` | — | Seconds between snapshot requests to each site |
| `SCD_BLOCKLIST_REFRESH_HOURS` | `24` | — | Age at which a blocklist is downloaded again |
| `SCD_API_KEY` | — | — | API key for protected endpoints. If unset, all API-key-protected endpoints are open. |
| `SCD_LOG_LEVEL` | `info` | — | Log verbosity: `debug`, `info`, `warn`, `error` |
| `SCD_LOG_FILE` | `stdout` | — | Log destination: `stdout` or a file path |
| `SCD_CONFIG_FILE` | `/etc/scrolldaddy/dns.json` | — | Path to JSON feature config file (see below) |
| `SCD_PEER_URL` | — | — | Base URL of a peer DNS server for cross-instance log merging (e.g. `http://10.0.0.2:8053`). Leave blank for single-server mode. See [Multi-Server Deployment](#multi-server-deployment). |

**Feature override env vars** (override values in the JSON config file):

| Variable | Overrides | Description |
|----------|-----------|-------------|
| `SCD_DNS_CACHE_SIZE` | `dns_cache.max_size` | Max cached entries. Set to `0` to disable cache entirely. |
| `SCD_QUERY_LOG_DIR` | `query_log.dir` | Directory for per-device query log files. Set to empty string to disable logging. |
| `SCD_QUERY_LOG_BUFFER` | `query_log.buffer_size` | Channel buffer depth for async log writes. |
| `SCD_QUERY_LOG_MAX_SIZE` | `query_log.max_file_size` | Per-device log file rotation threshold in bytes. |

DoT is only started if `SCD_DOT_CERT_FILE` and `SCD_DOT_KEY_FILE` are both set **and** `SCD_DOT_BASE_DOMAIN` is non-empty.

### JSON Feature Config File

Feature toggles live in `/etc/scrolldaddy/dns.json` (path overridable via `SCD_CONFIG_FILE`). The file is optional — if missing, built-in defaults apply. It is re-read on every SIGHUP or POST /reload, so changes take effect without a restart.

**Environment variables always override JSON file values.**

```json
{
  "dns_cache": {
    "enabled": true,
    "max_size": 10000
  },
  "query_log": {
    "enabled": true,
    "dir": "/var/log/scrolldaddy/queries",
    "buffer_size": 4096,
    "max_file_size": 2097152
  }
}
```

| Field | Default | Description |
|-------|---------|-------------|
| `dns_cache.enabled` | `true` | Enable/disable the DNS response cache |
| `dns_cache.max_size` | `10000` | Maximum number of cached DNS responses. Oldest entries evicted when full. |
| `query_log.enabled` | `true` | Enable/disable per-device query logging globally. Individual devices also need query logging turned on at the site (`log_queries` in the snapshot). |
| `query_log.dir` | `/var/log/scrolldaddy/queries` | Directory where per-device `.log` files are written |
| `query_log.buffer_size` | `4096` | Async write channel buffer. Entries are silently dropped if full (DNS resolution is never blocked). |
| `query_log.max_file_size` | `2097152` (2 MB) | Per-device log file size before rotation. Rotated file is saved as `{uid}.log.1` (one backup only). Set to `0` to disable rotation. |
| `fail_mode` | `"open"` | What to do at startup when there is no usable cached copy on disk and no site has answered yet. `"open"`: answer unfiltered (passthrough) until the first snapshot and blocklists land (uptime priority). `"closed"`: accept no queries until then (filtering integrity priority). With a cached copy on disk neither applies: the server filters from it at once. |

---

## HTTP Endpoints

### Public (accessible via Caddy on port 443)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/resolve/{uid}?dns=<base64url>` | DoH query (RFC 8484 GET format) |
| `POST` | `/resolve/{uid}` | DoH query (RFC 8484 POST, `Content-Type: application/dns-message`) |
| `GET` | `/health` | Health check. 200 `ok`: every site answered within three poll intervals and every blocklist is loaded. 200 `stale`: filtering from cached data because a site has not answered lately, or a blocklist has never loaded (`blocklists_missing`). 503 `degraded` only in passthrough, when there is nothing to filter with. Also reports `source_ok`, `sources` (per site: `host`, `ok`, `last_ok`), `last_reload`, and the box's disk and memory. |

### Web server API (port 8053, firewall-restricted to web server IP)

All endpoints below require the `X-API-Key` header (or `?api_key=` query parameter) if `SCD_API_KEY` is configured.

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/device/{uid}/seen` | Returns last time this UID made a DNS query. Response: `{"uid":"...","seen":true,"last_seen":"2026-01-01T12:00:00Z"}` or `{"seen":false,"last_seen":null}`. Last-seen is in-memory only — resets on service restart. |
| `GET` | `/device/{uid}/log?lines=N` | Returns the last N lines (default 100) of the device's query log as plain text. Returns 404 if query logging is disabled. When `SCD_PEER_URL` is configured, also fetches from the peer and merges chronologically. Add `?peer=0` to skip peer merging (used internally to prevent recursion). |
| `POST` | `/device/{uid}/log/purge` | Removes the device's whole query log, the rotated file included. Returns `{"status":"purged"}`. When `SCD_PEER_URL` is configured the peer removes its part too; if it does not say that it has, the answer is 502 and the request can be sent again. |
| `POST` | `/reload` | Asks every site for its snapshot now instead of at the next poll. An operator tool; the sites do not call it. |
| `POST` | `/cache/flush` | Flushes the DNS response cache. Subsequent queries go to upstream until the cache warms up again. |

### Localhost only (port 8053, blocked by firewall externally)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/stats` | Cache statistics: devices, blocklist categories, URLs and domains, DNS cache hit rate, `last_snapshot`, `last_blocklist_refresh`, uptime. |
| `GET` | `/test?uid=<uid>&domain=<domain>` | Simulates resolution for a UID/domain pair without making a real DNS query. Returns result, reason, matched rule, and the active blocks. |

---

## DNS Response Cache

When enabled, resolved DNS responses are cached in memory with their original TTLs. On a cache hit, TTLs in the returned response are decremented by elapsed time — the client sees accurate remaining TTL values and the upstream resolver is not contacted at all.

**Cache behavior:**
- Only successful responses (NOERROR, NXDOMAIN) are cached. SERVFAIL and other errors are never cached.
- Responses with TTL = 0 on all records are not cached (the domain signals no caching).
- Cache key is `qname + qtype + qclass` (case-insensitive on the name).
- When the cache reaches `max_size`, the oldest entries are evicted first.
- The cache is flushed atomically by POST /cache/flush (e.g. after a blocklist update).

**Stats** (available at GET /stats):
```json
{
  "dns_cache_size": 1423,
  "dns_cache_max_size": 10000,
  "dns_cache_hits": 98712,
  "dns_cache_misses": 4301,
  "dns_cache_hit_rate": 0.9582
}
```

---

## Per-Device Query Logging

When enabled globally (in `dns.json`) **and** for a specific device (query logging turned on for it at the site), every DNS query is appended to a flat file: `/var/log/scrolldaddy/queries/{uid}.log`.

**Log format** — tab-separated, one line per query:
```
2026-04-04T19:23:45Z	google.com	A	FORWARDED	not_blocked		no
```

Fields: `timestamp` `domain` `qtype` `result` `reason` `category` `cached`

- `result`: `FORWARDED`, `BLOCKED`, `ALLOWED` (custom allow rule), `REWRITE` (SafeSearch/SafeYouTube)
- `reason`: `not_blocked`, `custom_allow`, `custom_block`, `category`, `safesearch`, `safeyoutube`, `service`
- `category`: blocklist category key if blocked by a category (otherwise empty)
- `cached`: `yes` if the response came from the DNS response cache, `no` otherwise

**File rotation:** Each device file is rotated at `max_file_size` (default 2 MB). The current file is renamed to `{uid}.log.1` and a new file starts. Only one backup is kept. Set `max_file_size = 0` to disable rotation.

**Removal:** A purge removes both files. The log of a device that is no longer logged (deleted at its site, or with query logging switched off there) is removed a week after it was last logged there, so either can be undone within the week with the log intact, however long the device has been silent. That is checked every hour, and only while every configured site is answering, so a site that is down never makes its devices look deleted. The check sets the time of each log it keeps, so a log file's time is not that of its last entry. Files in the folder that are not named after a device are left alone.

**Performance:** Log writes are asynchronous — a background goroutine drains a buffered channel. DNS resolution is never blocked by file I/O. If the buffer fills up, entries are silently dropped rather than slowing queries.

**Retrieving logs** (from the web server):
```bash
# Last 100 lines for a device
curl http://<DNS_SERVER_IP>:8053/device/<uid>/log \
  -H "X-API-Key: <SCD_API_KEY>"

# Specific number of lines
curl "http://<DNS_SERVER_IP>:8053/device/<uid>/log?lines=500" \
  -H "X-API-Key: <SCD_API_KEY>"

# Remove the log, on the peer too
curl -X POST http://<DNS_SERVER_IP>:8053/device/<uid>/log/purge \
  -H "X-API-Key: <SCD_API_KEY>"
```

---

## Filtering Logic

Resolution checks run in this order. First match wins.

1. **Unknown/inactive device** → REFUSED
2. **Custom allow rule** → forward immediately (bypasses all blocks)
3. **SafeSearch rewrite** — if an active block has SafeSearch enabled and query is a major search engine, rewrite to safe variant via CNAME
4. **SafeYouTube rewrite** — if an active block has SafeYouTube enabled and query is YouTube, rewrite to restricted mode via CNAME
5. **Custom block rule** → NXDOMAIN
6. **Service block** — if a service (LinkedIn, Facebook, etc.) is blocked by an active block, its known domains are treated as custom block rules
7. **Category blocklist** → NXDOMAIN if the domain appears in any category an active block turns on
8. **Forward** → upstream DNS

### Block Scheduling

Each device has an always-on block and any number of scheduled blocks. A scheduled block is active when the current time falls within its days and hours, evaluated in the block's timezone (or the device's, when the block names none). The policy of every active block is merged.

### Service Domains

Services (LinkedIn, Facebook, etc.) are defined in `internal/cache/services.go` as a hardcoded map of `service_key → []domains`. When a site's block turns a service on, the snapshot lists it among the block's `services`, and the server merges the service's domains into that block's custom block set.

To add a new service or update domain lists, edit `services.go` and redeploy the binary.

---

## Deployment

### Building the installer

The `build_installer.sh` script cross-compiles the binary for `linux/amd64`, builds Caddy with the Cloudflare DNS module from `caddy/` (`go.mod` pins Caddy and the module, `go.sum` every dependency; the build refuses a mismatch, and on a linux/amd64 build machine checks the result lists `dns.providers.cloudflare`), bundles both with the systemd unit and example config files, and generates a single self-extracting shell script. It prints the Caddy binary's sha256.

**Prerequisites (on the build machine):** Go toolchain (Caddy needs Go 1.25; with `GOTOOLCHAIN=auto` an older `go` fetches it, checksum-verified), `base64`, `tar`

```bash
# Build with an explicit version
make release VERSION=1.2.3

# Or let it infer from git tags
make release

# Output: scrolldaddy-dns-installer.sh
```

Copy the installer to your server and run it as root:

```bash
scp scrolldaddy-dns-installer.sh root@<SERVER_IP>:/tmp/
ssh root@<SERVER_IP> bash /tmp/scrolldaddy-dns-installer.sh [--verbose]
```

The installer automatically detects whether this is a **fresh install** or an **upgrade** based on whether `/usr/local/bin/scrolldaddy-dns` already exists, and takes the appropriate action.

---

### Fresh install

**Before running the installer:**
- Point a DNS A record at this server's IP (e.g. `dns.example.com`), in a zone on Cloudflare, and have a Cloudflare API token with Zone / DNS / Edit on that zone (the "Edit zone DNS" template). Caddy gets the certificate by a DNS challenge through Cloudflare, so it works whichever server of several answering the name the validator reaches.
- On each Joinery site this server filters for, set the server's public IPv4 address in the dns_filtering settings and issue it a key from the "DNS server access" panel. Keep the `SCD_JOINERY_SITES` line the panel shows.

The installer runs an interactive setup wizard:

1. Prompts for the `SCD_JOINERY_SITES` line(s), DoH domain, Cloudflare API token, API key (auto-generated if left blank), optional DoT config, and log level
2. Writes `/etc/scrolldaddy/scrolldaddy.env` with all provided values
3. Primes the cache (`scrolldaddy-dns --prime`): fetches every site's snapshot and every blocklist, and stops if a site refuses the key
4. Installs Caddy: the apt package (Debian/Ubuntu) for its service unit, user and `/etc/caddy`, with its binary diverted (`dpkg-divert`) and replaced by the Caddy this installer carries, built with the `caddy-dns/cloudflare` module (checked with `caddy list-modules`). An `apt upgrade` of caddy cannot put the stock binary back.
5. Writes the Cloudflare token to `/etc/systemd/system/caddy.service.d/cloudflare.conf` (mode 600, root) and configures `/etc/caddy/Caddyfile` with `tls { dns cloudflare {env.CF_API_TOKEN} }` — only `/resolve/*` and `/health` are exposed publicly; all other endpoints remain on port 8053
6. Configures ufw firewall — allows 443/tcp and 853/tcp; port 8053 stays blocked externally
7. Starts the service, already filtering, and displays the health endpoint response

After the wizard completes the server is fully operational. No manual config editing required.

**Non-interactive mode** (for automated/CI installs):

```bash
bash scrolldaddy-dns-installer.sh --non-interactive
```

Installs files and writes the env template, enables the service but does not start it, and skips Caddy and firewall setup. Edit `/etc/scrolldaddy/scrolldaddy.env`, prime the cache, then start the service:

```bash
systemd-run --quiet --wait --pipe --collect -p User=scrolldaddy -p Group=scrolldaddy \
  -p EnvironmentFile=/etc/scrolldaddy/scrolldaddy.env -p StateDirectory=scrolldaddy \
  /usr/local/bin/scrolldaddy-dns --prime
systemctl start scrolldaddy-dns
```

(`systemd-run` reads the env file exactly as the service does, and creates `/var/lib/scrolldaddy` for the service user.)

---

### Upgrade

The installer will:
1. Prime the cache with the new binary while the running version keeps serving (`--prime`, as the service user). If a site refuses the key or does not answer, it stops here and changes nothing.
2. Back up the existing binary
3. Update the systemd unit file and example configs (live configs are never touched)
4. Stop the service, swap the binary, restart
5. Wait up to 10 seconds for the service to become active
6. **Automatically roll back** to the previous binary if the service fails to start

Caddy is left alone: a serving server has a Caddy that works. If it lacks the Cloudflare DNS module, the installer says so.

A blocklist URL that has never downloaded also stops the prime, naming the URL. To go ahead without it, pass `--allow-missing` to the installer; `/health` keeps naming the URL under `blocklists_missing`.

No config file changes are needed between upgrades unless the release notes say otherwise.

---

### Verifying operation

```bash
# Service status
systemctl status scrolldaddy-dns

# Health check (200 ok / 200 stale / 503 only in passthrough)
curl http://localhost:8053/health

# Cache and blocklist statistics
curl http://localhost:8053/stats

# DNS cache hit rate
curl http://localhost:8053/stats | jq '{hits: .dns_cache_hits, misses: .dns_cache_misses, rate: .dns_cache_hit_rate}'

# Simulate a resolution for a device (no real DNS query)
curl "http://localhost:8053/test?uid=<resolver_uid>&domain=linkedin.com"

# Check whether a device has been seen recently (from web server)
curl http://<SERVER_IP>:8053/device/<resolver_uid>/seen \
  -H "X-API-Key: <SCD_API_KEY>"

# Read last 100 query log lines for a device (from web server)
curl http://<SERVER_IP>:8053/device/<resolver_uid>/log \
  -H "X-API-Key: <SCD_API_KEY>"

# Flush DNS response cache
curl -X POST http://<SERVER_IP>:8053/cache/flush \
  -H "X-API-Key: <SCD_API_KEY>"

# Ask every site for its snapshot now
curl -X POST http://localhost:8053/reload \
  -H "X-API-Key: <SCD_API_KEY>"

# Live service log
tail -f /var/log/scrolldaddy/dns.log

# Live query log for a specific device
tail -f /var/log/scrolldaddy/queries/<resolver_uid>.log
```

---

## Multi-Server Deployment

Two ScrollDaddy DNS instances can run on separate hosts for redundancy. If one server goes down, client DNS resolvers fail over to the other automatically. Each instance reads the sites on its own, with its own key, and keeps its own cache.

### How failover works

ScrollDaddy uses DoH (HTTPS) and DoT (TLS), not plain DNS on port 53. Failover relies on:

- **Multiple A records** for the DoH/DoT hostname (e.g. `dns.scrolldaddy.app` resolves to both server IPs). Modern HTTPS/TLS clients implement Happy Eyeballs (RFC 8305), racing connections to both IPs with ~250ms stagger. This covers iOS, macOS, Chrome, Firefox, and Edge with near-instant failover.
- **Multiple DNS server entries** for platforms that configure DNS by IP (Windows, routers). Users list both server IPs explicitly.
- **Android DoT** resolves the hostname to multiple IPs and tries them sequentially (3-5 second failover).

### Setup

1. **Issue the second server its own key** on each site (the secondary row of the "DNS server access" panel, after setting the secondary server's IPv4 address), and run the installer on it with that key's `SCD_JOINERY_SITES` line.

2. **Set `SCD_PEER_URL`** on each server pointing at the other:
   ```bash
   # On primary:  SCD_PEER_URL=http://<SECONDARY_IP>:8053
   # On secondary: SCD_PEER_URL=http://<PRIMARY_IP>:8053
   ```

3. **Open firewall** for peer API access (port 8053) between the two servers.

4. **Publish two A records** for the DoH/DoT hostname, one per server IP.

### What `SCD_PEER_URL` enables

- **Log merging:** GET `/device/{uid}/log` fetches logs from both the local files and the peer, merges them chronologically, and returns the combined result. A `?peer=0` query parameter prevents recursive calls between servers.
- **Purge forwarding:** POST `/device/{uid}/log/purge` also removes the peer's part, and answers `purged` only when both servers have.

There is zero impact on the query resolution path. Peer communication only happens on the infrequent log and purge API requests.

When `SCD_PEER_URL` is blank (the default), all peer features are disabled and the server behaves exactly as a single-instance deployment.

### What the Joinery plugin handles

The ScrollDaddy plugin in Joinery handles the remaining multi-server concerns:

- **Last seen during install:** Queries both servers for `/device/{uid}/seen` so the setup flow detects the device regardless of which server it resolved through.
- **Snapshot:** Serves `dns_filtering/resolver_snapshot` to each server's scoped key, and issues and revokes those keys.
- **Apple mobileconfig:** Includes a `ServerAddresses` array with both server IPs for optimal Happy Eyeballs failover.
- **Setup instructions:** Shows platform-appropriate instructions with both server IPs (Windows, routers).

---

## Sites

Each Joinery site this server filters for is one `SCD_JOINERY_SITES` entry, `https://base|public_key|secret_key`, taken from the site's dns_filtering settings, "DNS server access" panel. The panel issues each DNS server its own key, which:

- can call `dns_filtering/resolver_snapshot` and nothing else (a scoped machine key);
- is read-only, and works only from the server's IPv4 address — so the client dials IPv4 only;
- is shown once; issuing a new one replaces it, which is how a key is rotated.

The snapshot carries the site's active devices (`id`, `uid`, `timezone`, `log_queries`), active blocks with their filter, service and domain rules, and the blocklist sources (category → URLs, and the names never blocked). Devices from several sites are merged by UID, which is unique across sites. Blocklist URLs are merged too: a URL two categories or two sites name is downloaded and held once.

A site that stops answering keeps its last snapshot, and the others still update. A blocklist URL that fails, or parses to fewer than 10 domains, keeps its previous list. An answer that is not the API's JSON (a proxy error page, a challenge page) counts as a failure.

---

## Signals

| Signal | Effect |
|--------|--------|
| `SIGTERM` / `SIGINT` | Graceful shutdown |
| `SIGHUP` | Asks every site for its snapshot now (same as POST /reload) |
