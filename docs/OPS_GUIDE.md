# ScrollDaddy DNS Servers — Operations Guide

Operational guide for the ScrollDaddy DNS infrastructure. Two DNS servers resolve DNS-over-HTTPS (DoH) queries for ScrollDaddy users, with automatic failover via dual A records.

## Architecture Overview

```
User device (DoH request)
    │
    ▼
dns.scrolldaddy.app  (two A records — clients hit either)
    ├── 45.56.103.84   (primary)   ── Caddy :443 → scrolldaddy-dns :8053
    └── 97.107.131.227 (secondary) ── Caddy :443 → scrolldaddy-dns :8053
                                          │  every 60 s, over HTTPS (IPv4)
                                          ▼
                     https://scrolldaddy.app/api/v1/action/dns_filtering/resolver_snapshot
                     (one entry per Joinery site in SCD_JOINERY_SITES)
                                          +
                     the blocklist URLs the snapshot names, downloaded every 24 h
```

Both servers run identical software. Each reads every Joinery site it filters for through the site's `resolver_snapshot` API action, with its own key: scoped to that one read-only action and restricted to the server's IPv4 address. Devices from all configured sites are unioned in memory; device resolver UIDs are globally unique (128-bit random) so the union is collision-free. Each server downloads the blocklists itself, and keeps the last good snapshot and lists on disk in `/var/lib/scrolldaddy/cache/`, so a restart filters from the first query even while the sites are down. The two servers peer with each other for log merging and purge forwarding.

The Joinery site and the peer reach each server's API over HTTPS at its own name, `dns1.scrolldaddy.app` (primary) and `dns2.scrolldaddy.app` (secondary): Caddy admits only the site's web server (23.239.11.53) and the other DNS server, for the API paths only. Port 8053 is not open to anything outside the server.

## Servers

| Role | Public IP | Private IP | Provider | OS |
|------|-----------|------------|----------|----|
| Primary | 45.56.103.84 | 192.168.206.21 | Linode | Ubuntu 24.04 |
| Secondary | 97.107.131.227 | 192.168.151.4 | Linode | Ubuntu 24.04 |

The ScrollDaddy site itself runs on docker-prod (23.239.11.53), behind Cloudflare at `scrolldaddy.app`. The DNS servers reach it as any API client does; nothing reaches its database.

**SSH access:** `ssh -i ~/.ssh/id_ed25519_claude root@<IP>`

## Software Stack

Each DNS server runs two services, and the Joinery agent beside them:

### 1. scrolldaddy-dns (Go binary)

The DNS resolver. Reads each site's snapshot over HTTPS, downloads the blocklists, resolves DoH queries, logs query activity.

- **Binary:** `/usr/local/bin/scrolldaddy-dns`
- **Service:** `scrolldaddy-dns.service`
- **Runs as:** `scrolldaddy` user
- **Version:** 2.0.0
- **Source code:** `/home/user1/scrolldaddy-dns/` on the dev server

### 2. Caddy (reverse proxy)

Terminates TLS and proxies HTTPS traffic to the DNS resolver on localhost:8053.

- **Binary:** `/usr/bin/caddy` (custom build with `dns.providers.cloudflare` module)
- **Service:** `caddy.service`
- **Version:** 2.11.2, with caddy-dns/cloudflare 0.2.4 (pinned in `caddy/go.mod` in the source tree)

### 3. Joinery agent (unjoined), for security fixes

The installer installs the Joinery agent from the copy built into it, on Ubuntu 26.04 only. The agent is not joined to any Joinery management node: it takes no jobs, makes no connection and opens no port. It checks signatures and installs Joinery's signed script bundle (`/opt/joinery-agent/tree`), whose host converger (`joinery-host-converger.timer`, every minute) runs:

- `joinery-security-check.timer` — every hour: refreshes the package lists and installs a critical security fix at once, instead of waiting for the nightly run;
- the package fixes Joinery builds ahead of Ubuntu (state: `/var/lib/joinery/package-fixes/state`), checked by the agent against Joinery's release keys and public log;
- `joinery-unjoined-refresh.timer` — daily: takes the current Joinery release's agent and bundle from getjoinery.com, which the agent checks before using, so the agent never goes stale.

It also installs fail2ban's sshd jail, replaces the Linode swap disk with zram, caps the journal at 100 MB and pins kernel and network settings, as on every Joinery machine.

Check it: `joinery-agent --version`, `systemctl is-active joinery-host-converger.timer joinery-security-check.timer joinery-unjoined-refresh.timer`, `bash /opt/joinery-agent/tree/maintenance_scripts/sysadmin_tools/security_check.sh status`.

### Automatic updates and reboots

Ubuntu's automatic updates run nightly. When one needs a reboot, the server reboots itself at its own hour (UTC), set by the installer's `--reboot-time` and kept in `/etc/scrolldaddy/reboot_time` (`/etc/apt/apt.conf.d/52scrolldaddy-reboot`): **09:00 on the primary, 10:00 on the secondary**, so the two never reboot together and the other keeps answering.

The custom Caddy binary is required because the standard package does not include DNS challenge plugins. On both servers `/usr/bin/caddy` is diverted (`dpkg-divert --list /usr/bin/caddy` shows it), so the caddy package installs its own binary as `/usr/bin/caddy.default` and an `apt upgrade` of caddy leaves the custom build in place. The installer carries the custom build and diverts the package's binary on a fresh install. A Caddy that lacks the module loses cert renewal.

## Configuration Files

All paths below apply to **both** servers unless noted.

### scrolldaddy-dns

| File | Purpose |
|------|---------|
| `/etc/scrolldaddy/scrolldaddy.env` | Main config: the sites and their keys, API key, ports, peer URL, log settings. `root:scrolldaddy`, mode 0640. |
| `/etc/scrolldaddy/dns.json` | Runtime options: DNS cache size, query log settings, fail mode |
| `/var/log/scrolldaddy/dns.log` | Application log (configured via `SCD_LOG_FILE`) |
| `/var/log/scrolldaddy/queries/` | Per-device query logs |
| `/var/lib/scrolldaddy/cache/` | Last good snapshot per site (`sites/`) and blocklist per URL (`lists/`). Created by systemd (`StateDirectory=`); the installer creates it before the first prime. |

**Key environment variables in scrolldaddy.env:**

| Variable | Purpose |
|----------|---------|
| `SCD_JOINERY_SITES` | The sites this server filters for: comma-separated `https://base\|public_key\|secret_key` entries, one per Joinery deployment (e.g. ScrollDaddy + NetworkSentry). Each entry comes from that site's dns_filtering settings, "DNS server access" panel, which shows it once. |
| `SCD_DOH_PORT` | Port the resolver listens on (8053) |
| `SCD_API_KEY` | Protects management endpoints (`/reload`, `/cache/flush`, `/device/{uid}/log`) |
| `SCD_PEER_URL` | URL of the other server for cross-instance log merging: `https://dns2.scrolldaddy.app` on the primary, `https://dns1.scrolldaddy.app` on the secondary |
| `SCD_UPSTREAM_PRIMARY`, `SCD_UPSTREAM_SECONDARY` | Upstream DNS forwarders (1.1.1.1, 8.8.8.8) |
| `SCD_RELOAD_INTERVAL` | How often (seconds) to ask each site for its snapshot (60) |
| `SCD_BLOCKLIST_REFRESH_HOURS` | Age at which a blocklist is downloaded again (24) |
| `SCD_CACHE_DIR` | Disk cache (default `/var/lib/scrolldaddy/cache`) |

**To add a second Joinery deployment** (e.g. NetworkSentry): on that site, set both servers' IPv4 addresses in the dns_filtering settings and issue each server a key from "DNS server access". On each server, append that key's entry to `SCD_JOINERY_SITES` (comma-separated), then `systemctl restart scrolldaddy-dns`. No binary change needed.

**Rotating a key:** "Issue new key" on the site's panel replaces the server's key at once. Put the new entry in that server's `SCD_JOINERY_SITES` and restart it; until then it keeps filtering from its cache, and `/health` reads `stale`.

**Peer URLs:** each server's `SCD_PEER_URL` is the other server's API name, and that server's Caddy block admits this server's public IPv4 address.

### Caddy

| File | Purpose |
|------|---------|
| `/etc/caddy/Caddyfile` | Reverse proxy config and TLS settings |
| `/etc/systemd/system/caddy.service.d/cloudflare.conf` | Cloudflare API token (systemd environment override, mode 600) |
| `/var/lib/caddy/.local/share/caddy/` | Cert storage (managed automatically by Caddy) |

**Caddyfile.** Both servers carry the DoH block; each also carries its own API block (`dns1` on the primary, `dns2` on the secondary). The installer writes only the DoH block on a fresh install and leaves Caddy alone on an upgrade, so a new server needs its API block added by hand.
```
dns.scrolldaddy.app {
    tls {
        dns cloudflare {env.CF_API_TOKEN}
    }
    handle /resolve/* {
        reverse_proxy localhost:8053
    }
    handle /health {
        reverse_proxy localhost:8053
    }
    respond 404
}

# Resolver API for the Joinery site and the peer server, over HTTPS.
# /stats is not proxied: the resolver allows it from localhost only, and
# every request through Caddy arrives from localhost.
dns1.scrolldaddy.app {
    tls {
        dns cloudflare {env.CF_API_TOKEN}
    }
    @api {
        remote_ip 23.239.11.53 97.107.131.227
        path /device/* /reload /cache/flush /test /health
    }
    handle @api {
        reverse_proxy localhost:8053
    }
    respond 403
}
```
On the secondary the API block is `dns2.scrolldaddy.app` with `remote_ip 23.239.11.53 45.56.103.84`.

### TLS Certificate Renewal

Caddy automatically renews the TLS certificate for `dns.scrolldaddy.app` using **DNS-01 challenges via Cloudflare**. This is necessary because the domain has two A records — HTTP-01 challenges would fail when Let's Encrypt's validator hits the other server.

- **Cloudflare API token** is stored in `/etc/systemd/system/caddy.service.d/cloudflare.conf` on each server
- The token has `Zone / DNS / Edit` permission scoped to the `scrolldaddy.app` zone, with IP restrictions to both server IPs (45.56.103.84 and 97.107.131.227)
- Certs are stored in `/var/lib/caddy/.local/share/caddy/certificates/`
- Caddy renews automatically ~30 days before expiry; no cron needed
- If you need to recreate the Cloudflare token: Cloudflare dashboard → My Profile → API Tokens → Create Token → "Edit zone DNS" template, scope to `scrolldaddy.app`, restrict to IPs `45.56.103.84` and `97.107.131.227`

## DNS Records (Cloudflare)

`dns.scrolldaddy.app` has two A records:
- `45.56.103.84` (primary)
- `97.107.131.227` (secondary)

`dns1.scrolldaddy.app` (45.56.103.84) and `dns2.scrolldaddy.app` (97.107.131.227) each have one A record, DNS only (not proxied): the API names.

Clients randomly receive one or both IPs. If one server is down, clients retry and hit the other.

## Web App Settings (ScrollDaddy Production)

The dns_filtering plugin reads these settings from `stg_settings` to generate device configs and communicate with the DNS servers:

| Setting | Value | Purpose |
|---------|-------|---------|
| `dns_filtering_dns_host` | `dns.scrolldaddy.app` | Hostname used in DoH URLs |
| `dns_filtering_dns_server_ip` | `45.56.103.84` | Primary IP shown in device configs |
| `dns_filtering_dns_secondary_server_ip` | `97.107.131.227` | Secondary IP shown in device configs |
| `dns_filtering_dns_internal_url` | `https://dns1.scrolldaddy.app` | Web app → primary API |
| `dns_filtering_dns_secondary_internal_url` | `https://dns2.scrolldaddy.app` | Web app → secondary API |
| `dns_filtering_dns_api_key` | *(in database)* | API key for primary server (must match SCD_API_KEY in primary env) |
| `dns_filtering_dns_secondary_api_key` | *(in database)* | API key for secondary server (must match SCD_API_KEY in secondary env) |
| `dns_filtering_resolver_key_primary`, `dns_filtering_resolver_key_secondary` | *(managed)* | The key each server reads the snapshot with, issued from "DNS server access". Restricted to `dns_filtering_dns_server_ip` / `dns_filtering_dns_secondary_server_ip`. |

These settings are managed from the dns_filtering plugin Settings page in the Joinery admin panel, or directly in the database on docker-prod.

## Firewall (UFW)

Both servers run UFW with identical rules, which every installer run lines up:
- 22/tcp — SSH
- 80/tcp — HTTP (Caddy, redirects to HTTPS)
- 443/tcp — HTTPS (Caddy → DoH)
- 853/tcp — DNS-over-TLS, open only while `SCD_DOT_CERT_FILE` is set; DNS-over-TLS is not configured on either server, so it is closed
- 8053 is not opened: the site and the peer reach the API through Caddy on 443

## Deploying Updates

### Upgrading scrolldaddy-dns

Source code is at `/home/user1/scrolldaddy-dns/` on the dev server.

```bash
cd /home/user1/scrolldaddy-dns
make release VERSION=2.x.x          # embeds the current Joinery release's agent (or JOINERY_RELEASE=/path/to/joinery-core-X.tar.gz)
scp scrolldaddy-dns-installer.sh root@97.107.131.227:/tmp/
ssh root@97.107.131.227 bash /tmp/scrolldaddy-dns-installer.sh --verbose --reboot-time=10:00
scp scrolldaddy-dns-installer.sh root@45.56.103.84:/tmp/
ssh root@45.56.103.84 bash /tmp/scrolldaddy-dns-installer.sh --verbose --reboot-time=09:00
```

`--reboot-time` is needed once per server; later runs reuse it.

The installer auto-detects install vs upgrade. On upgrade it first primes the cache with the new binary while the old one keeps serving (and stops, changing nothing, if a site refuses the key), then stops the service, swaps the binary, restarts, and auto-rolls back on failure. A blocklist URL that has never downloaded also stops the prime; `--allow-missing` goes ahead without it.

### Upgrading Caddy

The installer leaves Caddy alone on an upgrade. A fresh install puts in the Caddy it carries, built from `caddy/` in the source tree. To move Caddy to a newer version, change the versions in `caddy/go.mod`, run `go mod tidy` there, and rebuild; `make release` then carries the new one to fresh installs. For a running server, build it and put it in by hand (an `apt upgrade` of caddy only updates the diverted `/usr/bin/caddy.default`):

```bash
# On the dev server (requires Go)
cd /home/user1/scrolldaddy-dns/caddy
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 nice go build -mod=readonly -trimpath -ldflags "-s -w" -o /tmp/caddy .
/tmp/caddy list-modules | grep -x dns.providers.cloudflare

# Deploy to each server
scp /tmp/caddy root@<SERVER_IP>:/tmp/caddy-custom
ssh root@<SERVER_IP> "systemctl stop caddy && cp /usr/bin/caddy /usr/bin/caddy.bak && cp /tmp/caddy-custom /usr/bin/caddy && chmod 755 /usr/bin/caddy && systemctl start caddy"
```

## Troubleshooting

### Quick health check

```bash
# From anywhere
curl https://dns.scrolldaddy.app/health

# Target a specific server
curl https://dns.scrolldaddy.app/health --resolve dns.scrolldaddy.app:443:45.56.103.84
curl https://dns.scrolldaddy.app/health --resolve dns.scrolldaddy.app:443:97.107.131.227
```

A healthy response looks like:
```json
{"status":"ok","source_ok":true,"sources":[{"host":"scrolldaddy.app","ok":true,"last_ok":"2026-09-25T17:09:49Z"}],"blocklists_missing":[],"last_reload":"2026-09-25T17:09:49Z","uptime_seconds":19,...}
```

- **200 `ok`** — every site answered within three poll intervals and every blocklist is loaded.
- **200 `stale`** — filtering from cached data: a site has not answered lately (`sources[].ok` false), or a blocklist has never loaded (`blocklists_missing`).
- **503 `degraded`** — passthrough: nothing to filter with (no cache on disk and no site reached yet). Queries are answered unfiltered.

### Server is unreachable (no HTTPS response)

1. **SSH in** and check if services are running:
   ```bash
   systemctl status scrolldaddy-dns
   systemctl status caddy
   ```

2. **If scrolldaddy-dns is down:**
   ```bash
   journalctl -u scrolldaddy-dns --no-pager -n 50
   systemctl restart scrolldaddy-dns
   ```
   Common causes: `SCD_JOINERY_SITES` missing or malformed in `scrolldaddy.env`, env file syntax error.

3. **If Caddy is down:**
   ```bash
   journalctl -u caddy --no-pager -n 50
   systemctl restart caddy
   ```
   Common causes: port 443 already in use, Caddyfile syntax error, cert renewal failure.

4. **If scrolldaddy-dns is up but Caddy can't reach it:**
   ```bash
   curl http://localhost:8053/health
   ```
   If this works, the issue is in Caddy's proxy config.

### DNS health is "degraded"

`"status":"degraded"` (503) means the server has nothing to filter with: no cached copy on disk, and no site answered yet. With `fail_mode: open` queries are forwarded unfiltered meanwhile. A server installed with the installer never starts this way, because the installer primes the cache first. If it persists, see the next section.

### A site is not answering ("stale")

The server keeps filtering from its last copy. Check the log for the site's reason:
```bash
journalctl -u scrolldaddy-dns --no-pager -n 100 | grep -i "snapshot from"
```
- **"the site refused (HTTP 403 …)"** — the key is not scoped to the action, was revoked, or a new one was issued. Issue a key on the site's "DNS server access" panel and update `SCD_JOINERY_SITES`.
- **"the site refused (HTTP 401 …) Unauthorized IP"** — the key works only from the address in the site's dns_filtering settings; the server's IPv4 address differs (the panel flags this). Issue a new key.
- **"API user has been deleted"** — the site's DNS servers service account was deleted. Issue a new key (it creates a new account).
- **"the answer is not the Joinery API's JSON"** — something in front of the site answered: a Cloudflare challenge or an error page. Check the site is up, and that Cloudflare is not challenging the server's address.
- A timeout or connection error — the site is down or unreachable over IPv4.

### A blocklist is missing

`blocklists_missing` names a URL that has never downloaded here. The log says why (`grep -i blocklist`): usually a source that moved or died. The category keeps working from its other URLs; fix the source in the site's `plugins/dns_filtering/blocklist_sources.json`.

### TLS certificate expired or failing

Caddy auto-renews certs. If it fails:
1. Check Caddy logs: `journalctl -u caddy --no-pager -n 100 | grep -i "tls\|cert\|acme"`
2. Verify the Cloudflare token is still valid — check the systemd override:
   ```bash
   cat /etc/systemd/system/caddy.service.d/cloudflare.conf
   ```
3. Force a cert renewal by deleting the stored cert and restarting:
   ```bash
   rm -rf /var/lib/caddy/.local/share/caddy/certificates/
   systemctl restart caddy
   ```
4. If the Cloudflare token was revoked or expired, create a new one (see TLS Certificate Renewal section above), update the override file on both servers, run `systemctl daemon-reload && systemctl restart caddy`.

### Rolling back scrolldaddy-dns

The installer keeps a backup binary:
```bash
systemctl stop scrolldaddy-dns
cp /usr/local/bin/scrolldaddy-dns.bak /usr/local/bin/scrolldaddy-dns
systemctl start scrolldaddy-dns
```

### Rolling back Caddy

```bash
systemctl stop caddy
cp /usr/bin/caddy.bak /usr/bin/caddy
systemctl start caddy
```

### Checking query resolution end-to-end

To test that a real DNS query works through DoH, use a known device resolver UID:
```bash
# Replace RESOLVER_UID with an actual device UID from the database
# This sends a DNS query for example.com through the DoH endpoint
curl -s -H "accept: application/dns-message" \
  "https://dns.scrolldaddy.app/resolve/RESOLVER_UID?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE" \
  --resolve dns.scrolldaddy.app:443:45.56.103.84 \
  -o /dev/null -w "%{http_code}"
# Should return 200
```

### Restarting everything (nuclear option)

On each server:
```bash
systemctl restart scrolldaddy-dns
systemctl restart caddy
```

The server filters from its disk cache as soon as it starts; verify with the health endpoint.
