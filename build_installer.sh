#!/usr/bin/env bash
# build_installer.sh — generates a self-extracting install/upgrade script for scrolldaddy-dns.
#
# Usage:
#   ./build_installer.sh [VERSION]
#
# If VERSION is omitted it is inferred from git tags (e.g. v1.2.3) or falls back to "dev".
#
# The Joinery agent and its support bundle are embedded too, from a Joinery
# release archive: JOINERY_RELEASE=/path/to/joinery-core-X.Y.Z.tar.gz, or, when
# unset, the current release fetched from https://getjoinery.com/utils/latest_release
# (its version and sha256 are printed). The installer then fetches nothing:
# what it installs is what was built in (specs/security_fixes_on_relay_and_dns.md
# WP4, in the Joinery specs).
#
# Output:
#   scrolldaddy-dns-installer.sh   — scp to the target server and run as root
#
# Typical workflow:
#   ./build_installer.sh 1.2.3
#   scp scrolldaddy-dns-installer.sh root@<SERVER_IP>:/tmp/
#   ssh root@<SERVER_IP> bash /tmp/scrolldaddy-dns-installer.sh [--verbose]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DIST_DIR="${SCRIPT_DIR}/dist"
OUTPUT="${SCRIPT_DIR}/scrolldaddy-dns-installer.sh"
STAGE_DIR="$(mktemp -d)"

cleanup() { rm -rf "$STAGE_DIR"; }
trap cleanup EXIT

# ── Version ───────────────────────────────────────────────────────────────────
VERSION="${1:-}"
if [ -z "$VERSION" ]; then
    VERSION="$(git -C "$SCRIPT_DIR" describe --tags --dirty 2>/dev/null || echo "dev")"
fi
VERSION="${VERSION#v}"   # strip leading 'v' if present
echo "Building installer for scrolldaddy-dns v${VERSION}..."

# ── Build binary (linux/amd64) ────────────────────────────────────────────────
echo "  Cross-compiling for linux/amd64..."
GOOS=linux GOARCH=amd64 go build \
    -ldflags "-X main.version=${VERSION}" \
    -o "${STAGE_DIR}/scrolldaddy-dns" \
    "${SCRIPT_DIR}/cmd/dns"
BINARY_SIZE="$(du -sh "${STAGE_DIR}/scrolldaddy-dns" | cut -f1)"
echo "  Build complete (${BINARY_SIZE})."

# ── Build Caddy with the Cloudflare DNS module (linux/amd64) ──────────────────
# Both DNS servers answer the same DoH name, so its certificate is issued by a
# DNS challenge through Cloudflare, which the stock Caddy package cannot do.
# caddy/go.mod pins Caddy and caddy-dns/cloudflare; go.sum pins every module,
# and -mod=readonly refuses a build that does not match it.
echo "  Building Caddy with the Cloudflare DNS module..."
(cd "${SCRIPT_DIR}/caddy" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
    -mod=readonly -trimpath -ldflags "-s -w" -o "${STAGE_DIR}/caddy" .)
if [ "$(uname -s)/$(uname -m)" = "Linux/x86_64" ]; then
    "${STAGE_DIR}/caddy" list-modules | grep -qx 'dns.providers.cloudflare' \
        || { echo "ERROR: the Caddy build has no dns.providers.cloudflare module." >&2; exit 1; }
    echo "  Caddy $("${STAGE_DIR}/caddy" version | cut -d' ' -f1) with dns.providers.cloudflare."
fi
echo "  Caddy sha256 $(sha256sum "${STAGE_DIR}/caddy" | cut -d' ' -f1)"

# ── The Joinery agent and support bundle, from a Joinery release ─────────────
# The DNS server runs the Joinery agent unjoined: it checks the signatures of
# the package fixes we build ahead of Ubuntu, and installs the signed script
# bundle whose host converger takes them, looks for security fixes every hour
# and keeps the agent current. Only the release's agent_dist and its
# installer are taken.
RELEASE_ARCHIVE="${JOINERY_RELEASE:-}"
if [ -z "$RELEASE_ARCHIVE" ]; then
    RELEASE_ARCHIVE="${STAGE_DIR}/joinery-release.tar.gz"
    echo "  Fetching the current Joinery release..."
    curl -sSfL --max-time 600 -o "$RELEASE_ARCHIVE" https://getjoinery.com/utils/latest_release \
        || { echo "ERROR: the Joinery release could not be fetched; set JOINERY_RELEASE to an archive." >&2; exit 1; }
fi
[ -f "$RELEASE_ARCHIVE" ] || { echo "ERROR: ${RELEASE_ARCHIVE} is not a file." >&2; exit 1; }
mkdir -p "${STAGE_DIR}/joinery"
tar -C "${STAGE_DIR}/joinery" -xzf "$RELEASE_ARCHIVE" --no-same-owner \
    ./public_html/agent_dist ./maintenance_scripts/install_tools/install_agent.sh \
    || { echo "ERROR: ${RELEASE_ARCHIVE} has no agent_dist or install_agent.sh." >&2; exit 1; }
mkdir -p "${STAGE_DIR}/joinery-agent"
mv "${STAGE_DIR}/joinery/public_html/agent_dist" "${STAGE_DIR}/joinery-agent/agent_dist"
mv "${STAGE_DIR}/joinery/maintenance_scripts/install_tools/install_agent.sh" "${STAGE_DIR}/joinery-agent/install_agent.sh"
rm -rf "${STAGE_DIR}/joinery"
# The DNS servers are amd64; the arm64 binary only makes the installer larger.
# install_agent.sh reads only its own machine's entry in the manifest.
rm -f "${STAGE_DIR}/joinery-agent/agent_dist/joinery-agent-linux-arm64.gz"
for f in manifest.json support_bundle.tar.gz RELEASE_STATEMENT joinery-agent-linux-amd64.gz; do
    [ -f "${STAGE_DIR}/joinery-agent/agent_dist/${f}" ] || { echo "ERROR: the release's agent_dist has no ${f}." >&2; exit 1; }
done
AGENT_VERSION="$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${STAGE_DIR}/joinery-agent/agent_dist/manifest.json" | head -n 1)"
echo "  Joinery release $(basename "$RELEASE_ARCHIVE") sha256 $(sha256sum "$RELEASE_ARCHIVE" | cut -d' ' -f1)"
echo "  Joinery agent ${AGENT_VERSION:-unknown} and its support bundle embedded."

# ── Create payload tarball ────────────────────────────────────────────────────
echo "  Packaging payload..."
cp "${DIST_DIR}/scrolldaddy-dns.service"   "${STAGE_DIR}/"
cp "${DIST_DIR}/scrolldaddy.env.example"   "${STAGE_DIR}/"
cp "${DIST_DIR}/dns.json.example"          "${STAGE_DIR}/"

tar czf "${STAGE_DIR}/payload.tar.gz" \
    -C "${STAGE_DIR}" \
    scrolldaddy-dns \
    caddy \
    scrolldaddy-dns.service \
    scrolldaddy.env.example \
    dns.json.example \
    joinery-agent

PAYLOAD_SIZE="$(du -sh "${STAGE_DIR}/payload.tar.gz" | cut -f1)"
PAYLOAD_B64="$(base64 < "${STAGE_DIR}/payload.tar.gz")"
echo "  Payload: ${PAYLOAD_SIZE} compressed, $(echo "$PAYLOAD_B64" | wc -c | tr -d ' ') bytes base64."

# ── Write installer script ────────────────────────────────────────────────────
echo "  Generating installer..."

# The installer is written in three parts:
#   1. A single-quoted heredoc for the fixed header (no variable expansion)
#   2. An echo that injects the build-time VERSION
#   3. A single-quoted heredoc for the fixed body (no variable expansion)
#   4. The base64 payload appended after __PAYLOAD__
# Single-quoting the heredoc delimiters ('EOF') prevents the build script from
# expanding variables inside those blocks — they will be literal $VARS in the output.

{
cat <<'INSTALLER_HEADER'
#!/usr/bin/env bash
# scrolldaddy-dns self-extracting installer
# Generated by build_installer.sh — do not edit manually.
#
# Usage: bash scrolldaddy-dns-installer.sh [--verbose] [--non-interactive] [--allow-missing]
#                                          [--reboot-time=HH:MM]
#   Run as root. Installs or upgrades scrolldaddy-dns automatically.
#   --allow-missing: go ahead when a blocklist URL has never downloaded
#   (the prime otherwise stops, naming it).
#   --reboot-time=HH:MM: the hour (UTC) this server reboots itself when an
#   update needs it. Kept in /etc/scrolldaddy/reboot_time and used by every
#   later run; the two servers take different hours (primary 09:00, secondary
#   10:00) so they never reboot together.
#
# Every run, install or upgrade, also:
#   - installs the Joinery agent built in, unjoined, and its signed support
#     bundle, on Ubuntu 26.04 only: the bundle's host converger looks for
#     security fixes every hour, takes the package fixes Joinery builds ahead
#     of Ubuntu, and keeps the agent current. A failure here is reported and
#     leaves the DNS service as it is.
#   - sets the automatic reboot hour (above);
#   - lines the firewall up: 80 and 443 for Caddy, 853 only while DNS-over-TLS
#     is configured (SCD_DOT_CERT_FILE).
#
# Fresh install (interactive):
#   Walks through the site entries (SCD_JOINERY_SITES), DoH domain, Cloudflare
#   API token, API key. Installs Caddy (HTTPS reverse proxy) built with the
#   Cloudflare DNS module, which gets the DoH certificate by a DNS challenge,
#   and configures ufw firewall.
#   Primes the cache, then starts the service already filtering.
#
# Fresh install (non-interactive):
#   Creates files and directories, writes example configs, enables service.
#   Does NOT start the service — edit /etc/scrolldaddy/scrolldaddy.env first.
#   Use: bash scrolldaddy-dns-installer.sh --non-interactive
#
# Upgrade:
#   Primes the cache with the new binary while the old one keeps serving
#   (stops, changing nothing, if a site refuses the key), then stops the
#   service, swaps the binary, restarts.
#   Updates service unit and example configs.
#   Never overwrites live configs (scrolldaddy.env, dns.json).
#   Leaves Caddy alone.
#   Rolls back automatically if the service fails to start.
set -euo pipefail

INSTALLER_HEADER

# Inject build-time version as a variable assignment
echo "INSTALLER_VERSION=\"${VERSION}\""

cat <<'INSTALLER_BODY'

SERVICE_NAME="scrolldaddy-dns"
BINARY_PATH="/usr/local/bin/scrolldaddy-dns"
SERVICE_FILE="/etc/systemd/system/scrolldaddy-dns.service"
ENV_DIR="/etc/scrolldaddy"
ENV_FILE="${ENV_DIR}/scrolldaddy.env"
ENV_EXAMPLE="${ENV_DIR}/scrolldaddy.env.example"
CONFIG_FILE="${ENV_DIR}/dns.json"
CONFIG_EXAMPLE="${ENV_DIR}/dns.json.example"
LOG_DIR="/var/log/scrolldaddy"
QUERY_LOG_DIR="${LOG_DIR}/queries"
SERVICE_USER="scrolldaddy"
STAGE_DIR="$(mktemp -d)"

# ── Gathered setup values (populated by interactive_setup) ────────────────────
JOINERY_SITES=""
DOH_DOMAIN="" API_KEY="" CF_TOKEN=""
DOT_CERT_FILE="" DOT_KEY_FILE="" DOT_BASE_DOMAIN=""
LOG_LEVEL="info"

cleanup() { rm -rf "$STAGE_DIR"; }
trap cleanup EXIT

# ── Flag parsing ──────────────────────────────────────────────────────────────
VERBOSE=false
NONINTERACTIVE=false
ALLOW_MISSING=false
REBOOT_TIME=""
for arg in "$@"; do
    case "$arg" in
        --verbose|-v)         VERBOSE=true ;;
        --non-interactive|-n) NONINTERACTIVE=true ;;
        --allow-missing)      ALLOW_MISSING=true ;;
        --reboot-time=*)      REBOOT_TIME="${arg#--reboot-time=}" ;;
    esac
done
if [ -n "$REBOOT_TIME" ] && ! [[ "$REBOOT_TIME" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]]; then
    echo "ERROR: --reboot-time takes HH:MM (UTC), e.g. --reboot-time=09:00" >&2
    exit 2
fi

# ── Basic helpers ─────────────────────────────────────────────────────────────
log()         { echo "$@"; }
log_verbose() { [ "$VERBOSE" = true ] && echo "  $*" || true; }
die()         { echo ""; echo "ERROR: $*" >&2; exit 1; }
print_section() { echo ""; echo "── $* ─────────────────────────────────"; }

# ── Interactive prompt helpers ─────────────────────────────────────────────────

# prompt "Label" "default" VARNAME
prompt() {
    local label="$1" default="$2" varname="$3"
    local value
    if [ -n "$default" ]; then
        read -r -p "  ${label} [${default}]: " value || true
        value="${value:-$default}"
    else
        read -r -p "  ${label}: " value || true
    fi
    printf -v "$varname" '%s' "$value"
}

# prompt_required "Label" VARNAME  — loops until non-empty
prompt_required() {
    local label="$1" varname="$2"
    local value=""
    while [ -z "$value" ]; do
        read -r -p "  ${label}: " value || true
        [ -z "$value" ] && echo "  (required)"
    done
    printf -v "$varname" '%s' "$value"
}

# prompt_secret "Label" VARNAME  — no echo, loops until non-empty
prompt_secret() {
    local label="$1" varname="$2"
    local value=""
    while [ -z "$value" ]; do
        read -r -s -p "  ${label}: " value || true
        echo ""
        [ -z "$value" ] && echo "  (required)"
    done
    printf -v "$varname" '%s' "$value"
}

# prompt_yn "Label" "y|n" VARNAME  — sets VARNAME to "true" or "false"
prompt_yn() {
    local label="$1" default="$2" varname="$3"
    local prompt_str value
    if [ "$default" = "y" ]; then
        prompt_str="  ${label} [Y/n]: "
    else
        prompt_str="  ${label} [y/N]: "
    fi
    read -r -p "$prompt_str" value || true
    value="${value:-$default}"
    case "$(echo "$value" | tr '[:upper:]' '[:lower:]')" in
        y|yes) printf -v "$varname" 'true' ;;
        *)     printf -v "$varname" 'false' ;;
    esac
}

generate_api_key() {
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -hex 32
    else
        tr -dc 'a-f0-9' < /dev/urandom | head -c 64
    fi
}

# ── Preflight ─────────────────────────────────────────────────────────────────
[ "$(id -u)" -eq 0 ] || die "This installer must be run as root."
command -v systemctl >/dev/null 2>&1 || die "systemctl not found — is this a systemd system?"
command -v base64    >/dev/null 2>&1 || die "base64 not found."

# ── Detect mode ───────────────────────────────────────────────────────────────
detect_mode() {
    if [ -f "$BINARY_PATH" ]; then
        echo "upgrade"
    else
        echo "install"
    fi
}

# ── Extract payload ───────────────────────────────────────────────────────────
extract_payload() {
    log_verbose "Extracting payload..."
    local payload_line
    payload_line=$(awk '/^__PAYLOAD__$/{print NR+1; exit}' "$0")
    [ -n "$payload_line" ] || die "Payload marker not found — the installer file may be corrupt."

    # Write to a temp file so we can inspect paths before extracting
    local tarball="${STAGE_DIR}/payload.tar.gz"
    tail -n +"$payload_line" "$0" | base64 -d > "$tarball"

    # Reject path traversal sequences before extracting as root
    if tar tzf "$tarball" 2>/dev/null | grep -q '\.\.'; then
        die "Payload contains path traversal sequences — installer may be corrupt or tampered with."
    fi

    tar xzf "$tarball" --no-overwrite-dir -C "$STAGE_DIR"
    rm -f "$tarball"
    log_verbose "Payload extracted to $STAGE_DIR."
}

# ── Env file helpers ─────────────────────────────────────────────────────────

# quote_env VALUE — wraps a value in double quotes for systemd EnvironmentFile
# format, escaping embedded backslashes and double quotes.
quote_env() {
    local val="$1"
    val="${val//\\/\\\\}"
    val="${val//\"/\\\"}"
    printf '"%s"' "$val"
}

# ── Env file writer ───────────────────────────────────────────────────────────
write_env_file() {
    cat > "$ENV_FILE" <<ENV_EOF
# ScrollDaddy DNS Server — Environment Configuration
# Written by installer v${INSTALLER_VERSION} on $(date -u '+%Y-%m-%d %H:%M UTC')

# ── Sites ─────────────────────────────────────────────────────────────────────
# One https://base|public_key|secret_key entry per Joinery site, comma-separated,
# from each site's dns_filtering settings, "DNS server access" panel.
SCD_JOINERY_SITES=$(quote_env "${JOINERY_SITES}")

# ── Server Ports ──────────────────────────────────────────────────────────────
# DoH: Caddy proxies HTTPS 443 → this port
SCD_DOH_PORT=8053
SCD_DOT_PORT=853

# ── DNS-over-TLS (leave blank to disable) ─────────────────────────────────────
SCD_DOT_CERT_FILE=$(quote_env "${DOT_CERT_FILE}")
SCD_DOT_KEY_FILE=$(quote_env "${DOT_KEY_FILE}")
SCD_DOT_BASE_DOMAIN=$(quote_env "${DOT_BASE_DOMAIN}")

# ── Upstream DNS ──────────────────────────────────────────────────────────────
SCD_UPSTREAM_PRIMARY=1.1.1.1:53
SCD_UPSTREAM_SECONDARY=8.8.8.8:53

# ── Refresh ───────────────────────────────────────────────────────────────────
SCD_RELOAD_INTERVAL=60
SCD_BLOCKLIST_REFRESH_HOURS=24

# ── API Key ───────────────────────────────────────────────────────────────────
# Protects /reload, /cache/flush, /device/{uid}/log endpoints
SCD_API_KEY=$(quote_env "${API_KEY}")

# ── Logging ───────────────────────────────────────────────────────────────────
SCD_LOG_LEVEL=$(quote_env "${LOG_LEVEL}")
SCD_LOG_FILE=/var/log/scrolldaddy/dns.log
ENV_EOF
    chown root:"$SERVICE_USER" "$ENV_FILE"
    chmod 640 "$ENV_FILE"
}

# ── Prime ─────────────────────────────────────────────────────────────────────
# prime_cache BINARY — fill /var/lib/scrolldaddy/cache with every site's
# snapshot and every blocklist, as the service user, before BINARY goes into
# service. systemd-run reads the env file exactly as the service unit does
# (the file holds the site keys, so the shell never sources or prints it) and
# creates /var/lib/scrolldaddy for the service user. Returns non-zero when a
# site refuses or does not answer, or a blocklist has never downloaded (unless
# --allow-missing); the binary prints why.
prime_cache() {
    local binary="$1"
    local args=(--prime)
    [ "$ALLOW_MISSING" = true ] && args+=(--allow-missing)
    if ! grep -qE '^SCD_JOINERY_SITES="?[^" ]' "$ENV_FILE" 2>/dev/null; then
        log "  ${ENV_FILE} has no SCD_JOINERY_SITES entry. Add this server's entry from each"
        log "  site's dns_filtering settings, \"DNS server access\" panel, then run the installer again."
        return 1
    fi
    log "Priming the cache (every site's snapshot and every blocklist; the lists take a few minutes)..."
    systemd-run --quiet --wait --pipe --collect \
        -p User="$SERVICE_USER" -p Group="$SERVICE_USER" \
        -p EnvironmentFile="$ENV_FILE" \
        -p StateDirectory=scrolldaddy -p StateDirectoryMode=0750 \
        "$binary" "${args[@]}"
}

# ── Caddy ─────────────────────────────────────────────────────────────────────
# Both DNS servers answer the DoH name, so an HTTP or TLS-ALPN challenge reaches
# whichever server the validator's lookup picked, and issuance on a new box is
# luck. The certificate is issued by a DNS challenge through Cloudflare instead,
# which needs a Caddy built with caddy-dns/cloudflare: this installer carries
# one (the build pins Caddy, the module and every dependency). The Caddy
# package still provides the service unit, the caddy user and /etc/caddy; its
# binary is diverted (dpkg-divert), so an apt upgrade of caddy cannot put the
# stock one back.
CADDY_BIN="/usr/bin/caddy"
CADDY_TOKEN_DROPIN_DIR="/etc/systemd/system/caddy.service.d"
CADDY_TOKEN_DROPIN="${CADDY_TOKEN_DROPIN_DIR}/cloudflare.conf"

caddy_has_cloudflare() {
    command -v caddy >/dev/null 2>&1 \
        && caddy list-modules 2>/dev/null | grep -qx 'dns.providers.cloudflare'
}

install_caddy() {
    if caddy_has_cloudflare; then
        log_verbose "Caddy with the Cloudflare DNS module is already installed ($(caddy version 2>/dev/null | cut -d' ' -f1))."
        return 0
    fi

    if ! command -v caddy >/dev/null 2>&1; then
        log "Installing Caddy..."
        if ! command -v apt-get >/dev/null 2>&1; then
            die "apt-get not found. Install Caddy's service unit by hand (https://caddyserver.com/docs/install), then run the installer again."
        fi

        apt-get install -y -q debian-keyring debian-archive-keyring apt-transport-https curl 2>/dev/null || true

        local keyring="/usr/share/keyrings/caddy-stable-archive-keyring.gpg"
        curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' \
            | gpg --dearmor -o "$keyring"

        # Verify fingerprint before trusting the key
        local expected_fp="65760C51EDEA2017CEA2CA15155B6D79CA56EA34"
        local got_fp
        got_fp="$(gpg --no-default-keyring --keyring "$keyring" --fingerprint 2>/dev/null \
            | grep -oE '([0-9A-F]{4} ){9}[0-9A-F]{4}' | head -1 | tr -d ' ')"
        if [ "$got_fp" != "$expected_fp" ]; then
            rm -f "$keyring"
            die "Caddy GPG key fingerprint mismatch (got ${got_fp:-none}, expected ${expected_fp}). Aborting."
        fi

        curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' \
            | tee /etc/apt/sources.list.d/caddy-stable.list > /dev/null
        apt-get update -q
        apt-get install -y -q caddy
        systemctl enable caddy >/dev/null
    fi

    if [ "$(command -v caddy)" != "$CADDY_BIN" ]; then
        die "Caddy is installed at $(command -v caddy), not ${CADDY_BIN}. Replace it with a build carrying dns.providers.cloudflare, or remove it and run the installer again."
    fi

    log "Putting in Caddy with the Cloudflare DNS module..."
    if ! dpkg-divert --list "$CADDY_BIN" 2>/dev/null | grep -q "${CADDY_BIN}.default"; then
        dpkg-divert --local --divert "${CADDY_BIN}.default" --rename --add "$CADDY_BIN" >/dev/null
    fi
    install -m 755 -o root -g root "${STAGE_DIR}/caddy" "$CADDY_BIN"
    caddy_has_cloudflare || die "The installed Caddy does not list dns.providers.cloudflare."
    log "  Caddy $(caddy version 2>/dev/null | cut -d' ' -f1) installed, with dns.providers.cloudflare."
}

# write_caddy_token — the Cloudflare API token Caddy's DNS challenge uses, as
# the caddy.service environment, in a drop-in only root can read. The shell
# never prints it and no command line carries it.
write_caddy_token() {
    mkdir -p "$CADDY_TOKEN_DROPIN_DIR"
    install -m 600 -o root -g root /dev/null "$CADDY_TOKEN_DROPIN"
    printf '[Service]\nEnvironment=%s\n' "$(quote_env "CF_API_TOKEN=${CF_TOKEN}")" > "$CADDY_TOKEN_DROPIN"
    systemctl daemon-reload
    log_verbose "Wrote the Cloudflare token to ${CADDY_TOKEN_DROPIN} (root only)."
}

configure_caddy() {
    local domain="$1"
    local caddyfile="/etc/caddy/Caddyfile"
    local marker="# scrolldaddy-dns — managed by installer"

    # Validate domain to prevent Caddyfile injection
    if ! printf '%s' "$domain" | grep -qE '^[a-zA-Z0-9][a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'; then
        die "Invalid domain '${domain}' — expected format: dns.example.com"
    fi

    write_caddy_token

    # Idempotent: already configured
    if grep -q "$marker" "$caddyfile" 2>/dev/null; then
        log_verbose "Caddy already configured for scrolldaddy-dns."
        if ! grep -q 'dns cloudflare' "$caddyfile" 2>/dev/null; then
            log "  WARN: ${caddyfile} has the scrolldaddy-dns block without the Cloudflare DNS challenge."
            log "        Add inside it:  tls { dns cloudflare {env.CF_API_TOKEN} }"
        fi
        systemctl restart caddy
        return 0
    fi

    # Back up existing Caddyfile
    [ -f "$caddyfile" ] && cp "$caddyfile" "${caddyfile}.bak"

    local our_block
    our_block="${marker}
${domain} {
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
}"

    # Replace the default placeholder Caddyfile (contains ':80'); otherwise append
    if grep -q '^:80' "$caddyfile" 2>/dev/null; then
        echo "$our_block" > "$caddyfile"
        log_verbose "Replaced default Caddyfile."
    else
        { echo ""; echo "$our_block"; } >> "$caddyfile"
        log_verbose "Appended to existing Caddyfile."
    fi

    # A restart, not a reload: the token is the service's environment.
    systemctl restart caddy
    if ! systemctl is-active --quiet caddy; then
        die "Caddy did not start. Check: journalctl -u caddy --no-pager -n 30"
    fi
    log "  Caddy configured for ${domain} (certificate by DNS challenge through Cloudflare)."
    log "  Ensure ${domain} has an A record pointing to this server's IP."
}

# ── Firewall ──────────────────────────────────────────────────────────────────
configure_firewall() {
    if ! command -v ufw >/dev/null 2>&1; then
        log_verbose "ufw not found — skipping firewall setup."
        return 0
    fi

    local ufw_status
    ufw_status="$(ufw status 2>/dev/null | head -1 || echo "")"

    if echo "$ufw_status" | grep -q "inactive"; then
        log "Enabling ufw firewall..."
        # Ensure SSH stays open before enabling
        ufw allow ssh >/dev/null
        align_firewall
        ufw --force enable >/dev/null
        log "  Firewall enabled. 8053 blocked externally."
    else
        align_firewall
    fi
}

# The ports this server serves, and no other: 80 (Caddy's redirect) and 443
# (DoH, through Caddy) always; 853 only while DNS-over-TLS is configured,
# since nothing listens there otherwise. Run on every install and upgrade.
align_firewall() {
    command -v ufw >/dev/null 2>&1 || return 0
    ufw allow 80/tcp comment 'Caddy (redirect to HTTPS)' >/dev/null
    ufw allow 443/tcp comment 'scrolldaddy-dns DoH (via Caddy)' >/dev/null
    local dot=""
    [ -f "$ENV_FILE" ] && dot="$(sed -n 's/^SCD_DOT_CERT_FILE=["]\{0,1\}\([^"]*\)["]\{0,1\}$/\1/p' "$ENV_FILE" | head -n 1)"
    [ -z "$dot" ] && [ -n "$DOT_CERT_FILE" ] && dot="$DOT_CERT_FILE"
    if [ -n "$dot" ]; then
        ufw allow 853/tcp comment 'scrolldaddy-dns DoT' >/dev/null
        log "  Firewall: 80, 443 and 853 (DNS-over-TLS) open. 8053 blocked externally."
    else
        ufw delete allow 853/tcp >/dev/null 2>&1 || true
        log "  Firewall: 80 and 443 open; 853 closed (DNS-over-TLS is not configured). 8053 blocked externally."
    fi
}

# ── Automatic reboot ──────────────────────────────────────────────────────────
# Ubuntu's automatic updates install kernel and C library fixes that only run
# after a reboot, and nobody reboots a DNS server by hand. The reboot happens
# at this server's own hour, so the two servers never reboot together and the
# other keeps answering.
REBOOT_TIME_FILE="${ENV_DIR}/reboot_time"
REBOOT_CONF="/etc/apt/apt.conf.d/52scrolldaddy-reboot"
configure_reboot() {
    if [ -z "$REBOOT_TIME" ] && [ -f "$REBOOT_TIME_FILE" ]; then
        REBOOT_TIME="$(head -n 1 "$REBOOT_TIME_FILE")"
    fi
    if ! [[ "$REBOOT_TIME" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]]; then
        log "  NOTE: no automatic reboot hour is set. Run again with --reboot-time=HH:MM (UTC):"
        log "        09:00 on the primary, 10:00 on the secondary."
        return 0
    fi
    mkdir -p "$ENV_DIR"
    printf '%s\n' "$REBOOT_TIME" > "$REBOOT_TIME_FILE"
    cat > "${REBOOT_CONF}.new" <<REBOOT
// Written by the scrolldaddy-dns installer: reboot when an update needs it,
// at this server's own hour (UTC), never both servers together.
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-WithUsers "true";
Unattended-Upgrade::Automatic-Reboot-Time "${REBOOT_TIME}";
REBOOT
    chmod 644 "${REBOOT_CONF}.new" && mv -f "${REBOOT_CONF}.new" "$REBOOT_CONF"
    log "  Automatic reboot when an update needs it: ${REBOOT_TIME} UTC."
}

# ── The Joinery agent, unjoined ───────────────────────────────────────────────
# Installed from the copy built into this installer, never downloaded. Only on
# Ubuntu 26.04: the package fixes the agent's bundle takes are built for it.
# A failure is reported and changes nothing about the DNS service.
install_joinery_agent() {
    local dist="${STAGE_DIR}/joinery-agent/agent_dist" codename=""
    [ -f "$dist/manifest.json" ] || { log "  NOTE: this installer carries no Joinery agent."; return 0; }
    codename="$(. /etc/os-release 2>/dev/null; echo "${VERSION_CODENAME:-}")"
    if [ "$codename" != "resolute" ]; then
        log "  NOTE: the Joinery agent is installed on Ubuntu 26.04 only; this server runs ${codename:-an unknown release}."
        return 0
    fi
    log "Installing the Joinery agent (unjoined) and its support bundle..."
    if ! bash "${STAGE_DIR}/joinery-agent/install_agent.sh" --siteless --dist-dir="$dist"; then
        log "  WARN: the Joinery agent did not install (above). The DNS service is unchanged."
        return 0
    fi
    if joinery-agent bundle install "$dist/support_bundle.tar.gz" --statement="$dist/RELEASE_STATEMENT" \
            && systemctl is-active --quiet joinery-host-converger.timer; then
        log "  Joinery agent $(joinery-agent --version 2>/dev/null | cut -d' ' -f2) and its support bundle installed;"
        log "  the host converger runs every minute and looks for security fixes every hour."
    else
        log "  WARN: the support bundle, or the converge that installs the host converger, did not complete (above)."
        log "        The DNS service is unchanged. Run the installer again to retry."
    fi
}

# ── Interactive setup ─────────────────────────────────────────────────────────
interactive_setup() {
    if [ ! -t 0 ]; then
        die "Interactive setup requires a TTY. Use --non-interactive for scripted installs."
    fi

    echo ""
    echo "╔═══════════════════════════════════════════╗"
    echo "║  ScrollDaddy DNS Setup                    ║"
    echo "╚═══════════════════════════════════════════╝"

    # ── Sites
    print_section "Sites"
    log "  On each Joinery site this server filters for, set this server's public IPv4"
    log "  address in the dns_filtering settings, then issue it a key under \"DNS server"
    log "  access\". Paste the line the panel shows; several sites are comma-separated."
    prompt_secret   "SCD_JOINERY_SITES"           JOINERY_SITES

    # ── DoH domain
    print_section "DNS-over-HTTPS"
    log "  Caddy gets the domain's certificate from Let's Encrypt by a DNS challenge"
    log "  through Cloudflare, so the domain's zone must be on Cloudflare."
    log "  Make sure an A record for this domain points to this server."
    prompt_required "Public domain (e.g. dns.example.com)" DOH_DOMAIN
    log "  A Cloudflare API token with Zone / DNS / Edit on that domain's zone"
    log "  (the \"Edit zone DNS\" template). It is kept in ${CADDY_TOKEN_DROPIN}, readable by root only."
    prompt_secret   "Cloudflare API token"        CF_TOKEN
    if ! printf '%s' "$CF_TOKEN" | grep -qE '^[A-Za-z0-9_-]{20,}$'; then
        die "That is not a Cloudflare API token (letters, digits, '-' and '_' only)."
    fi

    # ── API key
    print_section "API Key"
    log "  Protects /reload, /cache/flush, and device log endpoints."
    local generated_key
    generated_key="$(generate_api_key)"
    local api_key_input=""
    read -r -p "  API key [Enter to auto-generate]: " api_key_input || true
    if [ -z "$api_key_input" ]; then
        API_KEY="$generated_key"
        log "  API key auto-generated (saved to ${ENV_FILE})."
    else
        API_KEY="$api_key_input"
    fi

    # ── DoT (optional)
    print_section "DNS-over-TLS (optional)"
    log "  Requires a wildcard TLS certificate (e.g. *.dns.example.com)."
    local setup_dot="false"
    prompt_yn "Configure DoT?" "n" setup_dot
    if [ "$setup_dot" = "true" ]; then
        prompt_required "Certificate file path" DOT_CERT_FILE
        prompt_required "Key file path"         DOT_KEY_FILE
        prompt_required "Base domain"           DOT_BASE_DOMAIN
    fi

    # ── Log level
    print_section "Logging"
    prompt "Level (debug/info/warn/error)" "info" LOG_LEVEL

    # ── Write env file
    echo ""
    write_env_file
    log "Wrote ${ENV_FILE}"
}

# ── Install ───────────────────────────────────────────────────────────────────
do_install() {
    log ""
    log "Installing scrolldaddy-dns v${INSTALLER_VERSION}..."

    # Service user
    if ! id "$SERVICE_USER" >/dev/null 2>&1; then
        useradd --system --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
        log_verbose "Created system user '${SERVICE_USER}'."
    else
        log_verbose "User '${SERVICE_USER}' already exists."
    fi

    # Directories
    mkdir -p "$ENV_DIR" "$LOG_DIR" "$QUERY_LOG_DIR"
    chown -R "${SERVICE_USER}:${SERVICE_USER}" "$LOG_DIR"
    log_verbose "Created: ${ENV_DIR}, ${LOG_DIR}, ${QUERY_LOG_DIR}"

    # Binary
    install -m 755 -o root -g root "${STAGE_DIR}/scrolldaddy-dns" "$BINARY_PATH"
    log_verbose "Installed binary: ${BINARY_PATH}"

    # Service unit
    install -m 644 -o root -g root "${STAGE_DIR}/scrolldaddy-dns.service" "$SERVICE_FILE"
    systemctl daemon-reload
    systemctl enable "$SERVICE_NAME" >/dev/null
    log_verbose "Installed and enabled systemd service."

    # Example configs (always written)
    install -m 644 -o root -g root "${STAGE_DIR}/scrolldaddy.env.example" "$ENV_EXAMPLE"
    install -m 644 -o root -g root "${STAGE_DIR}/dns.json.example"        "$CONFIG_EXAMPLE"

    # Feature config from example if not present
    if [ ! -f "$CONFIG_FILE" ]; then
        install -m 644 -o root -g root "${STAGE_DIR}/dns.json.example" "$CONFIG_FILE"
        log_verbose "Created ${CONFIG_FILE} from example."
    fi

    if [ "$NONINTERACTIVE" = true ]; then
        # Non-interactive: write env from example, leave service stopped
        if [ ! -f "$ENV_FILE" ]; then
            install -m 640 -o root -g "$SERVICE_USER" "${STAGE_DIR}/scrolldaddy.env.example" "$ENV_FILE"
        fi
        configure_reboot
        install_joinery_agent
        echo ""
        echo "╔═══════════════════════════════════════════╗"
        echo "║  Installation complete (non-interactive)  ║"
        echo "╚═══════════════════════════════════════════╝"
        echo ""
        echo " Next steps:"
        echo "   1. Edit ${ENV_FILE}"
        echo "      Set SCD_JOINERY_SITES, SCD_API_KEY, etc."
        echo ""
        echo "   2. Prime the cache, then start the service:"
        echo "      systemd-run --quiet --wait --pipe --collect -p User=${SERVICE_USER} -p Group=${SERVICE_USER} \\"
        echo "        -p EnvironmentFile=${ENV_FILE} -p StateDirectory=scrolldaddy ${BINARY_PATH} --prime"
        echo "      systemctl start ${SERVICE_NAME}"
        echo ""
        echo "   3. Verify:"
        echo "      curl http://localhost:8053/health"
        echo ""
        return 0
    fi

    # Interactive: setup wizard → prime → Caddy → firewall → start
    interactive_setup
    if ! prime_cache "$BINARY_PATH"; then
        die "The cache could not be primed (see above). Nothing is running yet: fix ${ENV_FILE} and run the installer again."
    fi
    install_caddy
    configure_caddy "$DOH_DOMAIN"
    configure_firewall
    configure_reboot
    install_joinery_agent

    # Start the service
    echo ""
    log "Starting scrolldaddy-dns..."
    systemctl start "$SERVICE_NAME"

    # Wait for startup (the primed cache loads in a few seconds)
    local started=false
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
        sleep 1
        if systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then
            started=true
            break
        fi
    done

    echo ""
    if [ "$started" = true ]; then
        local health
        health="$(curl -sf http://localhost:8053/health 2>/dev/null || echo '(pending)')"
        echo "╔═══════════════════════════════════════════╗"
        echo "║  Installation complete!                   ║"
        echo "╚═══════════════════════════════════════════╝"
        echo ""
        echo " Health:  ${health}"
        echo ""
        echo " Useful commands:"
        echo "   tail -f ${LOG_DIR}/dns.log"
        echo "   curl http://localhost:8053/stats"
        echo "   curl http://localhost:8053/health"
        echo "   systemctl status ${SERVICE_NAME}"
        echo ""
        echo " API key: cat ${ENV_FILE} | grep SCD_API_KEY"
        echo ""
    else
        echo "WARN: Service did not start within 15 seconds."
        echo "Check logs: journalctl -u ${SERVICE_NAME} --no-pager -n 30"
        echo ""
        echo "Common causes:"
        echo "  - SCD_JOINERY_SITES missing or malformed in ${ENV_FILE}"
        echo "  - fail_mode=closed in ${CONFIG_FILE} and no site reachable yet"
        echo ""
    fi
}

# ── Upgrade ───────────────────────────────────────────────────────────────────
do_upgrade() {
    log ""
    log "Upgrading scrolldaddy-dns to v${INSTALLER_VERSION}..."

    # Caddy is left alone on an upgrade: a server that is serving has a Caddy
    # that works. Say so when it could not renew by DNS challenge.
    if command -v caddy >/dev/null 2>&1 && ! caddy_has_cloudflare; then
        log "  NOTE: this server's Caddy has no dns.providers.cloudflare module, so it cannot"
        log "        renew the DoH certificate by DNS challenge. The upgrade does not change Caddy."
    fi

    # Prime with the new binary while the running version keeps serving. A
    # site that refuses the key stops the upgrade here, before anything changes.
    install -m 755 -o root -g root "${STAGE_DIR}/scrolldaddy-dns" "${BINARY_PATH}.new"
    if ! prime_cache "${BINARY_PATH}.new"; then
        rm -f "${BINARY_PATH}.new"
        die "Upgrade stopped: the cache could not be primed (see above). The running version is untouched."
    fi

    # Back up current binary for rollback
    cp "$BINARY_PATH" "${BINARY_PATH}.bak"
    log_verbose "Backed up existing binary to ${BINARY_PATH}.bak"

    # Update example configs (never touch live configs)
    install -m 644 -o root -g root "${STAGE_DIR}/scrolldaddy.env.example" "$ENV_EXAMPLE"
    install -m 644 -o root -g root "${STAGE_DIR}/dns.json.example"        "$CONFIG_EXAMPLE"
    log_verbose "Updated example configs."

    # Update service unit
    install -m 644 -o root -g root "${STAGE_DIR}/scrolldaddy-dns.service" "$SERVICE_FILE"
    systemctl daemon-reload
    log_verbose "Updated service unit."

    # Stop the service unconditionally — handles running, crash-looping, and
    # already-stopped states. 'reset-failed' clears any failed state so
    # is-enabled check works correctly and NRestarts resets to 0.
    systemctl stop "$SERVICE_NAME" 2>/dev/null || true
    systemctl reset-failed "$SERVICE_NAME" 2>/dev/null || true
    log_verbose "Stopped ${SERVICE_NAME}."

    mv -f "${BINARY_PATH}.new" "$BINARY_PATH"
    log_verbose "Installed new binary: $BINARY_PATH"

    # Only restart if the service is enabled (i.e. it was set up to run).
    # This preserves a deliberate "installed but stopped for maintenance" state.
    if systemctl is-enabled --quiet "$SERVICE_NAME" 2>/dev/null; then
        systemctl start "$SERVICE_NAME"

        # Wait for the service to stabilise. We check both that it is active
        # AND that NRestarts is 0 — a service can briefly appear "active"
        # between crash-loop restarts, giving a false positive if we only
        # checked is-active. reset-failed above ensures NRestarts starts at 0.
        local ok=false
        for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do
            sleep 1
            if systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then
                restarts="$(systemctl show "$SERVICE_NAME" --property=NRestarts --value 2>/dev/null || echo 1)"
                if [ "${restarts}" = "0" ]; then
                    ok=true
                    break
                fi
            fi
        done

        if [ "$ok" = true ]; then
            rm -f "${BINARY_PATH}.bak"
            log_verbose "Service started successfully."
        else
            log "Service failed to start — rolling back..."
            install -m 755 -o root -g root "${BINARY_PATH}.bak" "$BINARY_PATH"
            rm -f "${BINARY_PATH}.bak"
            systemctl start "$SERVICE_NAME" || true
            die "Upgrade failed. Check logs: journalctl -u ${SERVICE_NAME}"
        fi
    else
        rm -f "${BINARY_PATH}.bak"
        log "  Service is not enabled — binary replaced but not started."
        log "  Start when ready: systemctl enable --now ${SERVICE_NAME}"
    fi

    align_firewall
    configure_reboot
    install_joinery_agent

    log ""
    echo "╔═══════════════════════════════════════════╗"
    printf "║  Upgrade complete: v%-22s║\n" "${INSTALLER_VERSION}  "
    echo "╚═══════════════════════════════════════════╝"
    log ""
    log " Status: systemctl status ${SERVICE_NAME}"
    log " Health: curl http://localhost:8053/health"
    log " Stats:  curl http://localhost:8053/stats"
    log ""
}

# ── Main ──────────────────────────────────────────────────────────────────────
echo ""
echo "╔═══════════════════════════════════════════╗"
printf "║  ScrollDaddy DNS Installer v%-14s║\n" "${INSTALLER_VERSION}  "
echo "╚═══════════════════════════════════════════╝"

extract_payload

MODE="$(detect_mode)"
log_verbose "Mode: $MODE"

case "$MODE" in
    install) do_install ;;
    upgrade) do_upgrade ;;
    *) die "Unknown mode: $MODE" ;;
esac

exit 0
__PAYLOAD__
INSTALLER_BODY

# Append the base64-encoded payload (no trailing newline issues — base64 output ends with newline)
printf '%s\n' "$PAYLOAD_B64"

} > "$OUTPUT"

chmod +x "$OUTPUT"

INSTALLER_SIZE="$(du -sh "$OUTPUT" | cut -f1)"
echo "  Installer: $OUTPUT (${INSTALLER_SIZE})"
echo ""
echo "Deploy:"
echo "  scp scrolldaddy-dns/scrolldaddy-dns-installer.sh root@<SERVER_IP>:/tmp/"
echo "  ssh root@<SERVER_IP> bash /tmp/scrolldaddy-dns-installer.sh [--verbose]"
