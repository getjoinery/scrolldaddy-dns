package doh

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
	"scrolldaddy-dns/internal/cache"
	"scrolldaddy-dns/internal/dnscache"
	"scrolldaddy-dns/internal/logger"
	"scrolldaddy-dns/internal/machine"
	"scrolldaddy-dns/internal/querylog"
	"scrolldaddy-dns/internal/resolver"
	"scrolldaddy-dns/internal/source"
)

// SourceReporter reports on the sites and blocklists the cache is filled
// from (source.Manager).
type SourceReporter interface {
	Health() source.Health
}

// Handler holds all state needed by the DoH HTTP handlers.
type Handler struct {
	resolver      *resolver.Resolver
	cache         *cache.Cache
	dnsCache      *dnscache.Cache
	queryLog      *querylog.Logger
	sources       SourceReporter
	reloadTrigger chan struct{}
	apiKey        string
	peerURL       string // base URL of peer DNS server for log merging (blank = disabled)
}

// New creates a Handler. dc and ql may be nil if features are disabled.
// peerURL is the base URL of a peer DNS server for cross-instance log merging
// (e.g. "http://10.0.0.2:8053"). Leave blank to disable peer features.
func New(res *resolver.Resolver, c *cache.Cache, dc *dnscache.Cache, ql *querylog.Logger, sources SourceReporter, reloadTrigger chan struct{}, apiKey string, peerURL string) *Handler {
	return &Handler{
		resolver:      res,
		cache:         c,
		dnsCache:      dc,
		queryLog:      ql,
		sources:       sources,
		reloadTrigger: reloadTrigger,
		apiKey:        apiKey,
		peerURL:       strings.TrimRight(peerURL, "/"),
	}
}

// RegisterRoutes sets up all HTTP routes on the given mux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /resolve/{uid}", h.doHGet)
	mux.HandleFunc("POST /resolve/{uid}", h.doHPost)
	mux.HandleFunc("GET /health", h.health)
	mux.HandleFunc("GET /device/{uid}/seen", h.requireAPIKey(h.deviceSeen))
	mux.HandleFunc("GET /stats", localhostOnly(h.stats))
	mux.HandleFunc("POST /reload", h.requireAPIKey(h.reload))
	mux.HandleFunc("POST /cache/flush", h.requireAPIKey(h.cacheFlush))
	mux.HandleFunc("GET /device/{uid}/log", h.requireAPIKey(h.deviceLog))
	mux.HandleFunc("POST /device/{uid}/log/purge", h.requireAPIKey(h.deviceLogPurge))
	mux.HandleFunc("GET /test", h.requireAPIKey(h.test))
}

// doHGet handles GET /resolve/{uid}?dns=<base64url>
func (h *Handler) doHGet(w http.ResponseWriter, r *http.Request) {
	uid := r.PathValue("uid")
	if !querylog.IsUID(uid) {
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}

	encoded := r.URL.Query().Get("dns")
	if encoded == "" {
		http.Error(w, "Missing dns parameter", http.StatusBadRequest)
		return
	}

	data, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		http.Error(w, "Invalid dns parameter", http.StatusBadRequest)
		return
	}

	h.handleDNSQuery(w, uid, data)
}

// doHPost handles POST /resolve/{uid} with application/dns-message body
func (h *Handler) doHPost(w http.ResponseWriter, r *http.Request) {
	uid := r.PathValue("uid")
	if !querylog.IsUID(uid) {
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}

	if r.Header.Get("Content-Type") != "application/dns-message" {
		http.Error(w, "Unsupported Media Type", http.StatusUnsupportedMediaType)
		return
	}

	data, err := io.ReadAll(io.LimitReader(r.Body, 65535))
	if err != nil {
		http.Error(w, "Failed to read body", http.StatusBadRequest)
		return
	}

	h.handleDNSQuery(w, uid, data)
}

func (h *Handler) handleDNSQuery(w http.ResponseWriter, uid string, data []byte) {
	defer func() {
		if rec := recover(); rec != nil {
			logger.Error("panic in DNS query handler uid=%s: %v — forwarding upstream", uid, rec)
			// Best-effort upstream forward so the client gets a response
			var q dns.Msg
			if err := q.Unpack(data); err == nil {
				if result := h.resolver.ForwardDirect(&q); result != nil {
					if packed, err := result.Pack(); err == nil {
						w.Header().Set("Content-Type", "application/dns-message")
						w.Header().Set("Cache-Control", "no-cache, no-store")
						w.WriteHeader(http.StatusOK)
						w.Write(packed)
						return
					}
				}
			}
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		}
	}()

	var query dns.Msg
	if err := query.Unpack(data); err != nil {
		http.Error(w, "Invalid DNS message", http.StatusBadRequest)
		return
	}

	h.cache.RecordQuery(uid)
	result := h.resolver.Resolve(uid, &query)

	packed, err := result.DNSResponse.Pack()
	if err != nil {
		http.Error(w, "Failed to pack DNS response", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/dns-message")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.WriteHeader(http.StatusOK)
	w.Write(packed)

	if result.Result == resolver.ResultBlocked {
		logger.Debug("uid=%s q=%s BLOCKED cat=%s reason=%s", uid,
			queryDomain(&query), result.Category, result.Reason)
	}
}

// health returns service health status. Open to all (no localhost restriction).
// health reports whether this server is filtering, and from how fresh a
// copy. 200 "ok": every site answered within three poll intervals and every
// blocklist is loaded. 200 "stale": it filters from cached data because a
// site has not answered lately, or a blocklist has never loaded (named in
// blocklists_missing). 503 "degraded" only in passthrough, when it has
// nothing to filter with and answers unfiltered. The management node reads
// any status of 400 or above as the server being down, which is true only
// then.
func (h *Handler) health(w http.ResponseWriter, r *http.Request) {
	stats := h.cache.Stats()
	sh := source.Health{Sources: []source.SiteHealth{}, BlocklistsMissing: []string{}}
	if h.sources != nil {
		sh = h.sources.Health()
	}

	status := "ok"
	httpStatus := http.StatusOK
	switch {
	case h.resolver.InPassthrough():
		status = "degraded"
		httpStatus = http.StatusServiceUnavailable
	case !sh.SourceOK || len(sh.BlocklistsMissing) > 0:
		status = "stale"
	}

	lastReload := ""
	if !stats.LastSnapshot.IsZero() {
		lastReload = stats.LastSnapshot.UTC().Format(time.RFC3339)
	}
	payload := map[string]interface{}{
		"status":             status,
		"source_ok":          sh.SourceOK,
		"sources":            sh.Sources,
		"blocklists_missing": sh.BlocklistsMissing,
		"uptime_seconds":     stats.UptimeSeconds,
		"last_reload":        lastReload,
	}

	// Disk and memory for the box itself, so the management node can see them
	// without a shell on this machine. These servers carry no Joinery agent by
	// policy, so this process is the only thing here that can report them.
	// Keys are absent, never zero, when a reading could not be taken.
	for k, v := range machine.Facts("/") {
		payload[k] = v
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(httpStatus)
	json.NewEncoder(w).Encode(payload)
}

// stats returns cache statistics. Localhost only.
func (h *Handler) stats(w http.ResponseWriter, r *http.Request) {
	s := h.cache.Stats()
	out := map[string]interface{}{
		"devices":                 s.Devices,
		"blocklist_categories":    s.BlocklistCategories,
		"blocklist_urls":          s.BlocklistURLs,
		"blocklist_domains_total": s.BlocklistDomains,
		"last_snapshot":           s.LastSnapshot.UTC().Format(time.RFC3339),
		"last_blocklist_refresh":  s.LastBlocklistRefresh.UTC().Format(time.RFC3339),
		"uptime_seconds":          s.UptimeSeconds,
	}
	if h.dnsCache != nil {
		ds := h.dnsCache.Stats()
		out["dns_cache_size"] = ds.Size
		out["dns_cache_max_size"] = ds.MaxSize
		out["dns_cache_hits"] = ds.Hits
		out["dns_cache_misses"] = ds.Misses
		out["dns_cache_hit_rate"] = ds.HitRate
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

// cacheFlush flushes the DNS response cache. API-key protected.
func (h *Handler) cacheFlush(w http.ResponseWriter, r *http.Request) {
	if h.dnsCache != nil {
		h.dnsCache.Flush()
		logger.Info("DNS response cache flushed via API")
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "flushed"})
}

// deviceLog returns the last N lines of a device's query log. API-key protected.
// When a peer URL is configured and this is not already a peer request, fetches
// the peer's logs and merges them chronologically with the local logs.
func (h *Handler) deviceLog(w http.ResponseWriter, r *http.Request) {
	uid := r.PathValue("uid")
	if !querylog.IsUID(uid) {
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}
	if h.queryLog == nil {
		http.Error(w, notLogging, http.StatusNotFound)
		return
	}

	n := 100
	if v := r.URL.Query().Get("lines"); v != "" {
		if parsed, err := strconv.Atoi(v); err == nil && parsed > 0 {
			n = parsed
		}
	}

	lines, err := h.queryLog.ReadTail(uid, n)
	if err != nil {
		http.Error(w, "Failed to read log", http.StatusInternalServerError)
		return
	}

	// Merge with peer logs if configured and this isn't already a peer request
	isPeerReq := r.URL.Query().Get("peer") == "0"
	if h.peerURL != "" && !isPeerReq {
		peerLines := h.fetchPeerLog(uid, n)
		if len(peerLines) > 0 {
			lines = mergeLogLines(lines, peerLines, n)
		}
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	for _, line := range lines {
		fmt.Fprintln(w, line)
	}
}

// notLogging is the 404 body of a server that logs no queries. A peer is taken
// to have nothing to purge on these words only: a web server in front of it, or
// a wrong SCD_PEER_URL, answers 404 as well.
const notLogging = "Query logging is not enabled"

// deviceLogPurge removes a device's whole query log. API-key protected.
// When a peer URL is configured and this is not already a peer request, the
// peer removes its part too, and the answer is "purged" only once both have:
// the site tells the member their history is gone.
func (h *Handler) deviceLogPurge(w http.ResponseWriter, r *http.Request) {
	uid := r.PathValue("uid")
	if !querylog.IsUID(uid) {
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}
	if h.queryLog == nil {
		http.Error(w, notLogging, http.StatusNotFound)
		return
	}

	if err := h.queryLog.Purge(uid); err != nil {
		logger.Warn("query log purge failed for %s: %v", uid, err)
		http.Error(w, "Failed to purge log", http.StatusInternalServerError)
		return
	}

	// Forward purge to peer if configured and not a peer request
	isPeerReq := r.URL.Query().Get("peer") == "0"
	if h.peerURL != "" && !isPeerReq {
		if err := h.forwardPeerPurge(uid); err != nil {
			logger.Warn("query log purge for %s: the peer still has its part: %v", uid, err)
			http.Error(w, "The peer server did not purge its log", http.StatusBadGateway)
			return
		}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "purged"})
}

// reload asks every site for its snapshot now, instead of at the next poll.
// API-key protected.
func (h *Handler) reload(w http.ResponseWriter, r *http.Request) {
	select {
	case h.reloadTrigger <- struct{}{}:
	default:
		// Already pending, that's fine
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "reload_triggered"})
}

// test shows what would happen for a given uid+domain without making a real DNS query. Localhost only.
func (h *Handler) test(w http.ResponseWriter, r *http.Request) {
	uid := r.URL.Query().Get("uid")
	domain := r.URL.Query().Get("domain")

	if uid == "" || domain == "" {
		http.Error(w, "uid and domain parameters required", http.StatusBadRequest)
		return
	}

	// Build a minimal A query for the domain
	query := new(dns.Msg)
	query.SetQuestion(dns.Fqdn(strings.ToLower(domain)), dns.TypeA)

	result := h.resolver.Resolve(uid, query)

	resp := map[string]interface{}{
		"uid":                     uid,
		"domain":                  domain,
		"result":                  result.Result,
		"reason":                  result.Reason,
		"active_scheduled_blocks": result.ActiveScheduledBlocks,
	}
	if result.Category != "" {
		resp["category"] = result.Category
	}
	if result.MatchedRule != "" {
		resp["matched_rule"] = result.MatchedRule
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

// deviceSeen returns the last-seen time for a resolver UID.
func (h *Handler) deviceSeen(w http.ResponseWriter, r *http.Request) {
	uid := r.PathValue("uid")
	if !querylog.IsUID(uid) {
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")

	if t, ok := h.cache.GetLastSeen(uid); ok {
		json.NewEncoder(w).Encode(map[string]interface{}{
			"uid":       uid,
			"seen":      true,
			"last_seen": t.UTC().Format(time.RFC3339),
		})
	} else {
		json.NewEncoder(w).Encode(map[string]interface{}{
			"uid":       uid,
			"seen":      false,
			"last_seen": nil,
		})
	}
}

// requireAPIKey is middleware that checks for a valid API key if one is configured.
// The key may be passed as the X-API-Key header or the api_key query parameter.
// If no API key is configured on the server, all requests are allowed through.
func (h *Handler) requireAPIKey(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.apiKey != "" {
			key := r.Header.Get("X-API-Key")
			if key == "" {
				key = r.URL.Query().Get("api_key")
			}
			if key != h.apiKey {
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
				return
			}
		}
		next(w, r)
	}
}

// localhostOnly is middleware that restricts a handler to localhost connections.
func localhostOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil || (host != "127.0.0.1" && host != "::1") {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

// fetchPeerLog fetches query log lines from the peer server.
// Returns nil on any error (timeout, unreachable, etc).
func (h *Handler) fetchPeerLog(uid string, n int) []string {
	url := fmt.Sprintf("%s/device/%s/log?lines=%d&peer=0", h.peerURL, uid, n)
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		logger.Debug("peer log request build failed: %v", err)
		return nil
	}
	if h.apiKey != "" {
		req.Header.Set("X-API-Key", h.apiKey)
	}

	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		logger.Debug("peer log fetch failed for %s: %v", uid, err)
		return nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		logger.Debug("peer log fetch returned %d for %s", resp.StatusCode, uid)
		return nil
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // 1MB limit
	if err != nil {
		logger.Debug("peer log read failed for %s: %v", uid, err)
		return nil
	}

	raw := strings.TrimSpace(string(body))
	if raw == "" {
		return nil
	}
	return strings.Split(raw, "\n")
}

// forwardPeerPurge has the peer server remove its log of a device. A peer that
// answers that it logs no queries has nothing to remove.
func (h *Handler) forwardPeerPurge(uid string) error {
	url := fmt.Sprintf("%s/device/%s/log/purge?peer=0", h.peerURL, uid)
	req, err := http.NewRequest("POST", url, nil)
	if err != nil {
		return err
	}
	if h.apiKey != "" {
		req.Header.Set("X-API-Key", h.apiKey)
	}
	req.Header.Set("Content-Length", "0")

	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
	if resp.StatusCode == http.StatusNotFound && strings.TrimSpace(string(body)) == notLogging {
		return nil
	}
	return fmt.Errorf("it answered %d", resp.StatusCode)
}

// mergeLogLines merges two chronologically-ordered log line slices and returns
// the last n lines. Lines are sorted by the RFC3339 timestamp prefix (the text
// before the first tab character). Lines with unparseable timestamps sort last.
func mergeLogLines(local, peer []string, n int) []string {
	merged := make([]string, 0, len(local)+len(peer))
	i, j := 0, 0
	for i < len(local) && j < len(peer) {
		tl := logTimestamp(local[i])
		tp := logTimestamp(peer[j])
		if tl <= tp {
			merged = append(merged, local[i])
			i++
		} else {
			merged = append(merged, peer[j])
			j++
		}
	}
	merged = append(merged, local[i:]...)
	merged = append(merged, peer[j:]...)

	if len(merged) > n {
		merged = merged[len(merged)-n:]
	}
	return merged
}

// logTimestamp extracts the timestamp prefix from a tab-separated log line.
// Returns the raw string up to the first tab, or a high-sort value for
// lines without a tab (so they sort to the end).
func logTimestamp(line string) string {
	if idx := strings.IndexByte(line, '\t'); idx > 0 {
		return line[:idx]
	}
	return "\xff"
}

func queryDomain(query *dns.Msg) string {
	if len(query.Question) > 0 {
		return strings.TrimSuffix(query.Question[0].Name, ".")
	}
	return ""
}

// Server starts the DoH HTTP server and blocks until it returns.
func Server(port int, h *Handler) error {
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	addr := fmt.Sprintf(":%d", port)
	logger.Info("DoH server listening on %s", addr)
	return http.ListenAndServe(addr, mux)
}
