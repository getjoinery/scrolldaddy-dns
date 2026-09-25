package config

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"

	"scrolldaddy-dns/internal/snapshot"
)

type Config struct {
	// Sites are the Joinery deployments this server filters for, from
	// SCD_JOINERY_SITES. Each is read over HTTPS with a key scoped to its
	// resolver_snapshot action.
	Sites []snapshot.Site

	DoHPort       int
	DoTPort       int
	DoTCertFile   string
	DoTKeyFile    string
	DoTBaseDomain string

	UpstreamPrimary   string
	UpstreamSecondary string

	// ReloadInterval is how often each site is asked for its snapshot, in
	// seconds. BlocklistRefreshHours is how old a blocklist may grow before it
	// is downloaded again.
	ReloadInterval        int
	BlocklistRefreshHours int

	// CacheDir holds the last good snapshot of each site and the last good
	// copy of each blocklist (see internal/store).
	CacheDir string

	DNSCacheSize int

	ConfigFile string

	LogLevel string
	LogFile  string

	APIKey  string
	PeerURL string
}

// FeatureConfig holds runtime-toggleable feature settings loaded from the
// JSON config file. All fields have sensible defaults.
type FeatureConfig struct {
	DNSCache DNSCacheConfig `json:"dns_cache"`
	QueryLog QueryLogConfig `json:"query_log"`
	FailMode string         `json:"fail_mode"` // "open" or "closed"
}

// FailOpen reports whether the service should answer unfiltered (passthrough)
// while it has nothing to filter with — no cached copy and no site reached
// yet — rather than refusing all queries.
func (fc *FeatureConfig) FailOpen() bool {
	return fc.FailMode != "closed"
}

// DNSCacheConfig controls the DNS response cache.
type DNSCacheConfig struct {
	Enabled bool `json:"enabled"`
	MaxSize int  `json:"max_size"`
}

// QueryLogConfig controls per-device query logging.
type QueryLogConfig struct {
	Enabled     bool   `json:"enabled"`
	Dir         string `json:"dir"`
	BufferSize  int    `json:"buffer_size"`
	MaxFileSize int64  `json:"max_file_size"`
}

// DefaultFeatureConfig returns a FeatureConfig with all defaults applied.
func DefaultFeatureConfig() *FeatureConfig {
	return &FeatureConfig{
		DNSCache: DNSCacheConfig{
			Enabled: true,
			MaxSize: 10000,
		},
		QueryLog: QueryLogConfig{
			Enabled:     true,
			Dir:         "/var/log/scrolldaddy/queries",
			BufferSize:  4096,
			MaxFileSize: 2097152, // 2MB
		},
		FailMode: "open",
	}
}

// LoadFeatureConfig reads the JSON config file and returns a FeatureConfig.
// If path is empty or the file doesn't exist, defaults are returned.
// Returns an error only if the file exists but contains invalid JSON.
func LoadFeatureConfig(path string) (*FeatureConfig, error) {
	fc := DefaultFeatureConfig()
	if path == "" {
		return fc, nil
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return fc, nil
		}
		return nil, fmt.Errorf("reading config file %s: %w", path, err)
	}

	if err := json.Unmarshal(data, fc); err != nil {
		return nil, fmt.Errorf("parsing config file %s: %w", path, err)
	}

	return fc, nil
}

// MergeEnvOverrides applies environment variable overrides to a FeatureConfig.
// Env vars take precedence over config file values.
func MergeEnvOverrides(fc *FeatureConfig) {
	if v := os.Getenv("SCD_DNS_CACHE_SIZE"); v != "" {
		if i, err := strconv.Atoi(v); err == nil {
			fc.DNSCache.MaxSize = i
			if i == 0 {
				fc.DNSCache.Enabled = false
			}
		}
	}
	if v := os.Getenv("SCD_QUERY_LOG_DIR"); v != "" {
		fc.QueryLog.Dir = v
	} else if os.Getenv("SCD_QUERY_LOG_DIR") == "" {
		// Check if explicitly set to empty to disable
		if _, set := os.LookupEnv("SCD_QUERY_LOG_DIR"); set {
			fc.QueryLog.Dir = ""
			fc.QueryLog.Enabled = false
		}
	}
	if v := os.Getenv("SCD_QUERY_LOG_BUFFER"); v != "" {
		if i, err := strconv.Atoi(v); err == nil {
			fc.QueryLog.BufferSize = i
		}
	}
	if v := os.Getenv("SCD_QUERY_LOG_MAX_SIZE"); v != "" {
		if i, err := strconv.ParseInt(v, 10, 64); err == nil {
			fc.QueryLog.MaxFileSize = i
		}
	}
}

func Load() (*Config, error) {
	sites, err := ParseSites(os.Getenv("SCD_JOINERY_SITES"))
	if err != nil {
		return nil, err
	}

	cfg := &Config{
		Sites:                 sites,
		DoHPort:               getEnvInt("SCD_DOH_PORT", 8053),
		DoTPort:               getEnvInt("SCD_DOT_PORT", 853),
		DoTCertFile:           getEnv("SCD_DOT_CERT_FILE", ""),
		DoTKeyFile:            getEnv("SCD_DOT_KEY_FILE", ""),
		DoTBaseDomain:         getEnv("SCD_DOT_BASE_DOMAIN", ""),
		UpstreamPrimary:       getEnv("SCD_UPSTREAM_PRIMARY", "1.1.1.1:53"),
		UpstreamSecondary:     getEnv("SCD_UPSTREAM_SECONDARY", "8.8.8.8:53"),
		ReloadInterval:        getEnvInt("SCD_RELOAD_INTERVAL", 60),
		BlocklistRefreshHours: getEnvInt("SCD_BLOCKLIST_REFRESH_HOURS", 24),
		CacheDir:              getEnv("SCD_CACHE_DIR", "/var/lib/scrolldaddy/cache"),
		DNSCacheSize:          getEnvInt("SCD_DNS_CACHE_SIZE", 10000),
		ConfigFile:            getEnv("SCD_CONFIG_FILE", "/etc/scrolldaddy/dns.json"),
		LogLevel:              getEnv("SCD_LOG_LEVEL", "info"),
		LogFile:               getEnv("SCD_LOG_FILE", "stdout"),
		APIKey:                getEnv("SCD_API_KEY", ""),
		PeerURL:               getEnv("SCD_PEER_URL", ""),
	}
	if cfg.ReloadInterval < 5 {
		return nil, fmt.Errorf("SCD_RELOAD_INTERVAL must be at least 5 seconds")
	}
	if cfg.BlocklistRefreshHours < 1 {
		return nil, fmt.Errorf("SCD_BLOCKLIST_REFRESH_HOURS must be at least 1")
	}

	return cfg, nil
}

// ParseSites reads SCD_JOINERY_SITES: comma-separated entries of
// "https://base|public_key|secret_key", one per Joinery deployment. The
// site's DNS server access panel prints each entry ready to paste. Errors
// name an entry by its position and host, never its keys.
func ParseSites(raw string) ([]snapshot.Site, error) {
	var sites []snapshot.Site
	seen := map[string]bool{}
	for i, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		parts := strings.Split(entry, "|")
		if len(parts) != 3 {
			return nil, fmt.Errorf("SCD_JOINERY_SITES entry %d is not base|public_key|secret_key", i+1)
		}
		site := snapshot.Site{
			Base:      strings.TrimRight(strings.TrimSpace(parts[0]), "/"),
			PublicKey: strings.TrimSpace(parts[1]),
			SecretKey: strings.TrimSpace(parts[2]),
		}
		u, err := url.Parse(site.Base)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" {
			return nil, fmt.Errorf("SCD_JOINERY_SITES entry %d: the base must be an https:// origin with no path", i+1)
		}
		if site.PublicKey == "" || site.SecretKey == "" {
			return nil, fmt.Errorf("SCD_JOINERY_SITES entry %d (%s) is missing its key", i+1, u.Host)
		}
		if seen[site.Base] {
			return nil, fmt.Errorf("SCD_JOINERY_SITES lists %s twice", u.Host)
		}
		seen[site.Base] = true
		sites = append(sites, site)
	}
	if len(sites) == 0 {
		return nil, fmt.Errorf("SCD_JOINERY_SITES is required: one base|public_key|secret_key entry per site, from each site's DNS server access panel")
	}
	return sites, nil
}

func getEnv(key, defaultVal string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return defaultVal
}

func getEnvInt(key string, defaultVal int) int {
	if v := os.Getenv(key); v != "" {
		if i, err := strconv.Atoi(v); err == nil {
			return i
		}
	}
	return defaultVal
}
