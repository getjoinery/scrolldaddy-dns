// Package snapshot fetches a Joinery site's resolver snapshot: every device,
// block and rule the site filters, and the blocklist sources, from the
// dns_filtering/resolver_snapshot API action.
//
// The action admits only a machine key scoped to it, which the site's
// "DNS server access" panel mints for each DNS server, restricted to that
// server's IPv4 address. So the client dials IPv4 only: over IPv6 the site
// would see another address and refuse the key.
package snapshot

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ActionPath is the snapshot action's path under a site's base URL.
const ActionPath = "/api/v1/action/dns_filtering/resolver_snapshot"

// maxAnswerBytes bounds one answer. A snapshot is devices, blocks and rules:
// kilobytes for a small site, megabytes for a very large one.
const maxAnswerBytes = 64 << 20

// Site is one Joinery deployment this server filters for.
type Site struct {
	Base      string // e.g. https://scrolldaddy.app (no trailing slash)
	PublicKey string
	SecretKey string
}

// Host is the site's host name, for logs and /health.
func (s Site) Host() string {
	if u, err := url.Parse(s.Base); err == nil && u.Host != "" {
		return u.Host
	}
	return s.Base
}

// Rule is one filter, service or domain rule of a block. Action 0 blocks,
// 1 allows.
type Rule struct {
	Key    string `json:"key"`
	Action int    `json:"action"`
}

// Device is an active device with a resolver UID. ID is local to its site.
type Device struct {
	ID         int64  `json:"id"`
	UID        string `json:"uid"`
	Timezone   string `json:"timezone"`
	LogQueries bool   `json:"log_queries"`
}

// Block is an active block. Start, End and Timezone are "" when unset; an
// empty Timezone means the device's.
type Block struct {
	ID       int64    `json:"id"`
	DeviceID int64    `json:"device_id"`
	Name     string   `json:"name"`
	AlwaysOn bool     `json:"always_on"`
	Start    string   `json:"start"`
	End      string   `json:"end"`
	Days     []string `json:"days"`
	Timezone string   `json:"timezone"`
	Filters  []Rule   `json:"filters"`
	Services []Rule   `json:"services"`
	Domains  []Rule   `json:"domains"`
}

// Sources is the blocklist source list: category key -> URLs, and the names
// never blocked (localhost and the like).
type Sources struct {
	Categories  map[string][]string `json:"categories"`
	SkipDomains []string            `json:"skip_domains"`
}

// Snapshot is one site's whole answer.
type Snapshot struct {
	Version          string   `json:"version"`
	GeneratedAt      string   `json:"generated_at"`
	Devices          []Device `json:"devices"`
	Blocks           []Block  `json:"blocks"`
	BlocklistSources Sources  `json:"blocklist_sources"`
}

// Result is a fetch's outcome. When Unchanged, Snapshot is nil and the
// caller's copy is current.
type Result struct {
	Snapshot  *Snapshot
	Unchanged bool
	Version   string
}

// Client fetches snapshots.
type Client struct {
	HTTP      *http.Client
	UserAgent string
}

// NewClient returns a client that dials IPv4 only, verifies TLS (against the
// system roots, or tlsConfig's when given) and gives up after timeout.
func NewClient(timeout time.Duration, tlsConfig *tls.Config, userAgent string) *Client {
	dialer := &net.Dialer{Timeout: timeout}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", addr)
		},
		TLSClientConfig:     tlsConfig,
		TLSHandshakeTimeout: timeout,
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        4,
		IdleConnTimeout:     90 * time.Second,
	}
	return &Client{
		HTTP: &http.Client{
			Transport: transport,
			Timeout:   timeout,
			// The action answers directly; a redirect means something in
			// front of the site answered instead.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		UserAgent: userAgent,
	}
}

// envelope is the Joinery API's answer shape.
type envelope struct {
	APIVersion string          `json:"api_version"`
	Data       json.RawMessage `json:"data"`
	Error      string          `json:"error"`
	ErrorType  string          `json:"errortype"`
}

// ErrNotAPI means the answer was not the Joinery API's JSON: a proxy's error
// page, a Cloudflare challenge, a captive portal. It is a failure whatever
// its HTTP status.
var ErrNotAPI = errors.New("the answer is not the Joinery API's JSON")

// Fetch asks one site for its snapshot, sending the version the caller holds.
func (c *Client) Fetch(ctx context.Context, site Site, ifVersion string) (*Result, error) {
	body, _ := json.Marshal(map[string]string{"if_version": ifVersion})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(site.Base, "/")+ActionPath, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	// Hyphen form: some web server stacks drop header names containing an
	// underscore, and the API accepts both spellings.
	req.Header.Set("Public-Key", site.PublicKey)
	req.Header.Set("Secret-Key", site.SecretKey)
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswerBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading the answer: %w", err)
	}
	if len(raw) > maxAnswerBytes {
		return nil, fmt.Errorf("the answer is larger than %d bytes", maxAnswerBytes)
	}

	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil || env.APIVersion == "" {
		return nil, fmt.Errorf("%w (HTTP %d, %s)", ErrNotAPI, resp.StatusCode, describe(raw))
	}
	if resp.StatusCode != http.StatusOK || env.Error != "" {
		return nil, fmt.Errorf("the site refused (HTTP %d %s): %s", resp.StatusCode, env.ErrorType, env.Error)
	}

	var probe struct {
		Version   string `json:"version"`
		Unchanged bool   `json:"unchanged"`
	}
	if err := json.Unmarshal(env.Data, &probe); err != nil || probe.Version == "" {
		return nil, fmt.Errorf("the answer carries no snapshot version")
	}
	if probe.Unchanged {
		return &Result{Unchanged: true, Version: probe.Version}, nil
	}

	var snap Snapshot
	if err := json.Unmarshal(env.Data, &snap); err != nil {
		return nil, fmt.Errorf("decoding the snapshot: %w", err)
	}
	return &Result{Snapshot: &snap, Version: snap.Version}, nil
}

// describe names what an unexpected answer looks like, without dumping it.
func describe(raw []byte) string {
	s := strings.TrimSpace(string(raw))
	if len(s) > 80 {
		s = s[:80] + "…"
	}
	if s == "" {
		return "empty body"
	}
	return fmt.Sprintf("%q", s)
}
