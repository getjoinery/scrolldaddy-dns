// Package blocklist downloads and parses the domain lists a category blocks.
//
// The source list (category -> URLs, and the names never blocked) comes from
// each site's snapshot. Every URL is downloaded and parsed on its own, so a
// URL two categories share is fetched and held once.
//
// ParseLine is the site's DownloadBlocklists::parse_line(), line for line:
// both read the same lists, so they must agree on what a list says.
package blocklist

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// MinDomains is the smallest list worth keeping. A download that parses to
// fewer is treated as a failure, and the URL keeps its previous list: an
// error page or an emptied file must not unblock a category.
const MinDomains = 10

// ipOnly matches a line that is an address, not a name.
var ipOnly = regexp.MustCompile(`^[\d.:]+$`)

// whitespace splits a hosts-file line into its address and the rest.
var whitespace = regexp.MustCompile(`\s+`)

// ParseLine returns the lowercase domain a list line names, or "" when the
// line names none (blank, comment, address, one of skip).
func ParseLine(line string, skip map[string]bool) string {
	line = strings.TrimSpace(line)

	// Empty lines and comments.
	if line == "" || line[0] == '#' || line[0] == '!' {
		return ""
	}

	// A trailing inline comment.
	if pos := strings.Index(line, " #"); pos >= 0 {
		line = strings.TrimSpace(line[:pos])
	}

	// Hosts-file format: "0.0.0.0 domain" or "127.0.0.1 domain".
	if strings.ContainsAny(line, " \t") {
		parts := whitespace.Split(line, 2)
		if len(parts) > 1 {
			line = strings.TrimSpace(parts[1])
		} else {
			line = ""
		}
	}

	if line == "" {
		return ""
	}

	domain := strings.ToLower(line)

	// Must contain a dot.
	if !strings.Contains(domain, ".") {
		return ""
	}
	// No spaces.
	if strings.Contains(domain, " ") {
		return ""
	}
	// Not an address.
	if ipOnly.MatchString(domain) {
		return ""
	}
	if skip[domain] {
		return ""
	}
	return domain
}

// Parse reads a whole list, deduplicated.
func Parse(r io.Reader, skip map[string]bool) (map[string]bool, error) {
	set := make(map[string]bool)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		if d := ParseLine(sc.Text(), skip); d != "" {
			set[d] = true
		}
	}
	return set, sc.Err()
}

// SkipSet turns a skip list into a lookup set.
func SkipSet(names []string) map[string]bool {
	skip := make(map[string]bool, len(names))
	for _, n := range names {
		skip[strings.ToLower(strings.TrimSpace(n))] = true
	}
	return skip
}

// NewHTTPClient returns the client lists are fetched with: TLS verified,
// timeout per download, at most five redirects.
func NewHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("stopped after 5 redirects")
			}
			return nil
		},
	}
}

// Download fetches one list and parses it. It fails on a transport error, a
// status other than 2xx, or fewer than MinDomains domains.
func Download(ctx context.Context, client *http.Client, url, userAgent string, skip map[string]bool) (map[string]bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if userAgent != "" {
		req.Header.Set("User-Agent", userAgent)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	set, err := Parse(resp.Body, skip)
	if err != nil {
		return nil, fmt.Errorf("reading the list: %w", err)
	}
	if len(set) < MinDomains {
		return nil, fmt.Errorf("only %d domains, fewer than %d", len(set), MinDomains)
	}
	return set, nil
}
