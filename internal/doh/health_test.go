package doh

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"scrolldaddy-dns/internal/cache"
	"scrolldaddy-dns/internal/resolver"
	"scrolldaddy-dns/internal/source"
)

type fixedSources source.Health

func (f fixedSources) Health() source.Health { return source.Health(f) }

func healthOf(t *testing.T, passthrough bool, sh source.Health) (int, map[string]interface{}) {
	c := cache.New()
	res := resolver.New(c, nil, nil, "127.0.0.1:1", "127.0.0.1:1")
	res.SetPassthrough(passthrough)
	h := New(res, c, nil, nil, fixedSources(sh), make(chan struct{}, 1), "", "")
	rec := httptest.NewRecorder()
	h.health(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	var body map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	return rec.Code, body
}

func TestHealth(t *testing.T) {
	good := source.Health{SourceOK: true, Sources: []source.SiteHealth{{Host: "site.example", OK: true}}, BlocklistsMissing: []string{}}
	late := source.Health{SourceOK: false, Sources: []source.SiteHealth{{Host: "site.example", OK: false}}, BlocklistsMissing: []string{}}
	gap := source.Health{SourceOK: true, Sources: good.Sources, BlocklistsMissing: []string{"https://lists.example/dead"}}

	cases := []struct {
		name        string
		passthrough bool
		sh          source.Health
		code        int
		status      string
	}{
		{"every site answering, every list loaded", false, good, 200, "ok"},
		{"a site not answering, filtering from the cached copy", false, late, 200, "stale"},
		{"a list that has never loaded", false, gap, 200, "stale"},
		{"passthrough: nothing to filter with", true, late, 503, "degraded"},
	}
	for _, c := range cases {
		code, body := healthOf(t, c.passthrough, c.sh)
		if code != c.code || body["status"] != c.status {
			t.Errorf("%s: %d %v, want %d %s", c.name, code, body["status"], c.code, c.status)
		}
		if _, ok := body["db_connected"]; ok {
			t.Errorf("%s: db_connected is gone", c.name)
		}
		for _, k := range []string{"source_ok", "sources", "blocklists_missing", "last_reload", "uptime_seconds"} {
			if _, ok := body[k]; !ok {
				t.Errorf("%s: /health carries %s", c.name, k)
			}
		}
	}
}
