package snapshot

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// SampleData is a snapshot answer's data object, as the site's
// resolver_snapshot action writes it.
const SampleData = `{
	"version": "v1",
	"generated_at": "2026-09-25 12:00:00",
	"devices": [{"id": 7, "uid": "abc123", "timezone": "America/Chicago", "log_queries": true}],
	"blocks": [{"id": 3, "device_id": 7, "name": "Always", "always_on": true, "start": "", "end": "",
		"days": [], "timezone": "",
		"filters": [{"key": "ads", "action": 0}],
		"services": [{"key": "tiktok", "action": 0}],
		"domains": [{"key": "Example.COM", "action": 1}]}],
	"blocklist_sources": {"categories": {"ads": ["https://lists.example/ads.txt"]}, "skip_domains": ["localhost"]}
}`

func envelopeOf(data string) string {
	return `{"api_version":"1.0","success_message":"ok","data":` + data + `}`
}

// testServer answers like the site: the snapshot, or unchanged when the
// caller holds v1. It records the last request's headers.
func testServer(t *testing.T, answer func(w http.ResponseWriter, r *http.Request)) (*httptest.Server, *Client) {
	srv := httptest.NewTLSServer(http.HandlerFunc(answer))
	t.Cleanup(srv.Close)
	cfg := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	return srv, NewClient(5*time.Second, cfg, "test")
}

func siteFor(srv *httptest.Server) Site {
	return Site{Base: srv.URL, PublicKey: "public_x", SecretKey: "secret_y"}
}

func TestFetchDecodesTheSnapshot(t *testing.T) {
	var gotPublic, gotSecret, gotPath string
	var gotBody map[string]string
	srv, client := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		gotPublic, gotSecret, gotPath = r.Header.Get("Public-Key"), r.Header.Get("Secret-Key"), r.URL.Path
		body, _ := io.ReadAll(r.Body)
		json.Unmarshal(body, &gotBody)
		fmt.Fprint(w, envelopeOf(SampleData))
	})

	res, err := client.Fetch(context.Background(), siteFor(srv), "")
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != ActionPath || gotPublic != "public_x" || gotSecret != "secret_y" {
		t.Errorf("request: path %q, keys %q/%q", gotPath, gotPublic, gotSecret)
	}
	if _, ok := gotBody["if_version"]; !ok {
		t.Error("the request carries if_version")
	}
	s := res.Snapshot
	if res.Unchanged || s == nil || s.Version != "v1" || len(s.Devices) != 1 || len(s.Blocks) != 1 {
		t.Fatalf("decoded %+v", res)
	}
	if s.Devices[0].UID != "abc123" || !s.Devices[0].LogQueries || s.Blocks[0].Domains[0].Action != 1 {
		t.Errorf("decoded fields: %+v %+v", s.Devices[0], s.Blocks[0])
	}
	if got := s.BlocklistSources.Categories["ads"]; len(got) != 1 || got[0] != "https://lists.example/ads.txt" {
		t.Errorf("blocklist sources: %v", s.BlocklistSources)
	}
}

func TestFetchUnchanged(t *testing.T) {
	srv, client := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &body)
		if body["if_version"] == "v1" {
			fmt.Fprint(w, envelopeOf(`{"version":"v1","unchanged":true}`))
			return
		}
		fmt.Fprint(w, envelopeOf(SampleData))
	})
	res, err := client.Fetch(context.Background(), siteFor(srv), "v1")
	if err != nil || !res.Unchanged || res.Snapshot != nil || res.Version != "v1" {
		t.Fatalf("unchanged answer: %+v, %v", res, err)
	}
}

func TestFetchRefusesWhatIsNotTheAPI(t *testing.T) {
	cases := map[string]func(w http.ResponseWriter, r *http.Request){
		"a challenge page with 200": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<!DOCTYPE html><title>Just a moment...</title>")
		},
		"a challenge page with 403": func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, "<html>Attention Required</html>")
		},
		"JSON that is not the envelope": func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `{"hello":"world"}`)
		},
		"an empty body": func(w http.ResponseWriter, r *http.Request) {},
	}
	for name, answer := range cases {
		srv, client := testServer(t, answer)
		_, err := client.Fetch(context.Background(), siteFor(srv), "")
		if !errors.Is(err, ErrNotAPI) {
			t.Errorf("%s: err = %v, want ErrNotAPI", name, err)
		}
	}
}

func TestFetchReportsARefusal(t *testing.T) {
	srv, client := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"api_version":"1.0","errortype":"AuthenticationError","error":"Action requires a machine key scoped to it","data":{}}`)
	})
	_, err := client.Fetch(context.Background(), siteFor(srv), "")
	if err == nil || errors.Is(err, ErrNotAPI) || !strings.Contains(err.Error(), "scoped") {
		t.Errorf("a refusal names the site's reason: %v", err)
	}
	if strings.Contains(err.Error(), "secret_y") {
		t.Error("an error never carries the secret")
	}
}

func TestFetchDoesNotFollowRedirects(t *testing.T) {
	srv, client := testServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/login", http.StatusFound)
	})
	if _, err := client.Fetch(context.Background(), siteFor(srv), ""); err == nil {
		t.Error("a redirect is a failure")
	}
}

func TestFetchVerifiesTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, envelopeOf(SampleData))
	}))
	defer srv.Close()
	client := NewClient(5*time.Second, &tls.Config{}, "test") // system roots only
	if _, err := client.Fetch(context.Background(), siteFor(srv), ""); err == nil {
		t.Error("a certificate the system does not trust is refused")
	}
}

func TestClientDialsIPv4Only(t *testing.T) {
	// A server on the IPv6 loopback is unreachable to a tcp4 dialer.
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	ln, err := netListen6()
	if err != nil {
		t.Skip("no IPv6 loopback here")
	}
	srv.Listener = ln
	srv.StartTLS()
	defer srv.Close()
	cfg := srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	client := NewClient(2*time.Second, cfg, "test")
	if _, err := client.Fetch(context.Background(), siteFor(srv), ""); err == nil {
		t.Error("an IPv6-only site is not dialed")
	}
}
