package doh

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"scrolldaddy-dns/internal/querylog"
)

// What a server that logs nothing really answers is what its peer reads as
// "nothing to purge".
func TestAPeerThatLogsNothingSaysSo(t *testing.T) {
	const path = "/device/0123456789abcdef0123456789abcdef/log/purge"
	serve := func(h *Handler) *httptest.Server {
		mux := http.NewServeMux()
		h.RegisterRoutes(mux)
		return httptest.NewServer(mux)
	}
	peer := serve(New(nil, nil, nil, nil, nil, nil, "k", ""))
	defer peer.Close()
	ql := querylog.New(t.TempDir(), 10, 0)
	defer ql.Close()
	own := serve(New(nil, nil, nil, ql, nil, nil, "k", peer.URL))
	defer own.Close()
	req, _ := http.NewRequest(http.MethodPost, own.URL+path, nil)
	req.Header.Set("X-API-Key", "k")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("answered %d, want 200", resp.StatusCode)
	}
}

// "purged" is said only when both servers have removed the device's log: the
// member is told on the strength of it that their history is gone.
func TestPurgeAnswersForThePeerToo(t *testing.T) {
	const uid = "0123456789abcdef0123456789abcdef"
	const key = "k"
	cases := []struct {
		name string
		peer int // what the peer answers; 0: it cannot be reached
		body string
		code int
	}{
		{"the peer purged", 200, `{"status":"purged"}`, 200},
		{"the peer logs no queries", 404, "Query logging is not enabled\n", 200},
		{"the address is not the peer's", 404, "", 502},
		{"the peer knows no such path", 404, "404 page not found\n", 502},
		{"the peer failed", 500, "Failed to purge log\n", 502},
		{"the peer refused the key", 401, "Unauthorized\n", 502},
		{"the peer cannot be reached", 0, "", 502},
	}
	for _, c := range cases {
		dir := t.TempDir()
		for _, n := range []string{uid + ".log", uid + ".log.1"} {
			if err := os.WriteFile(filepath.Join(dir, n), []byte("x\n"), 0644); err != nil {
				t.Fatal(err)
			}
		}
		asked := ""
		peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			asked = r.Method + " " + r.URL.String() + " " + r.Header.Get("X-API-Key")
			w.WriteHeader(c.peer)
			io.WriteString(w, c.body)
		}))
		if c.peer == 0 {
			peer.Close()
		}
		ql := querylog.New(dir, 10, 0)
		h := New(nil, nil, nil, ql, nil, nil, key, peer.URL)
		mux := http.NewServeMux()
		h.RegisterRoutes(mux)
		post := func(path string) int {
			req := httptest.NewRequest(http.MethodPost, path, nil)
			req.Header.Set("X-API-Key", key)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			return rec.Code
		}
		if got := post("/device/" + uid + "/log/purge"); got != c.code {
			t.Errorf("%s: answered %d, want %d", c.name, got, c.code)
		}
		if want := "POST /device/" + uid + "/log/purge?peer=0 " + key; c.peer != 0 && asked != want {
			t.Errorf("%s: the peer was asked %q, want %q", c.name, asked, want)
		}
		if left, _ := os.ReadDir(dir); len(left) != 0 {
			t.Errorf("%s: this server's own part should be gone, %d file(s) left", c.name, len(left))
		}
		asked = ""
		if got := post("/device/" + uid + "/log/purge?peer=0"); got != 200 || asked != "" {
			t.Errorf("%s: a peer's own request answered %d and asked %q, want 200 and nobody", c.name, got, asked)
		}
		ql.Close()
		peer.Close()
	}
}
