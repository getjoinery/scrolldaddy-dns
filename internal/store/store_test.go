package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"scrolldaddy-dns/internal/snapshot"
)

func TestSnapshotRoundTrip(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	base := "https://site.example"
	snap := &snapshot.Snapshot{Version: "v9", Devices: []snapshot.Device{{ID: 1, UID: "u1", Timezone: "UTC"}}}
	when := time.Date(2026, 9, 25, 12, 0, 0, 0, time.UTC)
	if err := s.SaveSnapshot(base, snap, when); err != nil {
		t.Fatal(err)
	}
	got, fetched, err := s.LoadSnapshot(base)
	if err != nil || got.Version != "v9" || len(got.Devices) != 1 || !fetched.Equal(when) {
		t.Fatalf("round trip: %+v %v %v", got, fetched, err)
	}
	if _, _, err := s.LoadSnapshot("https://other.example"); err != ErrAbsent {
		t.Errorf("another site's snapshot is absent: %v", err)
	}
}

func TestListRoundTrip(t *testing.T) {
	s, _ := New(t.TempDir())
	url := "https://lists.example/a.txt"
	set := map[string]bool{"b.example": true, "a.example": true, "c.example": true}
	if err := s.SaveList(url, set, time.Now()); err != nil {
		t.Fatal(err)
	}
	got, _, err := s.LoadList(url)
	if err != nil || len(got) != 3 || !got["a.example"] || !got["c.example"] {
		t.Fatalf("round trip: %v %v", got, err)
	}
	if entries, _ := os.ReadDir(filepath.Join(s.Dir, "lists")); len(entries) != 1 {
		t.Errorf("no temporary file is left behind: %d entries", len(entries))
	}
}

func TestCorruptFilesReadAsAbsent(t *testing.T) {
	s, _ := New(t.TempDir())
	base, url := "https://site.example", "https://lists.example/a.txt"
	os.WriteFile(filepath.Join(s.Dir, "sites", ID(base)+".json"), []byte(`{"base":"https://site.example","snap`), 0o640)
	if _, _, err := s.LoadSnapshot(base); err == nil {
		t.Error("a truncated snapshot reads as absent")
	}

	s.SaveList(url, map[string]bool{"a.example": true, "b.example": true, "c.example": true}, time.Now())
	path := filepath.Join(s.Dir, "lists", ID(url)+".list")
	data, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	os.WriteFile(path, []byte(strings.Join(lines[:len(lines)-1], "\n")+"\n"), 0o640) // lose the last domain
	if _, _, err := s.LoadList(url); err == nil {
		t.Error("a list shorter than its header's count reads as absent")
	}

	os.WriteFile(path, []byte("a.example\nb.example\n"), 0o640)
	if _, _, err := s.LoadList(url); err == nil {
		t.Error("a list with no header reads as absent")
	}

	other := "https://lists.example/b.txt"
	s.SaveList(other, map[string]bool{"x.example": true}, time.Now())
	moved, _ := os.ReadFile(filepath.Join(s.Dir, "lists", ID(other)+".list"))
	os.WriteFile(path, moved, 0o640) // another URL's file under this URL's name
	if _, _, err := s.LoadList(url); err == nil {
		t.Error("a list recorded for another URL reads as absent")
	}
}
