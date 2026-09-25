// Package store keeps the last good snapshot of each site and the last good
// copy of each blocklist on disk, so a restarted server filters from its
// first query even while every site is unreachable.
//
// Layout under the cache directory (default /var/lib/scrolldaddy/cache):
//
//	sites/<id>.json   one site's snapshot, as fetched
//	lists/<id>.list   one blocklist URL's parsed domains
//
// <id> is the first 16 hex digits of the sha256 of the site's base URL or
// the list's URL. Every file is written to a temporary name, synced, and
// renamed into place, so a crash leaves the old file or the new one, never
// half of either. A file that does not decode, or a list whose line count
// differs from the count in its header, reads as absent.
package store

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"scrolldaddy-dns/internal/snapshot"
)

// ErrAbsent means there is no usable copy: never written, or unreadable.
var ErrAbsent = errors.New("no usable cached copy")

const listMagic = "# scrolldaddy-dns list v1"

// Store is the cache directory.
type Store struct {
	Dir string
}

// New returns a store rooted at dir, creating its subdirectories.
func New(dir string) (*Store, error) {
	for _, sub := range []string{"sites", "lists"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o750); err != nil {
			return nil, err
		}
	}
	return &Store{Dir: dir}, nil
}

// ID is the file name stem for a site base URL or a list URL.
func ID(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:16]
}

type siteFile struct {
	Base      string             `json:"base"`
	FetchedAt time.Time          `json:"fetched_at"`
	Snapshot  *snapshot.Snapshot `json:"snapshot"`
}

// SaveSnapshot records a site's snapshot.
func (s *Store) SaveSnapshot(base string, snap *snapshot.Snapshot, fetched time.Time) error {
	data, err := json.Marshal(siteFile{Base: base, FetchedAt: fetched.UTC(), Snapshot: snap})
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(s.Dir, "sites", ID(base)+".json"), func(f *os.File) error {
		_, err := f.Write(data)
		return err
	})
}

// LoadSnapshot reads a site's last snapshot and when it was fetched.
func (s *Store) LoadSnapshot(base string) (*snapshot.Snapshot, time.Time, error) {
	data, err := os.ReadFile(filepath.Join(s.Dir, "sites", ID(base)+".json"))
	if err != nil {
		return nil, time.Time{}, ErrAbsent
	}
	var f siteFile
	if err := json.Unmarshal(data, &f); err != nil || f.Base != base || f.Snapshot == nil || f.Snapshot.Version == "" {
		return nil, time.Time{}, fmt.Errorf("%w: the cached snapshot for %s does not decode", ErrAbsent, base)
	}
	return f.Snapshot, f.FetchedAt, nil
}

// SaveList records one URL's parsed domains, sorted.
func (s *Store) SaveList(url string, domains map[string]bool, fetched time.Time) error {
	sorted := make([]string, 0, len(domains))
	for d := range domains {
		sorted = append(sorted, d)
	}
	sort.Strings(sorted)
	return writeAtomic(filepath.Join(s.Dir, "lists", ID(url)+".list"), func(f *os.File) error {
		w := bufio.NewWriterSize(f, 1<<20)
		fmt.Fprintf(w, "%s count=%d fetched=%s url=%s\n", listMagic, len(sorted), fetched.UTC().Format(time.RFC3339), url)
		for _, d := range sorted {
			w.WriteString(d)
			w.WriteByte('\n')
		}
		return w.Flush()
	})
}

// LoadList reads one URL's last list and when it was fetched.
func (s *Store) LoadList(url string) (map[string]bool, time.Time, error) {
	f, err := os.Open(filepath.Join(s.Dir, "lists", ID(url)+".list"))
	if err != nil {
		return nil, time.Time{}, ErrAbsent
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	if !sc.Scan() {
		return nil, time.Time{}, fmt.Errorf("%w: the cached list for %s is empty", ErrAbsent, url)
	}
	count, fetched, headerURL, ok := parseHeader(sc.Text())
	if !ok || headerURL != url {
		return nil, time.Time{}, fmt.Errorf("%w: the cached list for %s has no valid header", ErrAbsent, url)
	}
	set := make(map[string]bool, count)
	n := 0
	for sc.Scan() {
		if line := sc.Text(); line != "" {
			set[line] = true
			n++
		}
	}
	if err := sc.Err(); err != nil || n != count || len(set) != count {
		return nil, time.Time{}, fmt.Errorf("%w: the cached list for %s holds %d domains, its header says %d", ErrAbsent, url, n, count)
	}
	return set, fetched, nil
}

func parseHeader(line string) (count int, fetched time.Time, url string, ok bool) {
	if !strings.HasPrefix(line, listMagic+" ") {
		return 0, time.Time{}, "", false
	}
	fields := map[string]string{}
	for _, part := range strings.Fields(strings.TrimPrefix(line, listMagic+" ")) {
		if k, v, found := strings.Cut(part, "="); found {
			fields[k] = v
		}
	}
	c, err := strconv.Atoi(fields["count"])
	if err != nil || c < 0 {
		return 0, time.Time{}, "", false
	}
	t, err := time.Parse(time.RFC3339, fields["fetched"])
	if err != nil {
		return 0, time.Time{}, "", false
	}
	return c, t, fields["url"], fields["url"] != ""
}

// writeAtomic writes path through a temporary file in the same directory.
func writeAtomic(path string, write func(*os.File) error) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // a no-op once renamed

	if err := write(tmp); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o640); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}
