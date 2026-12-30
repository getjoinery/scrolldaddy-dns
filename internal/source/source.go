// Package source keeps the in-memory cache filled from the Joinery sites
// this server filters for: each site's snapshot (devices, blocks, rules and
// the blocklist sources), and the blocklists those sources name.
//
//   - Every interval, each site is asked for its snapshot with the version
//     already held; an unchanged site costs one small answer. A site that
//     fails keeps its last snapshot, and the others still update.
//   - Every blocklist URL is downloaded on its own, one at a time, when it is
//     missing or older than the refresh age, and swapped in alone. A URL that
//     fails, or parses to too few domains, keeps its previous list.
//   - Every good snapshot and list is written to disk (internal/store) and
//     read back at startup, so a restarted server filters from its first
//     query while the sites are unreachable.
package source

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"scrolldaddy-dns/internal/blocklist"
	"scrolldaddy-dns/internal/cache"
	"scrolldaddy-dns/internal/logger"
	"scrolldaddy-dns/internal/snapshot"
	"scrolldaddy-dns/internal/store"
)

// Options configures a Manager.
type Options struct {
	Sites      []snapshot.Site
	Client     *snapshot.Client
	ListClient *http.Client
	Store      *store.Store
	Cache      *cache.Cache
	Interval   time.Duration // snapshot poll interval
	Refresh    time.Duration // blocklist refresh age
	UserAgent  string
}

type siteState struct {
	site    snapshot.Site
	snap    *snapshot.Snapshot
	lastOK  time.Time
	lastErr string
}

type listState struct {
	loaded    bool      // a set is in the cache
	attempted bool      // downloaded (or tried) in this process
	fetched   time.Time // when the loaded set was downloaded
	lastErr   string
}

// Manager fills the cache and reports on its sources.
type Manager struct {
	opt Options

	mu        sync.Mutex
	sites     []*siteState
	lists     map[string]*listState
	skip      map[string]bool
	wakeLists chan struct{}
	ready     sync.Once
}

// New returns a manager for the given sites.
func New(opt Options) *Manager {
	m := &Manager{
		opt:       opt,
		lists:     map[string]*listState{},
		skip:      map[string]bool{},
		wakeLists: make(chan struct{}, 1),
	}
	for _, s := range opt.Sites {
		m.sites = append(m.sites, &siteState{site: s})
	}
	return m
}

// LoadDisk reads every site's cached snapshot and every cached list its
// sources name, and applies them. It reports how many sites had a snapshot.
func (m *Manager) LoadDisk() int {
	loaded := 0
	m.mu.Lock()
	for _, st := range m.sites {
		snap, _, err := m.opt.Store.LoadSnapshot(st.site.Base)
		if err != nil {
			if err != store.ErrAbsent {
				logger.Warn("%s: %v", st.site.Host(), err)
			}
			continue
		}
		st.snap = snap
		loaded++
	}
	urls := m.applyLocked()
	m.mu.Unlock()

	for _, u := range urls {
		set, fetched, err := m.opt.Store.LoadList(u)
		if err != nil {
			if err != store.ErrAbsent {
				logger.Warn("%v", err)
			}
			continue
		}
		m.opt.Cache.SetList(u, set)
		m.mu.Lock()
		ls := m.listLocked(u)
		ls.loaded, ls.fetched = true, fetched
		m.mu.Unlock()
	}

	// A cached snapshot was written by a run that went on to try every list
	// it names (a prime always does). So with every site on disk, a list with
	// no cached copy is one that has already failed: it must not hold a
	// restarted server in passthrough while it is tried again.
	if loaded == len(m.sites) {
		m.mu.Lock()
		for _, ls := range m.lists {
			if !ls.loaded {
				ls.attempted = true
			}
		}
		m.mu.Unlock()
	}
	return loaded
}

// applyLocked pushes the held snapshots into the cache and returns every
// blocklist URL their sources name. Callers hold m.mu.
func (m *Manager) applyLocked() []string {
	snaps := make([]*snapshot.Snapshot, 0, len(m.sites))
	categories := map[string][]string{}
	skip := map[string]bool{}
	for _, st := range m.sites {
		if st.snap == nil {
			continue
		}
		snaps = append(snaps, st.snap)
		for cat, urls := range st.snap.BlocklistSources.Categories {
			for _, u := range urls {
				if !contains(categories[cat], u) {
					categories[cat] = append(categories[cat], u)
				}
			}
		}
		for k := range blocklist.SkipSet(st.snap.BlocklistSources.SkipDomains) {
			skip[k] = true
		}
	}
	devices, blocks := m.opt.Cache.ApplySnapshots(snaps)
	m.opt.Cache.SetCategories(categories)
	m.skip = skip
	logger.Info("snapshot applied: %d devices, %d blocks, %d categories from %d site(s)", devices, blocks, len(categories), len(snaps))

	urls := []string{}
	for _, list := range categories {
		for _, u := range list {
			if !contains(urls, u) {
				urls = append(urls, u)
			}
		}
	}
	sort.Strings(urls)
	for u := range m.lists {
		if !contains(urls, u) {
			delete(m.lists, u)
		}
	}
	for _, u := range urls {
		m.listLocked(u)
	}
	return urls
}

func (m *Manager) listLocked(url string) *listState {
	ls, ok := m.lists[url]
	if !ok {
		ls = &listState{}
		m.lists[url] = ls
	}
	return ls
}

// Poll asks every site for its snapshot once. It returns an error naming
// each site that failed; the others are still applied.
func (m *Manager) Poll(ctx context.Context) error {
	m.mu.Lock()
	type job struct {
		st      *siteState
		version string
	}
	jobs := make([]job, 0, len(m.sites))
	for _, st := range m.sites {
		v := ""
		if st.snap != nil {
			v = st.snap.Version
		}
		jobs = append(jobs, job{st, v})
	}
	m.mu.Unlock()

	var failures []string
	changed := false
	for _, j := range jobs {
		res, err := m.opt.Client.Fetch(ctx, j.st.site, j.version)
		now := time.Now()
		m.mu.Lock()
		if err != nil {
			j.st.lastErr = err.Error()
			m.mu.Unlock()
			failures = append(failures, fmt.Sprintf("%s: %v", j.st.site.Host(), err))
			logger.Error("snapshot from %s failed: %v — keeping its last copy", j.st.site.Host(), err)
			continue
		}
		j.st.lastOK, j.st.lastErr = now, ""
		if !res.Unchanged {
			j.st.snap = res.Snapshot
			changed = true
		}
		m.mu.Unlock()
		if !res.Unchanged {
			if err := m.opt.Store.SaveSnapshot(j.st.site.Base, res.Snapshot, now); err != nil {
				logger.Warn("caching the snapshot from %s failed: %v", j.st.site.Host(), err)
			}
		}
	}

	if changed {
		m.mu.Lock()
		m.applyLocked()
		pending := false
		for _, ls := range m.lists {
			if !ls.loaded && !ls.attempted {
				pending = true
			}
		}
		m.mu.Unlock()
		if pending {
			select {
			case m.wakeLists <- struct{}{}:
			default:
			}
		}
	}

	if len(failures) > 0 {
		return fmt.Errorf("%s", strings.Join(failures, "; "))
	}
	return nil
}

// RefreshLists downloads every list that is missing or older than the
// refresh age, one URL at a time. A failure keeps the URL's previous list.
// It returns the URLs that still have no list at all.
func (m *Manager) RefreshLists(ctx context.Context) []string {
	m.mu.Lock()
	var due []string
	for u, ls := range m.lists {
		if !ls.loaded || time.Since(ls.fetched) >= m.opt.Refresh {
			due = append(due, u)
		}
	}
	skip := m.skip
	m.mu.Unlock()
	sort.Strings(due)

	for _, u := range due {
		if ctx.Err() != nil {
			break
		}
		set, err := blocklist.Download(ctx, m.opt.ListClient, u, m.opt.UserAgent, skip)
		now := time.Now()
		m.mu.Lock()
		ls, still := m.lists[u]
		if !still { // no source names it any more
			m.mu.Unlock()
			continue
		}
		ls.attempted = true
		if err != nil {
			ls.lastErr = err.Error()
			kept := "no previous list"
			if ls.loaded {
				kept = "keeping the previous list"
			}
			m.mu.Unlock()
			logger.Error("blocklist %s: %v — %s", u, err, kept)
			continue
		}
		ls.loaded, ls.fetched, ls.lastErr = true, now, ""
		m.mu.Unlock()

		m.opt.Cache.SetList(u, set)
		logger.Info("blocklist %s: %d domains", u, len(set))
		if err := m.opt.Store.SaveList(u, set, now); err != nil {
			logger.Warn("caching blocklist %s failed: %v", u, err)
		}
	}
	return m.Missing()
}

// Missing lists the blocklist URLs with no list loaded.
func (m *Manager) Missing() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for u, ls := range m.lists {
		if !ls.loaded {
			out = append(out, u)
		}
	}
	sort.Strings(out)
	return out
}

// Ready reports whether there is enough to filter with: a snapshot from
// every site, and every list either loaded or tried in this process. A URL
// that has never succeeded is left empty rather than holding every query in
// passthrough; Health names it.
func (m *Manager) Ready() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, st := range m.sites {
		if st.snap == nil {
			return false
		}
	}
	for _, ls := range m.lists {
		if !ls.loaded && !ls.attempted {
			return false
		}
	}
	return true
}

// SiteHealth is one site's line in /health. It names the host only.
type SiteHealth struct {
	Host   string `json:"host"`
	OK     bool   `json:"ok"`
	LastOK string `json:"last_ok"`
}

// Health is the sources' part of /health.
type Health struct {
	SourceOK          bool         `json:"source_ok"`
	Sources           []SiteHealth `json:"sources"`
	BlocklistsMissing []string     `json:"blocklists_missing"`
}

// Health reports each site as ok when it answered within three intervals.
func (m *Manager) Health() Health {
	m.mu.Lock()
	h := Health{SourceOK: true, Sources: []SiteHealth{}, BlocklistsMissing: []string{}}
	for _, st := range m.sites {
		ok := !st.lastOK.IsZero() && time.Since(st.lastOK) <= 3*m.opt.Interval
		last := ""
		if !st.lastOK.IsZero() {
			last = st.lastOK.UTC().Format(time.RFC3339)
		}
		h.Sources = append(h.Sources, SiteHealth{Host: st.site.Host(), OK: ok, LastOK: last})
		if !ok {
			h.SourceOK = false
		}
	}
	m.mu.Unlock()
	h.BlocklistsMissing = append(h.BlocklistsMissing, m.Missing()...)
	return h
}

// Logged names every device whose queries are logged, by resolver UID. ok is
// false unless each site answered its last poll: a site that did not may have
// devices this process does not know of, and theirs must not pass for deleted.
func (m *Manager) Logged() (uids map[string]bool, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	uids = map[string]bool{}
	for _, st := range m.sites {
		if st.snap == nil || st.lastOK.IsZero() || st.lastErr != "" {
			return nil, false
		}
		for _, d := range st.snap.Devices {
			if d.LogQueries {
				uids[d.UID] = true
			}
		}
	}
	return uids, len(m.sites) > 0
}

// Run keeps the cache fresh until ctx ends: it polls the sites every
// interval (and whenever trigger fires), and refreshes lists when a poll
// names new ones and hourly otherwise. onReady runs once, the first time
// Ready() holds, when it did not already hold at the start.
func (m *Manager) Run(ctx context.Context, trigger <-chan struct{}, onReady func()) {
	if m.Ready() {
		m.ready.Do(func() {})
	}
	check := func() {
		if m.Ready() {
			m.ready.Do(func() {
				if onReady != nil {
					onReady()
				}
			})
		}
	}

	go func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			m.RefreshLists(ctx)
			check()
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			case <-m.wakeLists:
			}
		}
	}()

	ticker := time.NewTicker(m.opt.Interval)
	defer ticker.Stop()
	for {
		m.Poll(ctx)
		check()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-trigger:
			logger.Info("on-demand snapshot fetch")
		}
	}
}

// Prime fills the disk cache and exits: every site's snapshot, and every
// list that is missing or old. It fails when a site does not answer, or when
// a list has never been downloaded, unless allowMissing. The installer runs
// it before a new version goes into service.
func (m *Manager) Prime(ctx context.Context, allowMissing bool) error {
	m.LoadDisk()
	if err := m.Poll(ctx); err != nil {
		return fmt.Errorf("a site did not answer: %w", err)
	}
	missing := m.RefreshLists(ctx)
	if len(missing) > 0 && !allowMissing {
		return fmt.Errorf("no list has ever been downloaded from: %s (run with --allow-missing to go ahead without them)", strings.Join(missing, ", "))
	}
	for _, u := range missing {
		logger.Warn("going ahead with no list from %s", u)
	}
	return nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
