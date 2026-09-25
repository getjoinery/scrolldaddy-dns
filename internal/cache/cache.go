package cache

import (
	"strings"
	"sync"
	"time"

	"scrolldaddy-dns/internal/logger"
	"scrolldaddy-dns/internal/snapshot"
)

// ScheduledBlock holds the in-memory representation of a block (scheduled or always-on)
// and its rules. Always-on blocks (IsAlwaysOn=true) have no schedule and are treated
// as always-active by the resolver.
type ScheduledBlock struct {
	BlockID          int64
	Name             string
	IsAlwaysOn       bool
	ScheduleStart    string   // "HH:MM" (empty if IsAlwaysOn)
	ScheduleEnd      string   // "HH:MM" (empty if IsAlwaysOn)
	ScheduleDays     []string // ["mon","tue","wed"] (nil if IsAlwaysOn)
	ScheduleTimezone *time.Location
	BlockKeys        []string        // filter/service keys with action=0 (block)
	AllowKeys        []string        // filter/service keys with action=1 (allow)
	CustomBlocked    map[string]bool // domain rules with action=0
	CustomAllowed    map[string]bool // domain rules with action=1
}

// DeviceInfo holds the in-memory representation of a device.
type DeviceInfo struct {
	DeviceID        int64
	ResolverUID     string
	IsActive        bool
	LogQueries      bool
	Timezone        *time.Location
	ScheduledBlocks []ScheduledBlock
}

// CacheStats holds statistics for the /stats endpoint.
type CacheStats struct {
	Devices              int
	BlocklistCategories  int
	BlocklistURLs        int
	BlocklistDomains     int
	LastSnapshot         time.Time
	LastBlocklistRefresh time.Time
	UptimeSeconds        int64
}

// Cache is the in-memory store for all DNS resolution data.
// DNS query handlers hold a read lock; reloads swap pointers under a brief write lock.
//
// Blocklists are held one domain set per source URL, and a category is the
// list of its URLs. A URL two categories share (or two sites list) is held
// once, and each URL's set is swapped in alone when it is downloaded.
type Cache struct {
	mu sync.RWMutex

	devices    map[string]*DeviceInfo     // resolver_uid -> DeviceInfo
	categories map[string][]string        // category_key -> source URLs
	lists      map[string]map[string]bool // source URL -> domain set

	lastSnapshot         time.Time
	lastBlocklistRefresh time.Time
	startTime            time.Time

	lsMu     sync.RWMutex
	lastSeen map[string]time.Time // resolver_uid -> last query time
}

// New creates an empty cache.
func New() *Cache {
	return &Cache{
		devices:    map[string]*DeviceInfo{},
		categories: map[string][]string{},
		lists:      map[string]map[string]bool{},
		startTime:  time.Now(),
		lastSeen:   map[string]time.Time{},
	}
}

// RecordQuery records the current time as the last-seen time for the given resolver UID.
func (c *Cache) RecordQuery(uid string) {
	c.lsMu.Lock()
	c.lastSeen[uid] = time.Now()
	c.lsMu.Unlock()
}

// GetLastSeen returns the last time a query was seen for the given resolver UID.
// Returns zero time and false if the UID has never been seen since startup.
func (c *Cache) GetLastSeen(uid string) (time.Time, bool) {
	c.lsMu.RLock()
	t, ok := c.lastSeen[uid]
	c.lsMu.RUnlock()
	return t, ok
}

// GetDevice returns the DeviceInfo for a resolver UID, or nil if not found.
func (c *Cache) GetDevice(resolverUID string) *DeviceInfo {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.devices[resolverUID]
}

// IsDomainBlocked checks if the domain (or any parent) is in any of the given
// category's source lists.
func (c *Cache) IsDomainBlocked(domain, categoryKey string) bool {
	c.mu.RLock()
	urls := c.categories[categoryKey]
	sets := make([]map[string]bool, 0, len(urls))
	for _, u := range urls {
		if set, ok := c.lists[u]; ok {
			sets = append(sets, set)
		}
	}
	c.mu.RUnlock()
	for _, set := range sets {
		if IsDomainInSet(domain, set) {
			return true
		}
	}
	return false
}

// Stats returns a snapshot of cache statistics.
func (c *Cache) Stats() CacheStats {
	c.mu.RLock()
	defer c.mu.RUnlock()

	totalDomains := 0
	for _, s := range c.lists {
		totalDomains += len(s)
	}
	return CacheStats{
		Devices:              len(c.devices),
		BlocklistCategories:  len(c.categories),
		BlocklistURLs:        len(c.lists),
		BlocklistDomains:     totalDomains,
		LastSnapshot:         c.lastSnapshot,
		LastBlocklistRefresh: c.lastBlocklistRefresh,
		UptimeSeconds:        int64(time.Since(c.startTime).Seconds()),
	}
}

// ApplySnapshots replaces every device and block with those of the given
// sites' snapshots, unioned. Device UIDs are globally unique across
// deployments, so the union is collision-free; each site's device IDs stay
// scoped to that site. Returns the device and block counts.
func (c *Cache) ApplySnapshots(snaps []*snapshot.Snapshot) (int, int) {
	newDevices := make(map[string]*DeviceInfo)
	totalBlocks := 0
	for _, snap := range snaps {
		if snap == nil {
			continue
		}
		partial, blocks := devicesFromSnapshot(snap)
		for uid, di := range partial {
			newDevices[uid] = di
		}
		totalBlocks += blocks
	}

	c.mu.Lock()
	c.devices = newDevices
	c.lastSnapshot = time.Now()
	c.mu.Unlock()

	return len(newDevices), totalBlocks
}

// devicesFromSnapshot builds one site's devices and their blocks.
// Device IDs stay scoped to this site — callers merge by UID, not by device ID.
func devicesFromSnapshot(snap *snapshot.Snapshot) (map[string]*DeviceInfo, int) {
	blocksByDevice := map[int64][]ScheduledBlock{}
	for _, b := range snap.Blocks {
		sb := ScheduledBlock{
			BlockID:       b.ID,
			Name:          b.Name,
			IsAlwaysOn:    b.AlwaysOn,
			ScheduleStart: b.Start,
			ScheduleEnd:   b.End,
			ScheduleDays:  b.Days,
			CustomBlocked: map[string]bool{},
			CustomAllowed: map[string]bool{},
		}
		if len(sb.ScheduleDays) == 0 {
			sb.ScheduleDays = nil
		}

		// Parse schedule timezone; "" falls back to the device's in the resolver.
		if b.Timezone != "" {
			loc, err := time.LoadLocation(b.Timezone)
			if err != nil {
				logger.Warn("scheduled block %d: invalid timezone %q, using UTC", b.ID, b.Timezone)
				loc = time.UTC
			}
			sb.ScheduleTimezone = loc
		}

		// Partition filter rules by action
		for _, r := range b.Filters {
			if r.Action == 0 {
				sb.BlockKeys = append(sb.BlockKeys, r.Key)
			} else {
				sb.AllowKeys = append(sb.AllowKeys, r.Key)
			}
		}

		// TODO(scaling): Service domain expansion duplicates domain sets per block.
		// At large user counts, consider storing ServiceDomains as a shared cache map
		// and resolving service keys at query time rather than expanding them into
		// per-block CustomBlocked maps at build time.
		// See: internal/cache/services.go for the domain lists.

		// Partition service rules by action; also expand services to domains
		for _, r := range b.Services {
			if r.Action == 0 {
				sb.BlockKeys = append(sb.BlockKeys, r.Key)
				if domains, ok := ServiceDomains[r.Key]; ok {
					for _, domain := range domains {
						sb.CustomBlocked[strings.ToLower(domain)] = true
					}
				}
			} else {
				sb.AllowKeys = append(sb.AllowKeys, r.Key)
				// Expand to CustomAllowed so it overrides service blocks
				// elsewhere for those domains
				if domains, ok := ServiceDomains[r.Key]; ok {
					for _, domain := range domains {
						sb.CustomAllowed[strings.ToLower(domain)] = true
					}
				}
			}
		}

		// Partition domain rules by action
		for _, r := range b.Domains {
			domain := strings.ToLower(strings.TrimSpace(r.Key))
			if r.Action == 0 {
				sb.CustomBlocked[domain] = true
			} else {
				sb.CustomAllowed[domain] = true
			}
		}

		blocksByDevice[b.DeviceID] = append(blocksByDevice[b.DeviceID], sb)
	}

	devices := make(map[string]*DeviceInfo, len(snap.Devices))
	for _, d := range snap.Devices {
		tz := d.Timezone
		if tz == "" {
			tz = "UTC"
		}
		loc, err := time.LoadLocation(tz)
		if err != nil {
			logger.Warn("device %d: invalid timezone %q, using UTC", d.ID, d.Timezone)
			loc = time.UTC
		}
		devices[d.UID] = &DeviceInfo{
			DeviceID:        d.ID,
			ResolverUID:     d.UID,
			IsActive:        true,
			LogQueries:      d.LogQueries,
			Timezone:        loc,
			ScheduledBlocks: blocksByDevice[d.ID],
		}
	}

	totalBlocks := 0
	for _, blocks := range blocksByDevice {
		totalBlocks += len(blocks)
	}
	return devices, totalBlocks
}

// SetCategories replaces the category -> source URL map. Lists for URLs no
// category names any more are dropped.
func (c *Cache) SetCategories(categories map[string][]string) {
	copied := make(map[string][]string, len(categories))
	wanted := map[string]bool{}
	for k, urls := range categories {
		copied[k] = append([]string(nil), urls...)
		for _, u := range urls {
			wanted[u] = true
		}
	}
	c.mu.Lock()
	c.categories = copied
	for u := range c.lists {
		if !wanted[u] {
			delete(c.lists, u)
		}
	}
	c.mu.Unlock()
}

// SetList swaps in one source URL's domain set.
func (c *Cache) SetList(url string, set map[string]bool) {
	c.mu.Lock()
	c.lists[url] = set
	c.lastBlocklistRefresh = time.Now()
	c.mu.Unlock()
}

// HasList reports whether a source URL's set is loaded.
func (c *Cache) HasList(url string) bool {
	c.mu.RLock()
	_, ok := c.lists[url]
	c.mu.RUnlock()
	return ok
}

// LoadForTest directly loads data into the cache for unit testing. Each
// category's set is held as that category's only source list.
func (c *Cache) LoadForTest(devices map[string]*DeviceInfo, blocklists map[string]map[string]bool) {
	if devices == nil {
		devices = map[string]*DeviceInfo{}
	}
	categories := map[string][]string{}
	lists := map[string]map[string]bool{}
	for cat, set := range blocklists {
		key := "test:" + cat
		categories[cat] = []string{key}
		lists[key] = set
	}
	c.mu.Lock()
	c.devices = devices
	c.categories = categories
	c.lists = lists
	c.mu.Unlock()
}

// IsDomainInSet checks if the domain or any parent domain (stopping before TLD) is in the set.
// Exported for use in tests and by the cache.
func IsDomainInSet(domain string, domainSet map[string]bool) bool {
	if domainSet[domain] {
		return true
	}
	parts := strings.Split(domain, ".")
	// Walk parent domains: start at index 1 (skip first label), stop before TLD-only
	for i := 1; i < len(parts)-1; i++ {
		parent := strings.Join(parts[i:], ".")
		if domainSet[parent] {
			return true
		}
	}
	return false
}
