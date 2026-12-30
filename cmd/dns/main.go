package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"scrolldaddy-dns/internal/blocklist"
	"scrolldaddy-dns/internal/cache"
	"scrolldaddy-dns/internal/config"
	"scrolldaddy-dns/internal/dnscache"
	"scrolldaddy-dns/internal/doh"
	"scrolldaddy-dns/internal/dot"
	"scrolldaddy-dns/internal/logger"
	"scrolldaddy-dns/internal/querylog"
	"scrolldaddy-dns/internal/resolver"
	"scrolldaddy-dns/internal/snapshot"
	"scrolldaddy-dns/internal/source"
	"scrolldaddy-dns/internal/store"
)

// version is set at build time via: go build -ldflags "-X main.version=1.0.0"
var version = "dev"

func main() {
	// Handle --version flag
	if len(os.Args) > 1 && os.Args[1] == "--version" {
		fmt.Printf("scrolldaddy-dns %s\n", version)
		os.Exit(0)
	}
	prime, allowMissing := false, false
	for _, arg := range os.Args[1:] {
		switch arg {
		case "--prime":
			prime = true
		case "--allow-missing":
			allowMissing = true
		default:
			log.Fatalf("ERROR unknown argument %q (use --version, or --prime [--allow-missing])", arg)
		}
	}

	log.SetFlags(log.Ldate | log.Ltime | log.LUTC)

	// 1. Load and validate configuration
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("ERROR config: %v", err)
	}
	logger.SetLevel(cfg.LogLevel)
	logger.Info("starting ScrollDaddy DNS service v%s", version)
	for i, site := range cfg.Sites {
		logger.Info("site[%d]: %s", i, site.Host())
	}

	c := cache.New()
	st, err := store.New(cfg.CacheDir)
	if err != nil {
		log.Fatalf("FATAL cache directory %s: %v", cfg.CacheDir, err)
	}
	userAgent := "scrolldaddy-dns/" + version
	mgr := source.New(source.Options{
		Sites:      cfg.Sites,
		Client:     snapshot.NewClient(10*time.Second, nil, userAgent),
		ListClient: blocklist.NewHTTPClient(60 * time.Second),
		Store:      st,
		Cache:      c,
		Interval:   time.Duration(cfg.ReloadInterval) * time.Second,
		Refresh:    time.Duration(cfg.BlocklistRefreshHours) * time.Hour,
		UserAgent:  userAgent,
	})

	// --prime: fill the disk cache and exit. The installer runs this before a
	// new version goes into service, so it starts already filtering.
	if prime {
		if err := mgr.Prime(context.Background(), allowMissing); err != nil {
			log.Fatalf("FATAL prime: %v", err)
		}
		logger.Info("prime complete: cache in %s is filled", cfg.CacheDir)
		os.Exit(0)
	}

	// 2. Load feature config
	fc, err := config.LoadFeatureConfig(cfg.ConfigFile)
	if err != nil {
		log.Fatalf("FATAL config file: %v", err)
	}
	config.MergeEnvOverrides(fc)

	// 2a. Create DNS response cache
	var dc *dnscache.Cache
	if fc.DNSCache.Enabled && fc.DNSCache.MaxSize > 0 {
		dc = dnscache.New(fc.DNSCache.MaxSize)
		logger.Info("DNS response cache enabled (max %d entries)", fc.DNSCache.MaxSize)
	} else {
		logger.Info("DNS response cache disabled")
	}

	// 2b. Create query logger
	var ql *querylog.Logger
	if fc.QueryLog.Enabled && fc.QueryLog.Dir != "" {
		ql = querylog.New(fc.QueryLog.Dir, fc.QueryLog.BufferSize, fc.QueryLog.MaxFileSize)
		defer ql.Close()
		logger.Info("query logging enabled (dir=%s, buffer=%d, max_size=%d)",
			fc.QueryLog.Dir, fc.QueryLog.BufferSize, fc.QueryLog.MaxFileSize)
	} else {
		logger.Info("query logging disabled")
	}

	res := resolver.New(c, dc, ql, cfg.UpstreamPrimary, cfg.UpstreamSecondary)
	reloadTrigger := make(chan struct{}, 1)
	errCh := make(chan error, 2)
	handler := doh.New(res, c, dc, ql, mgr, reloadTrigger, cfg.APIKey, cfg.PeerURL)

	// 3. Fill the cache. The last good copy on disk comes first: with it the
	//    server filters from its first query, whether or not a site answers.
	//    With nothing usable on disk:
	//      fail_open:   answer unfiltered (passthrough) until the first fetch lands;
	//      fail_closed: fetch before accepting any query.
	sitesOnDisk := mgr.LoadDisk()
	ctx := context.Background()
	onReady := func() {
		// Anything cached during passthrough was unfiltered.
		if dc != nil {
			dc.Flush()
		}
		if res.InPassthrough() {
			res.SetPassthrough(false)
			logger.Info("filtering is on")
		}
	}
	switch {
	case mgr.Ready():
		logger.Info("filtering from the cached copy (%d site(s)); refreshing in the background", sitesOnDisk)
	case fc.FailOpen():
		logger.Info("fail_mode=open — no usable cached copy; answering unfiltered until the first fetch lands")
		res.SetPassthrough(true)
	default:
		logger.Info("fail_mode=closed — no usable cached copy; fetching before accepting queries")
		for {
			if err := mgr.Poll(ctx); err != nil {
				logger.Error("initial fetch: %v — retrying in 5s", err)
			}
			mgr.RefreshLists(ctx)
			if mgr.Ready() {
				break
			}
			time.Sleep(5 * time.Second)
		}
	}
	go mgr.Run(ctx, reloadTrigger, onReady)
	if ql != nil {
		go sweepLogs(ql, mgr)
	}

	// 4. Start DoH server
	go func() {
		if err := doh.Server(cfg.DoHPort, handler); err != nil {
			errCh <- fmt.Errorf("DoH server: %w", err)
		}
	}()

	// 5. Start DoT server (only if cert and key are configured)
	if cfg.DoTCertFile != "" && cfg.DoTKeyFile != "" {
		if cfg.DoTBaseDomain == "" {
			logger.Warn("SCD_DOT_CERT_FILE set but SCD_DOT_BASE_DOMAIN is empty -- skipping DoT")
		} else {
			go func() {
				if err := dot.Server(cfg.DoTPort, cfg.DoTCertFile, cfg.DoTKeyFile, cfg.DoTBaseDomain, res, c); err != nil {
					// Non-fatal: DoH continues without DoT
					logger.Warn("DoT server error (DoH continues): %v", err)
				}
			}()
		}
	} else {
		logger.Info("DoT not configured (set SCD_DOT_CERT_FILE, SCD_DOT_KEY_FILE, SCD_DOT_BASE_DOMAIN to enable)")
	}

	// 6. Wait for signals or fatal server error
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)

	for {
		select {
		case sig := <-sigCh:
			switch sig {
			case syscall.SIGHUP:
				logger.Info("SIGHUP received -- fetching snapshots now")
				select {
				case reloadTrigger <- struct{}{}:
				default:
				}
			case syscall.SIGTERM, syscall.SIGINT:
				logger.Info("shutdown signal received -- exiting")
				os.Exit(0)
			}
		case err := <-errCh:
			log.Fatalf("FATAL server error: %v", err)
		}
	}
}

// logIdle is how long the query log of a device that is not logged any more is
// kept after the last sweep that found it logged, or its last entry if later.
const logIdle = 7 * 24 * time.Hour

// sweepLogs removes, every hour, the query logs of devices that were deleted or
// had logging switched off at their site.
func sweepLogs(ql *querylog.Logger, mgr *source.Manager) {
	for {
		time.Sleep(time.Hour)
		logged, ok := mgr.Logged()
		if !ok {
			continue
		}
		if n := ql.Sweep(logged, logIdle); n > 0 {
			logger.Info("query logs removed for %d device(s) no longer logged", n)
		}
	}
}
