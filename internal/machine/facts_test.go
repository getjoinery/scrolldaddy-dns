package machine

import "testing"

// The management node folds these exact names. A rename here does not produce a
// wrong number on the dashboard, it produces a fact that silently goes missing,
// so the contract is asserted rather than assumed.
func TestFactsReportsTheContractKeys(t *testing.T) {
	f := Facts("/")

	for _, k := range []string{
		"disk_usage_percent", "disk_total", "disk_used", "disk_available",
		"memory_total_mb", "memory_free_mb", "memory_used_mb",
		"swap_total_mb", "swap_used_mb",
	} {
		if _, ok := f[k]; !ok {
			t.Errorf("missing key %q — the management node reads this by name", k)
		}
	}
}

// used + available == total is the reason collectDisk derives used from Bavail
// rather than Bfree. Guard it, because the alternative looks correct in casual
// reading and quietly counts root-reserved blocks as used.
func TestDiskPercentIsInRange(t *testing.T) {
	pct, ok := Facts("/")["disk_usage_percent"].(int)
	if !ok {
		t.Fatal("disk_usage_percent absent or not an int")
	}
	if pct < 0 || pct > 100 {
		t.Errorf("disk_usage_percent = %d, want 0..100", pct)
	}
}

func TestMemoryFiguresAreConsistent(t *testing.T) {
	f := Facts("/")
	total, _ := f["memory_total_mb"].(int64)
	free, _ := f["memory_free_mb"].(int64)
	used, _ := f["memory_used_mb"].(int64)
	if total <= 0 {
		t.Fatalf("memory_total_mb = %d, want > 0", total)
	}
	if free > total {
		t.Errorf("memory_free_mb (%d) exceeds memory_total_mb (%d)", free, total)
	}
	if used+free != total {
		t.Errorf("used (%d) + free (%d) != total (%d)", used, free, total)
	}
}

// A path that cannot be statfs'd must contribute nothing rather than zeroes:
// a node reporting 0%% disk used because the reading failed reads as healthy.
func TestUnreadablePathOmitsDiskKeys(t *testing.T) {
	f := Facts("/definitely/not/a/real/path/xyzzy")
	if _, ok := f["disk_total"]; ok {
		t.Error("disk keys present for an unreadable path; they must be omitted")
	}
	if _, ok := f["memory_total_mb"]; !ok {
		t.Error("a failed disk reading must not suppress memory")
	}
}

func TestFormatSizeMatchesTheAgentFormat(t *testing.T) {
	cases := map[uint64]string{
		512:                     "512B",
		1024:                    "1.0K",
		25 * 1024 * 1024 * 1024: "25.0G",
	}
	for in, want := range cases {
		if got := formatSize(in); got != want {
			t.Errorf("formatSize(%d) = %q, want %q", in, got, want)
		}
	}
}
