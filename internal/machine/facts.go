// Package machine reports facts about the box this service is running on.
//
// It exists so the management node can learn a machine's disk and memory
// without a shell on it. These two DNS servers deliberately carry no Joinery
// agent, so the only process of ours running here is this one — which means the
// health endpoint is where the machine gets to speak for itself.
//
// The collectors are a copy of collectDisk/collectMemory in the Joinery agent's
// primitives/observe_check_status.go, and the copy is on purpose: ~45 lines of
// syscall reads against interfaces that do not change, versus a shared module
// across two repositories that deploy on different schedules.
//
// THE KEY NAMES AND FORMATS ARE A CONTRACT. The management node folds one key
// set whichever source produced it, so a name that drifts here does not produce
// a wrong number — it produces a fact that has silently gone missing. If you
// change anything in this file, change primitives/observe_check_status.go in
// the joinery-agent repository to match, and vice versa.
package machine

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// Facts returns disk and memory for the filesystem at path (use "/" for the
// root filesystem). Keys are omitted rather than zeroed when a reading cannot
// be taken: a caller that reports 0% disk used because statfs failed is worse
// than one that reports nothing.
func Facts(path string) map[string]interface{} {
	result := map[string]interface{}{}
	collectDisk(path, result)
	collectMemory(result)
	return result
}

func collectDisk(path string, result map[string]interface{}) {
	var fs syscall.Statfs_t
	if err := syscall.Statfs(path, &fs); err != nil {
		return
	}
	blockSize := uint64(fs.Bsize)
	total := fs.Blocks * blockSize
	// Available to an unprivileged writer — what df reports as "Avail", and
	// what PHP's disk_free_space returns. Used is derived from it rather than
	// from Bfree so that used + available == total; using Bfree here counts the
	// root-reserved blocks as used and the three figures stop adding up.
	available := fs.Bavail * blockSize
	if total == 0 {
		return
	}
	used := total - available
	result["disk_usage_percent"] = int(((used * 100) + total/2) / total)
	result["disk_total"] = formatSize(total)
	result["disk_used"] = formatSize(used)
	result["disk_available"] = formatSize(available)
}

func collectMemory(result map[string]interface{}) {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return
	}
	var totalKB, availKB, swapTotalKB, swapFreeKB int64
	for _, line := range strings.Split(string(raw), "\n") {
		switch {
		case strings.HasPrefix(line, "MemTotal:"):
			totalKB = parseMeminfoKB(line)
		case strings.HasPrefix(line, "MemAvailable:"):
			availKB = parseMeminfoKB(line)
		case strings.HasPrefix(line, "SwapTotal:"):
			swapTotalKB = parseMeminfoKB(line)
		case strings.HasPrefix(line, "SwapFree:"):
			swapFreeKB = parseMeminfoKB(line)
		}
	}
	if totalKB <= 0 {
		return
	}
	totalMB := (totalKB + 512) / 1024
	freeMB := (availKB + 512) / 1024
	result["memory_total_mb"] = totalMB
	result["memory_free_mb"] = freeMB
	if used := totalMB - freeMB; used > 0 {
		result["memory_used_mb"] = used
	} else {
		result["memory_used_mb"] = int64(0)
	}
	// Swap is reported even when there is none: a box running without swap
	// is a fact the dashboard shows, not a reading that failed to arrive.
	swapTotalMB := (swapTotalKB + 512) / 1024
	swapFreeMB := (swapFreeKB + 512) / 1024
	result["swap_total_mb"] = swapTotalMB
	if used := swapTotalMB - swapFreeMB; used > 0 {
		result["swap_used_mb"] = used
	} else {
		result["swap_used_mb"] = int64(0)
	}
}

func parseMeminfoKB(line string) int64 {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return 0
	}
	n, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil {
		return 0
	}
	return n
}

func formatSize(bytes uint64) string {
	const unit = 1024
	if bytes < unit {
		return fmt.Sprintf("%dB", bytes)
	}
	div, exp := uint64(unit), 0
	for n := bytes / unit; n >= unit && exp < 4; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f%c", float64(bytes)/float64(div), "KMGTP"[exp])
}
