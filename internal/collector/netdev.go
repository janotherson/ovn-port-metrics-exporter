// SPDX-License-Identifier: Apache-2.0

package collector

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// netdevStat holds the sysfs counters of one kernel network device.
type netdevStat struct {
	Name  string
	Stats map[string]uint64
}

// readNetdevStats reads /sys/class/net/<genev_sys_*>/statistics counters.
// Only the shared geneve tunnel devices are targeted: they are the OVN
// tunnels' real kernel representation, absent from the OVS DB, and the only
// place where tunnel drops/errors surface. Other kernel devices are either
// in OVSDB (br-ex, taps, physical NICs) or not OVN-related. A missing
// statistics file is tolerated (skipped); a missing/unreadable sysfs
// directory is a configuration error and fails loudly (otherwise a typo in
// --netdev.sysfs would silently zero the whole netdev family); anything
// else fails loudly too.
func readNetdevStats(sysfsDir string) ([]netdevStat, error) {
	fi, err := os.Stat(sysfsDir)
	if err != nil {
		return nil, fmt.Errorf("netdev sysfs dir %q unavailable: %w", sysfsDir, err)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("netdev sysfs %q is not a directory (check --netdev.sysfs)", sysfsDir)
	}
	matches, err := filepath.Glob(filepath.Join(sysfsDir, "genev_sys_*", "statistics"))
	if err != nil {
		return nil, err
	}
	out := make([]netdevStat, 0, len(matches))
	for _, m := range matches {
		// <dir>/<name>/statistics -> <name>
		name := filepath.Base(filepath.Dir(m))
		stats := map[string]uint64{}
		for _, key := range []string{"rx_dropped", "tx_dropped", "rx_errors", "tx_errors"} {
			b, err := os.ReadFile(filepath.Join(m, key))
			if err != nil {
				if os.IsNotExist(err) {
					continue
				}
				return nil, fmt.Errorf("%s/%s: %w", name, key, err)
			}
			v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
			if err != nil {
				return nil, fmt.Errorf("%s/%s: %w", name, key, err)
			}
			stats[key] = v
		}
		out = append(out, netdevStat{Name: name, Stats: stats})
	}
	return out, nil
}
