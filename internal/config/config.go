// Package config holds exporter configuration.
//
// SPDX-License-Identifier: Apache-2.0
package config

import (
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Config is the exporter runtime configuration.
type Config struct {
	WebListen   string
	MetricsPath string
	OvsRundir   string
	OvnSB       string // OVSDB endpoint for OVN SB: unix:<path>, tcp:<host>:<port>, or ssl:<host>:<port>
	OvnNB       string // OVSDB endpoint for OVN NB: unix:<path>, tcp:<host>:<port>, or ssl:<host>:<port>
	OvnSSLCA    string // CA certificate PEM path for OVSDB ssl: endpoints (empty = system roots)
	OvnSSLCert  string // client certificate PEM path for OVSDB ssl: mTLS endpoints
	OvnSSLKey   string // client private key PEM path for OVSDB ssl: mTLS endpoints
	Bridge      string
	Chassis     string // override; empty = Open_vSwitch external_ids:system-id
	CMS         string // CMS adapter profile: "none" (default) or "openstack"
	LogLevel    string
	LogFormat   string // structured log output format: "text" (default) or "json"

	// Section toggles.
	RouterPortsEnabled bool
	VMPortsEnabled     bool

	// TrafficChassisRollup gates the per-chassis network and router traffic
	// rollup families (ovn_network_traffic_*, ovn_router_traffic_*).
	// ovn_chassis_vm_traffic_* stays emitted whenever VMPortsEnabled is true.
	TrafficChassisRollup bool

	// FIPEnabled gates the per-FIP families (ovn_fip_traffic_* and
	// ovn_fip_info): per-FIP counters read from the router-pipeline
	// OpenFlow tables (lr_in_unsnat / lr_out_undnat — auto-detected), i.e.
	// the exact north-south traffic at the router termination point
	// (distributed vantage: gw external leg / cmp DVR leg). Costs two extra
	// flow dumps per scrape on the chassis where the router datapath is
	// realized.
	FIPEnabled bool

	// Supplementary OpenFlow statistics (per-interface port stats and the
	// internal-ports section have their own flags below).
	OfAggregateEnabled  bool // OFPST_AGGREGATE: bridge totals (fixed-size reply on the wire; server-side cost is O(flows))
	OfTableStatsEnabled bool // OFPST_TABLE: per-table occupancy + static reference
	OfPortStatsEnabled  bool // OFPST_PORT: per-interface packets/bytes/drops/errors

	// Internal OVS interfaces (non-VIF: tunnels, patch pairs, br-ex/br-int,
	// physical NICs): OVSDB Interface.statistics counters plus sysfs counters of
	// kernel-only devices (genev_sys_*).
	InternalPortsEnabled bool
	NetdevSysfs          string // sysfs class/net directory

	// OpenFlow tables (defaults match OVN 24.03 lflow.h).
	TableLogToPhy uint8 // OFTABLE_LOG_TO_PHY (65)
	TablePhyToLog uint8 // OFTABLE_PHY_TO_LOG (0)
	// Router-pipeline tables carrying the per-FIP (dnat_and_snat) matches:
	// 0 = auto-detect from the switch's live flows (the default), an
	// explicit pair is an override. On current OVN the auto-detected (or
	// pinned) tables are the unsnat/undnat stages — full bidirectional
	// accounting: 13 (lr_in_unsnat) / 46 (lr_out_undnat) on 24.03, 13/49
	// on 26.03 (empirically verified).
	TableFIPDnat uint8 // FIP ingress matches (lr_in_unsnat): ip4.dst/ip6.dst == FIP
	TableFIPSnat uint8 // FIP egress matches (lr_out_undnat): ip4.src/ip6.src == internal

	// SB cache TTL (0 = load OVN SB on every scrape).
	CacheSBTTL time.Duration
	// CacheSBMonitor enables the persistent SB monitor subscription.
	CacheSBMonitor bool
	// CacheSBSelectFallback allows falling back to full OVSDB select queries
	// while --cache.sb-monitor is enabled and the monitor replica is seeding
	// or reconnecting. Defaults to false to avoid double-hitting sb-relay.
	CacheSBSelectFallback bool
	// SBEndpointOrder selects the HA candidate order for multi-endpoint
	// ovn-remote lists: "random" (default, sticky-random shuffle per
	// process) or "advertised" (the pre-randomization deterministic order).
	SBEndpointOrder string

	// ScrapeBudget bounds one scrape cycle (SB loads, OF dumps): phases
	// that outlive it record their source error and the scrape emits
	// partial results instead of running to completion. It starts when
	// the scrape actually begins (the single-flight mutex acquisition),
	// not when the HTTP request arrived, so a scrape queued behind a slow
	// one does not pay for the wait. 0 disables the budget.
	ScrapeBudget time.Duration

	// ScrapeCoalesce caches a completed scrape response for this duration so
	// multiple Prometheus instances scraping within the window share one
	// collection cycle. 0 disables TTL coalescing (in-flight sharing is
	// always active).
	ScrapeCoalesce time.Duration

	// ShowVersion prints the build version and exits cleanly.
	ShowVersion bool
}

// Parse parses command-line flags with environment variable fallbacks.
func Parse(argv []string) (*Config, error) {
	c := &Config{}
	fs := flag.NewFlagSet("ovn-port-metrics-exporter", flag.ContinueOnError)

	fs.StringVar(&c.WebListen, "web.listen-address", envOr("ORE_WEB_LISTEN", ":10555"),
		"HTTP listen address")
	fs.StringVar(&c.MetricsPath, "web.metrics-path", envOr("ORE_METRICS_PATH", "/metrics"),
		"HTTP path exposing Prometheus metrics")
	fs.StringVar(&c.OvsRundir, "ovs.rundir", envOr("ORE_OVS_RUNDIR", "/run/openvswitch"),
		"OVS runtime directory (db.sock, <bridge>.mgmt)")
	fs.StringVar(&c.OvnSB, "ovn.sb-endpoint", envOr("ORE_OVN_SB", ""),
		"OVN SB DB endpoint(s), comma-separated list allowed for HA "+
			"(unix:<path>, tcp:<host>:<port>, or ssl:<host>:<port>); empty = auto-discover from "+
			"OVS Open_vSwitch external_ids:ovn-remote. With multiple endpoints "+
			"the initial choice is randomized per exporter (see "+
			"--ovn.sb-endpoint-order) so a fleet spreads across the servers")
	fs.StringVar(&c.OvnNB, "ovn.nb-endpoint", envOr("ORE_OVN_NB", ""),
		"OVN NB DB endpoint(s), comma-separated list allowed for HA "+
			"(unix:<path>, tcp:<host>:<port>, or ssl:<host>:<port>); empty = disabled, "+
			"SB-only resolution via the active --cms adapter is used; "+
			"note: setting NB endpoints disables --cache.sb-monitor and uses periodic select queries (--cache.sb-ttl)")
	fs.StringVar(&c.OvnSSLCA, "ovn.ssl-ca", envOr("ORE_OVN_SSL_CA", ""),
		"path to CA certificate PEM file used to verify OVSDB ssl: endpoints (empty = system roots)")
	fs.StringVar(&c.OvnSSLCert, "ovn.ssl-cert", envOr("ORE_OVN_SSL_CERT", ""),
		"path to client certificate PEM file for OVSDB ssl: mTLS endpoints (must be set with --ovn.ssl-key)")
	fs.StringVar(&c.OvnSSLKey, "ovn.ssl-key", envOr("ORE_OVN_SSL_KEY", ""),
		"path to client private key PEM file for OVSDB ssl: mTLS endpoints (must be set with --ovn.ssl-cert)")
	fs.StringVar(&c.SBEndpointOrder, "ovn.sb-endpoint-order",
		envOr("ORE_OVN_SB_ENDPOINT_ORDER", "random"),
		"candidate order for multi-endpoint OVN SB/NB HA lists: \"random\" "+
			"assigns every endpoint a random failover rank once per process "+
			"(re-drawn only if an endpoint disappears from the advertised lists "+
			"and returns), so the initial choice — and the failover tail order — "+
			"is shuffled but then sticky (the last-good logic is untouched) and a "+
			"fleet of exporters spreads across the servers; \"advertised\" keeps "+
			"the ovn-remote order (pre-randomization behavior)")
	fs.StringVar(&c.Bridge, "ovs.bridge", envOr("ORE_OVS_BRIDGE", "br-int"),
		"integration bridge name")
	fs.StringVar(&c.Chassis, "chassis", envOr("ORE_CHASSIS", ""),
		"chassis label override; empty = OVS system-id")
	fs.StringVar(&c.CMS, "cms", envOr("ORE_CMS", "none"),
		"CMS metadata adapter profile: \"none\" (default, native OVN only) or \"openstack\" (Neutron/Nova/Octavia)")
	fs.StringVar(&c.LogLevel, "log.level", envOr("ORE_LOG_LEVEL", "info"),
		"structured log level (debug enables per-scrape verbose logging; info is the "+
			"only other level - warn/error conditions are always logged)")
	fs.StringVar(&c.LogFormat, "log.format", envOr("ORE_LOG_FORMAT", "text"),
		"structured log output format: \"text\" (default) or \"json\"")

	fs.BoolVar(&c.RouterPortsEnabled, "router-ports.enabled",
		envBool("ORE_ROUTER_PORTS_ENABLED", true),
		"collect logical router port traffic counters")
	fs.BoolVar(&c.VMPortsEnabled, "vm-ports.enabled",
		envBool("ORE_VM_PORTS_ENABLED", false),
		"collect VM (VIF) port traffic counters")
	fs.BoolVar(&c.FIPEnabled, "traffic.fip",
		envBool("ORE_TRAFFIC_FIP", false),
		"emit exact per-FIP counters from the router pipeline "+
			"(ovn_fip_traffic_{packets,bytes}_total"+
			"{chassis,router,fip,direction[,project_id]}): OpenFlow flows in the "+
			"lr_in_unsnat / lr_out_undnat tables (auto-detected) match the FIP "+
			"(ingress, ip4.dst/ip6.dst) and the internal IP (egress, ip4.src/ip6.src) directly, so "+
			"the value is the "+
			"true north-south traffic at the router termination point regardless of "+
			"binding (including the keepalived case). Works on any node — gateway "+
			"(external leg) and compute (distributed DVR leg) alike; the fleet total "+
			"is sum by (fip) across chassis. The FIP inventory is read from the SB "+
			"Logical_Flow table (no --ovn.nb-endpoint required). Costs two extra "+
			"flow-table dumps per scrape on every chassis where the router datapath "+
			"is realized; the table numbers default to auto-detection from the "+
			"switch's live flows (correct on every OVN version, mixed upgrades "+
			"included) and can be pinned with --of.table.fip-dnat / "+
			"--of.table.fip-snat. OpenStack labels (project_id/port_name/entry_kind/device_id) "+
			"are emitted only with --cms=openstack (omitted under --cms=none)")
	fs.BoolVar(&c.TrafficChassisRollup, "traffic.chassis-rollup",
		envBool("ORE_TRAFFIC_CHASSIS_ROLLUP", false),
		"emit the per-chassis network and router traffic rollup families "+
			"(ovn_network_traffic_* of both kinds, and ovn_router_traffic_*); "+
			"with the gate off only ovn_chassis_vm_traffic_* stays "+
			"(when --vm-ports.enabled=true). Every chassis reports a series "+
			"for every network/router it observes, so on a large fleet these families "+
			"dominate ingestion; opt in when not using recording rules")
	fs.BoolVar(&c.OfPortStatsEnabled, "of.port-stats.enabled",
		envBool("ORE_OF_PORT_STATS_ENABLED", true),
		"collect per-interface OpenFlow port statistics (OFPST_PORT: "+
			"packets/bytes/drops/errors; ~8 series per bridge port)")
	fs.BoolVar(&c.OfAggregateEnabled, "of.aggregate.enabled",
		envBool("ORE_OF_AGGREGATE_ENABLED", true),
		"collect bridge aggregate statistics (OFPST_AGGREGATE, fixed-size "+
			"reply; disable only if the bridge totals are not needed)")
	fs.BoolVar(&c.OfTableStatsEnabled, "of.table-stats.enabled",
		envBool("ORE_OF_TABLE_STATS_ENABLED", true),
		"collect per-table flow occupancy (OFPST_TABLE, fixed-size reply) "+
			"and the static ovn_bridge_table_info reference; disable only if "+
			"the Flow tables panels are not used")
	fs.BoolVar(&c.InternalPortsEnabled, "ovs.internal-ports.enabled",
		envBool("ORE_OVS_INTERNAL_PORTS_ENABLED", true),
		"collect internal OVS interface statistics (tunnels, patch pairs, "+
			"br-ex/br-int, physical NICs) from OVSDB Interface.statistics plus "+
			"sysfs counters of kernel-only devices (genev_sys_*)")
	fs.StringVar(&c.NetdevSysfs, "netdev.sysfs", envOr("ORE_NETDEV_SYSFS", "/sys/class/net"),
		"sysfs class/net directory used for kernel-only device counters")

	var logToPhy, phyToLog int
	fs.IntVar(&logToPhy, "of.table.log-to-phy",
		envInt("ORE_OF_TABLE_LOG_TO_PHY", 65),
		"OpenFlow table number for OFTABLE_LOG_TO_PHY (must differ from "+
			"--of.table.phy-to-log and explicit --of.table.fip-* overrides; "+
			"with --traffic.fip on, auto-detection rejects a FIP pair colliding "+
			"with 65/0 and keeps the fip section degraded)")
	fs.IntVar(&phyToLog, "of.table.phy-to-log",
		envInt("ORE_OF_TABLE_PHY_TO_LOG", 0),
		"OpenFlow table number for OFTABLE_PHY_TO_LOG")
	var fipDnat, fipSnat int
	fs.IntVar(&fipDnat, "of.table.fip-dnat",
		envInt("ORE_OF_TABLE_FIP_DNAT", 0),
		"OpenFlow table number carrying the FIP ingress (unsnat) matches of "+
			"--traffic.fip: 0 = auto-detect from the switch's live flows "+
			"(default); an explicit value is an override. On OVN 24.03 full-"+
			"bidirectional accounting uses 13 (lr_in_unsnat) / 46 (lr_out_undnat) "+
			"(the --of.table.fip-snat twin)")
	fs.IntVar(&fipSnat, "of.table.fip-snat",
		envInt("ORE_OF_TABLE_FIP_SNAT", 0),
		"OpenFlow table number carrying the FIP egress (undnat) matches of "+
			"--traffic.fip: 0 = auto-detect from the switch's live flows "+
			"(default); an explicit value is an override. On OVN 24.03 full-"+
			"bidirectional accounting uses 13 (lr_in_unsnat) / 46 (lr_out_undnat) "+
			"(the --of.table.fip-dnat twin)")

	sbTTL := fs.Duration("cache.sb-ttl",
		envDuration("ORE_CACHE_SB_TTL", 30*time.Second),
		"OVN SB cache TTL (e.g. 30s, 5m); 0 = load SB on every scrape")
	sbMonitor := fs.Bool("cache.sb-monitor",
		envBool("ORE_CACHE_SB_MONITOR", true),
		"keep a live SB monitor subscription (monitor_cond_since with incremental updates) instead of full SB loads on cache miss; enabled by default (set ORE_CACHE_SB_MONITOR=false to disable) (inactive while --ovn.nb-endpoint is set)")
	sbSelectFallback := fs.Bool("cache.sb-select-fallback",
		envBool("ORE_CACHE_SB_SELECT_FALLBACK", false),
		"when --cache.sb-monitor is enabled, fall back to full OVSDB select queries while the monitor is seeding or reconnecting; disabled by default to avoid double-hitting sb-relay (the exporter serves the cached snapshot during reconnects and fails over across endpoints inside the monitor) (inactive while --ovn.nb-endpoint is set)")
	scrapeBudget := fs.Duration("scrape.budget",
		envDuration("ORE_SCRAPE_BUDGET", 45*time.Second),
		"wall-time budget for one scrape cycle: phases that outlive it record their error and the scrape emits partial results; starts when the scrape starts (after queueing), not when the HTTP request arrived; 0 disables the budget")
	scrapeCoalesce := fs.Duration("scrape.coalesce",
		envDuration("ORE_SCRAPE_COALESCE", 0),
		"TTL for reusing a completed scrape result across concurrent or rapid scrapes (e.g. 5s); 0 disables TTL coalescing (in-flight sharing is always active)")
	fs.BoolVar(&c.ShowVersion, "version", false, "print exporter version and exit")

	if err := fs.Parse(argv); err != nil {
		return nil, err
	}
	if c.ShowVersion {
		return c, nil
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	c.CacheSBTTL = *sbTTL
	c.CacheSBMonitor = *sbMonitor
	c.CacheSBSelectFallback = *sbSelectFallback
	c.ScrapeBudget = *scrapeBudget
	c.ScrapeCoalesce = *scrapeCoalesce
	// Negative values would silently disable the features (consumers gate
	// on > 0) — indistinguishable from a typo. 0 stays the documented
	// "disabled" value.
	if *sbTTL < 0 {
		return nil, fmt.Errorf("invalid --cache.sb-ttl: %s (0 disables caching)", *sbTTL)
	}
	if *scrapeBudget < 0 {
		return nil, fmt.Errorf("invalid --scrape.budget: %s (0 disables the budget)", *scrapeBudget)
	}
	if *scrapeCoalesce < 0 {
		return nil, fmt.Errorf("invalid --scrape.coalesce: %s (0 disables TTL coalescing)", *scrapeCoalesce)
	}
	if (c.OvnSSLCert == "") != (c.OvnSSLKey == "") {
		return nil, fmt.Errorf("--ovn.ssl-cert and --ovn.ssl-key must be set together")
	}
	if logToPhy < 0 || logToPhy > 254 {
		return nil, fmt.Errorf("invalid --of.table.log-to-phy: %d", logToPhy)
	}
	if phyToLog < 0 || phyToLog > 254 {
		return nil, fmt.Errorf("invalid --of.table.phy-to-log: %d", phyToLog)
	}
	if logToPhy == phyToLog {
		// Identical tables would aggregate both directions into the same
		// phase_duration{phase="<n>_dump"} label set -> registry error.
		return nil, fmt.Errorf("--of.table.log-to-phy and --of.table.phy-to-log must differ (both %d)", logToPhy)
	}
	if fipDnat < 0 || fipDnat > 254 || fipSnat < 0 || fipSnat > 254 {
		return nil, fmt.Errorf("--of.table.fip-dnat/--of.table.fip-snat must be in 0..254")
	}
	// 0/0 is the auto-detect sentinel; exactly ONE zero is a half-set pair —
	// almost certainly a typo (one table pinned while the other silently
	// auto-detects).
	if (fipDnat == 0) != (fipSnat == 0) {
		return nil, fmt.Errorf("--of.table.fip-dnat (%d) / --of.table.fip-snat (%d): set both or neither (0 = auto-detect)", fipDnat, fipSnat)
	}
	if fipDnat != 0 {
		// Collision validation applies to explicit overrides only: the 0/0
		// auto pair must not trip it (table 0 is a valid pipeline table).
		if fipDnat == fipSnat {
			return nil, fmt.Errorf("--of.table.fip-dnat and --of.table.fip-snat must differ (both %d)", fipDnat)
		}
		// A fip table colliding with 65/0 would emit two phase_duration /
		// flows series with identical label sets -> duplicate-metric registry
		// error -> every scrape fails.
		if fipDnat == logToPhy || fipDnat == phyToLog {
			return nil, fmt.Errorf("--of.table.fip-dnat (%d) must differ from --of.table.log-to-phy/phy-to-log", fipDnat)
		}
		if fipSnat == logToPhy || fipSnat == phyToLog {
			return nil, fmt.Errorf("--of.table.fip-snat (%d) must differ from --of.table.log-to-phy/phy-to-log", fipSnat)
		}
	}
	c.TableFIPDnat = uint8(fipDnat)
	c.TableFIPSnat = uint8(fipSnat)
	if c.Bridge == "" || strings.ContainsAny(c.Bridge, "/\\") || strings.Contains(c.Bridge, "..") {
		return nil, fmt.Errorf("invalid --ovs.bridge %q: must be a non-empty bridge name without path separators", c.Bridge)
	}
	if !strings.HasPrefix(c.MetricsPath, "/") || strings.Contains(c.MetricsPath, "//") ||
		strings.ContainsAny(c.MetricsPath, "{}") ||
		strings.IndexFunc(c.MetricsPath, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return nil, fmt.Errorf("invalid --web.metrics-path %q: must start with / and not contain //, {}, whitespace, or control characters", c.MetricsPath)
	}
	switch c.MetricsPath {
	case "/healthz":
		return nil, fmt.Errorf("invalid --web.metrics-path %q: /healthz is reserved for the health check endpoint", c.MetricsPath)
	case "/readyz":
		return nil, fmt.Errorf("invalid --web.metrics-path %q: /readyz is reserved for the readiness check endpoint", c.MetricsPath)
	}
	switch c.CMS {
	case "none", "openstack":
	default:
		return nil, fmt.Errorf("invalid --cms %q: must be \"none\" or \"openstack\"", c.CMS)
	}
	c.LogLevel = strings.ToLower(strings.TrimSpace(c.LogLevel))
	switch c.LogLevel {
	case "info", "debug":
	default:
		return nil, fmt.Errorf("invalid --log.level %q: must be \"info\" or \"debug\"", c.LogLevel)
	}
	c.LogFormat = strings.ToLower(strings.TrimSpace(c.LogFormat))
	switch c.LogFormat {
	case "text", "json":
	default:
		return nil, fmt.Errorf("invalid --log.format %q: must be \"text\" or \"json\"", c.LogFormat)
	}
	switch c.SBEndpointOrder {
	case "random", "advertised":
	default:
		return nil, fmt.Errorf("invalid --ovn.sb-endpoint-order %q: must be \"random\" or \"advertised\"", c.SBEndpointOrder)
	}
	c.TableLogToPhy = uint8(logToPhy)
	c.TablePhyToLog = uint8(phyToLog)
	return c, nil
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envBool(key string, def bool) bool {
	v := strings.ToLower(os.Getenv(key))
	switch v {
	case "":
		return def
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	fmt.Fprintf(os.Stderr, "config: invalid %s=%q, using default %v\n", key, os.Getenv(key), def)
	return def
}

// envInt is strict: garbage values are reported and the default is used,
// instead of silently truncating ("12abc" -> 12, "0x10" -> 0).
func envInt(key string, def int) int {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		fmt.Fprintf(os.Stderr, "config: invalid %s=%q, using default %d\n", key, v, def)
		return def
	}
	return n
}

// envDuration is strict: only valid time.Duration values are accepted
// ("300" is NOT 300s; write "300s").
func envDuration(key string, def time.Duration) time.Duration {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		fmt.Fprintf(os.Stderr, "config: invalid %s=%q, using default %s\n", key, v, def)
		return def
	}
	return d
}
