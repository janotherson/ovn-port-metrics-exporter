// Package collector implements the Prometheus collector that joins
// OpenFlow flow statistics with OVN SB metadata.
//
// SPDX-License-Identifier: Apache-2.0
package collector

import (
	"context"
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/config"
	"github.com/janotherson/ovn-port-metrics-exporter/internal/ofclient"
	"github.com/janotherson/ovn-port-metrics-exporter/internal/state"
)

// Exporter is the top-level Prometheus collector.
type Exporter struct {
	cfg    *config.Config
	logger *log.Logger
	debug  bool
	cms    state.CMS
	loader *state.Loader

	// Scrape-source log dedup: warn on failure/recovery transitions only.
	logMu          sync.Mutex
	failingSources map[string]bool
	// fipEmptyWarned dedups the empty-FIP-inventory warning: a legitimately
	// zero-FIP landscape must log once per episode, not per scrape
	// (fipEmptyRecovered clears the flag once the inventory is non-empty
	// again on a healthy scrape). fipZeroLFWarned dedups the smoke-check
	// warning when SB Logical_Flow returns 0 raw rows while logical routers
	// exist.
	fipEmptyWarned  bool
	fipZeroLFWarned bool
	// fipNoMatchesWarned dedups the "no FIP flows realized on this chassis"
	// warning (see warnFIPDetectNoMatches): a HEALTHY local state on any
	// chassis that realizes no FIP flows (the SB inventory is cluster-wide,
	// the flow realization is local). fipAmbiguousWarned dedups the
	// separate "one table won both roles" warn (a genuine degradation —
	// matching flows exist but cannot be measured). Both are
	// once-per-episode: fipDetectRecovered/fipEmptyRecovered clear them
	// when the condition resolves, so a later recurrence is logged again.
	fipNoMatchesWarned      bool
	fipReservedWarned       bool
	fipAmbiguousWarned      bool
	fipOverrideCommitWarned bool

	// FIP table auto-detection state (--of.table.fip-* left at 0). Touched
	// only under scrapeMu (scrape() is single-flight): fipDetected is the
	// last successfully detected (ingress, egress) pair served to every
	// scrape until it silently vanishes; fipPrevPair remembers the replaced
	// pair so the re-detection can log the old->new transition; fipVanish
	// counts consecutive zero-match scrapes (see fipNoteMatched); fipNoInv
	// is the healthy no-FIP suppression state (see fipDetect's
	// fipDetectNoInventory handling and fipNoteInventory); fipNextProbe /
	// fipProbeFails / fipProbeDegraded / fipLastTableFlows gate exponential
	// cooldown for repeated OFPTT_ALL probes.
	fipDetected       *[2]uint8
	fipPrevPair       *[2]uint8
	fipVanish         int
	fipNoInv          bool
	fipNextProbe      time.Time
	fipProbeFails     int
	fipProbeDegraded  bool
	fipLastTableFlows map[uint8]uint32

	// Single-flight guard: overlapping scrapes are serialized at the
	// data-collection level (see Exporter.scrape).
	scrapeMu sync.Mutex

	// scrapeCtxs holds the request contexts pushed by the metrics handler
	// (PushScrapeContext) for the next Collect call to pick up; the
	// picked-up context is the parent of the scrape budget and is
	// decoupled from the pushing handler's lifetime.
	scrapeCtxs scrapeCtxHolder

	up            *prometheus.Desc
	scrapeDur     *prometheus.Desc
	lastScrape    *prometheus.Desc
	phaseDur      *prometheus.Desc
	flowsSeen     *prometheus.Desc
	sbObjects     *prometheus.Desc
	seriesEmit    *prometheus.Desc
	cacheHits     *prometheus.Desc
	cacheMiss     *prometheus.Desc
	sbAge         *prometheus.Desc
	sbReplicaUp   *prometheus.Desc
	sbEndpoint    *prometheus.Desc
	scrapeErrs    *prometheus.CounterVec
	trafficPkts   *prometheus.Desc
	trafficByts   *prometheus.Desc
	routerPkts    *prometheus.Desc
	routerByts    *prometheus.Desc
	vmChassisPkts *prometheus.Desc
	vmChassisByts *prometheus.Desc
	netPkts       *prometheus.Desc
	netByts       *prometheus.Desc
	routerInfo    *prometheus.Desc
	vmInfo        *prometheus.Desc
	fipInfo       *prometheus.Desc
	fipPkts       *prometheus.Desc
	fipByts       *prometheus.Desc
	// Bridge-level supplementary statistics.
	bridgePkts         *prometheus.Desc
	bridgeByts         *prometheus.Desc
	bridgeFlows        *prometheus.Desc
	bridgeTableFlows   *prometheus.Desc
	bridgeTableLookups *prometheus.Desc
	bridgeTableMatched *prometheus.Desc
	bridgeTableInfo    *prometheus.Desc
	ifaceStats         []ifaceStatDesc
	internalStats      []internalStatDesc
	netdevStats        []netdevStatDesc
}

// ifaceStatDesc binds one OpenFlow port counter to its metric name.
type ifaceStatDesc struct {
	get func(ofclient.PortStat) uint64
	doc *prometheus.Desc
}

// internalStatDesc binds one OVSDB Interface.statistics key to its metric name.
type internalStatDesc struct {
	key string
	doc *prometheus.Desc
}

// netdevStatDesc binds one sysfs statistics file to its metric name.
type netdevStatDesc struct {
	sysfs string
	doc   *prometheus.Desc
}

// New builds the exporter.
func New(cfg *config.Config, logger *log.Logger) *Exporter {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	cmsName := cfg.CMS
	if cmsName == "" {
		cmsName = "none"
	}
	cms, err := state.NewCMS(cmsName)
	if err != nil {
		logger.Printf("[warn] %v; defaulting to \"none\"", err)
		cms, _ = state.NewCMS("none")
	}
	var sl *slog.Logger
	if w := logger.Writer(); w != nil && w != io.Discard {
		sl = slog.New(slog.NewTextHandler(w, nil))
	}
	loader := state.NewLoaderWithLogger(cfg.CacheSBTTL, sl)
	labels := cms.Labels()
	loader.CMS = cms
	loader.MonitorEnabled = cfg.CacheSBMonitor
	loader.SelectFallback = cfg.CacheSBSelectFallback
	loader.EndpointOrder = cfg.SBEndpointOrder
	loader.FIPEnabled = cfg.FIPEnabled
	loader.OmitVIFs = !cfg.VMPortsEnabled && !cfg.FIPEnabled && !cfg.OfPortStatsEnabled
	loader.NeedPortMAC = (cfg.RouterPortsEnabled || cfg.VMPortsEnabled) && cms.Name() == "none"
	if cfg.CacheSBMonitor && cfg.OvnNB != "" {
		// The monitor fast path (and the replica itself) is skipped when NB
		// endpoints are configured — the NB router-port map is only built by
		// the select path. Flag stays inert; warn so the operator notices.
		logger.Printf("[warn] ovn sb: --cache.sb-monitor has no effect while --ovn.nb-endpoint is set (NB router-port map requires the select path)")
	}
	e := &Exporter{
		cfg:            cfg,
		logger:         logger,
		debug:          cfg.LogLevel == "debug",
		cms:            cms,
		loader:         loader,
		failingSources: map[string]bool{},

		up: prometheus.NewDesc("ovn_port_metrics_up",
			"1 if the last scrape of the section succeeded.",
			[]string{"chassis", "section"}, nil),
		scrapeDur: prometheus.NewDesc("ovn_port_metrics_scrape_duration_seconds",
			"Duration of the last scrape cycle.", []string{"chassis"}, nil),
		lastScrape: prometheus.NewDesc("ovn_port_metrics_last_scrape_timestamp_seconds",
			"Unix timestamp of the last scrape cycle completion.", []string{"chassis"}, nil),
		phaseDur: prometheus.NewDesc("ovn_port_metrics_phase_duration_seconds",
			"Duration of the last scrape cycle phase (how heavy each step is).",
			[]string{"chassis", "phase"}, nil),
		flowsSeen: prometheus.NewDesc("ovn_port_metrics_dumped_flows",
			"Number of OpenFlow flows fetched in the last dump (heaviness of the OF dump).",
			[]string{"chassis", "table"}, nil),
		sbObjects: prometheus.NewDesc("ovn_port_metrics_sb_objects",
			"Number of OVN SB objects loaded in the last cycle (heaviness of the SB load).",
			[]string{"chassis", "type"}, nil),
		seriesEmit: prometheus.NewDesc("ovn_port_metrics_series_emitted",
			"Number of metric series emitted for the section in the last cycle.",
			[]string{"chassis", "section"}, nil),
		cacheHits: prometheus.NewDesc("ovn_port_metrics_sb_cache_hits_total",
			"Cumulative SB cache hits.",
			[]string{"chassis"}, nil),
		cacheMiss: prometheus.NewDesc("ovn_port_metrics_sb_cache_misses_total",
			"Cumulative SB cache misses (refreshes).",
			[]string{"chassis"}, nil),
		sbAge: prometheus.NewDesc("ovn_port_metrics_sb_age_seconds",
			"Age of the loaded OVN SB snapshot; grows monotonically while SB refreshes fail (enrichment is stale even when up=1).",
			[]string{"chassis"}, nil),
		sbReplicaUp: prometheus.NewDesc("ovn_port_metrics_sb_replica_up",
			"1 if the SB monitor replica is healthy and seeded; 0 when the monitor is disabled or fell back to selects.",
			[]string{"chassis"}, nil),
		sbEndpoint: prometheus.NewDesc("ovn_port_metrics_sb_endpoint_info",
			"OVN SB endpoint the loader currently serves from (the sticky last-good winner; value always 1). Fleet-wide load distribution: count by (endpoint).",
			[]string{"chassis", "endpoint"}, nil),
		scrapeErrs: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "ovn_port_metrics_scrape_errors_total",
			Help: "Cumulative scrape errors by source.",
		}, []string{"chassis", "source"}),
		// One Desc per metric name: the Prometheus registry requires a
		// consistent label set and help string per name. Both port kinds
		// share the families and are distinguished by the kind label;
		// kind-specific labels are emitted as empty (equivalent to absent
		// in PromQL).
		trafficPkts: prometheus.NewDesc("ovn_port_traffic_packets_total",
			"Packets forwarded through the OVN logical port (counter; resets on ovn-controller restart and on logical flow re-creation, e.g. after OVN config changes - expect rate spikes there).",
			[]string{"kind", "chassis", "router", "port", "network", "direction"}, nil),
		trafficByts: prometheus.NewDesc("ovn_port_traffic_bytes_total",
			"Bytes forwarded through the OVN logical port (counter; resets on ovn-controller restart and on logical flow re-creation, e.g. after OVN config changes - expect rate spikes there).",
			[]string{"kind", "chassis", "router", "port", "network", "direction"}, nil),
		// Cheap rollups of the per-port families for fleet-level dashboards:
		// one series per (router, direction) for routers (gated by
		// --traffic.chassis-rollup) and one per (chassis, direction) for local
		// VM VIFs.
		routerPkts: prometheus.NewDesc("ovn_router_traffic_packets_total",
			"Packets forwarded through OVN logical routers on the chassis, aggregated per router and direction (counter; NOTE: unlike ovn_port_traffic_*, a reset of ONE member port drops the whole rollup series and rate() compensates the full drop as a reset, amplifying the spike by the number of member ports). Gated by --traffic.chassis-rollup.",
			[]string{"chassis", "router", "direction"}, nil),
		routerByts: prometheus.NewDesc("ovn_router_traffic_bytes_total",
			"Bytes forwarded through OVN logical routers on the chassis, aggregated per router and direction (counter; NOTE: unlike ovn_port_traffic_*, a reset of ONE member port drops the whole rollup series and rate() compensates the full drop as a reset, amplifying the spike by the number of member ports). Gated by --traffic.chassis-rollup.",
			[]string{"chassis", "router", "direction"}, nil),
		vmChassisPkts: prometheus.NewDesc("ovn_chassis_vm_traffic_packets_total",
			"Packets forwarded through all local VM (VIF) ports of the chassis, aggregated per direction (counter; NOTE: unlike ovn_port_traffic_*, a reset of ONE member port drops the whole rollup series and rate() compensates the full drop as a reset, amplifying the spike by the number of member ports). Emitted whenever --vm-ports.enabled=true.",
			[]string{"chassis", "direction"}, nil),
		vmChassisByts: prometheus.NewDesc("ovn_chassis_vm_traffic_bytes_total",
			"Bytes forwarded through all local VM (VIF) ports of the chassis, aggregated per direction (counter; NOTE: unlike ovn_port_traffic_*, a reset of ONE member port drops the whole rollup series and rate() compensates the full drop as a reset, amplifying the spike by the number of member ports). Emitted whenever --vm-ports.enabled=true.",
			[]string{"chassis", "direction"}, nil),
		// Network-tier rollups of the same families: one series per
		// (kind, network, direction) instead of per port / per object.
		// Aggregated in the SAME single pass as the per-port and per-object
		// rollups (no second walk).
		netPkts: prometheus.NewDesc("ovn_network_traffic_packets_total",
			"Packets forwarded through OVN logical networks of the chassis, aggregated per network and direction: kind=router sums the logical-router traffic of one network, kind=vm sums the local VIF traffic of one network (counter; NOTE: unlike the per-port families, a reset of ONE member port drops the whole rollup series and rate() compensates the full drop as a reset, amplifying the spike by the number of member ports). Gated by --traffic.chassis-rollup.",
			[]string{"kind", "chassis", "network", "direction"}, nil),
		netByts: prometheus.NewDesc("ovn_network_traffic_bytes_total",
			"Bytes forwarded through OVN logical networks of the chassis, aggregated per network and direction: kind=router sums the logical-router traffic of one network, kind=vm sums the local VIF traffic of one network (counter; NOTE: unlike the per-port families, a reset of ONE member port drops the whole rollup series and rate() compensates the full drop as a reset, amplifying the spike by the number of member ports). Gated by --traffic.chassis-rollup.",
			[]string{"kind", "chassis", "network", "direction"}, nil),
		routerInfo: prometheus.NewDesc("ovn_router_port_info",
			"OVN logical router port metadata (value always 1). ext_gw is included when --cms=openstack.",
			append([]string{"chassis", "router", "port", "network", "addresses"}, labels.RouterPortInfo...), nil),
		vmInfo: prometheus.NewDesc("ovn_vm_port_info",
			"OVN VM (VIF) logical port metadata (value always 1). project_id, device_id, and fip are included when --cms=openstack.",
			append([]string{"chassis", "port", "network", "addresses"}, labels.VMPortInfo...), nil),
		// Per-FIP families (documented in the config flag help and
		// docs/architecture.md): single distributed router-vantage mode.
		fipInfo: prometheus.NewDesc("ovn_fip_info",
			"Floating IP entry point inventory (value always 1): the FIP (SB "+
				"Logical_Flow dnat+snat flow pair — the materialized NB NAT "+
				"dnat_and_snat rule), the router it lives on and the port currently "+
				"bound to it. Every chassis reports only its own bound ports, so the "+
				"fleet-wide union covers each entry point once; aggregate info with "+
				"max/count, never sum. When --cms=openstack, includes project_id, "+
				"port_name, entry_kind (\"lb\" for Octavia VIP, \"vm\" for tenant "+
				"VIF, \"\" otherwise), and device_id. Gate: --traffic.fip.",
			append([]string{"chassis", "router", "fip", "logical_ip", "port"}, labels.FIPInfo...), nil),
		fipPkts: prometheus.NewDesc("ovn_fip_traffic_packets_total",
			"Packets hitting the FIP's router-pipeline flows — the exact north-south "+
				"traffic at the termination point, independent of where the FIP is bound "+
				"(including the keepalived case). direction=ingress: flows in the FIP "+
				"ingress table (lr_in_unsnat) matching ip4.dst == FIP; direction=egress: "+
				"flows in the FIP egress table (lr_out_undnat) matching ip4.src == the "+
				"FIP's internal address. The tables are auto-detected from the switch's "+
				"live flows (one all-tables dump at startup, re-detected when the flows "+
				"silently vanish) so they follow ovn-controller's actual programming "+
				"across OVN versions and mixed SB/controller upgrades; "+
				"--of.table.fip-dnat/--of.table.fip-snat are explicit overrides. The FIP "+
				"inventory comes from the SB Logical_Flow table (no NB access needed). "+
				"Distributed vantage: every chassis reports the flows of the router "+
				"pipeline it realizes — gateway nodes the external leg, compute nodes "+
				"the DVR leg — so the fleet total for a FIP is `sum by (fip)` across "+
				"chassis (each packet passes exactly one realization). Counter; "+
				"resets when northd recomputes the flows (FIP rebind, OVN config change, "+
				"ovn-controller restart) — expect rate() reset spikes there. project_id "+
				"is resolved via the bound port when --cms=openstack. Never SUM "+
				"directions; never SUM with the per-port families — traffic overlaps. "+
				"Gate: --traffic.fip.",
			append([]string{"chassis", "router", "fip", "direction"}, labels.FIPTraffic...), nil),
		fipByts: prometheus.NewDesc("ovn_fip_traffic_bytes_total",
			"Bytes hitting the FIP's router-pipeline flows — see "+
				"ovn_fip_traffic_packets_total for the full semantics.",
			append([]string{"chassis", "router", "fip", "direction"}, labels.FIPTraffic...), nil),

		bridgePkts: prometheus.NewDesc("ovn_bridge_flow_packets_total",
			"Total packets seen by all flows of the bridge (OFPST_AGGREGATE, all tables).",
			[]string{"chassis"}, nil),
		bridgeByts: prometheus.NewDesc("ovn_bridge_flow_bytes_total",
			"Total bytes seen by all flows of the bridge (OFPST_AGGREGATE, all tables).",
			[]string{"chassis"}, nil),
		bridgeFlows: prometheus.NewDesc("ovn_bridge_flows",
			"Number of active flows in the bridge (OFPST_AGGREGATE, all tables).",
			[]string{"chassis"}, nil),
		bridgeTableFlows: prometheus.NewDesc("ovn_bridge_table_flows",
			"Number of active flows per flow table (OFPST_TABLE), without dumping the table.",
			[]string{"chassis", "table"}, nil),
		bridgeTableLookups: prometheus.NewDesc("ovn_bridge_table_lookups_total",
			"Cumulative packet lookups per flow table (OFPST_TABLE): which table is hot.",
			[]string{"chassis", "table"}, nil),
		bridgeTableMatched: prometheus.NewDesc("ovn_bridge_table_matched_total",
			"Cumulative matched packets per flow table (OFPST_TABLE).",
			[]string{"chassis", "table"}, nil),
		bridgeTableInfo: prometheus.NewDesc("ovn_bridge_table_info",
			"Static reference for an OpenFlow table of the OVN pipeline (OVN 24.03 baseline numbering; OVN 26.03 shifts downstream stages such as dnat=18, undnat=49, snat=51): what flows land in the table and what it is for (derived from controller/lflow.h + northd/northd.h PIPELINE_STAGE). Value always 1.",
			[]string{"chassis", "table", "name"}, nil),
	}
	ifaceCounters := []struct {
		name string
		help string
		get  func(ofclient.PortStat) uint64
	}{
		{"ovn_bridge_port_receive_packets_total", "Packets received by the bridge port (OFPST_PORT).", func(p ofclient.PortStat) uint64 { return p.RxPackets }},
		{"ovn_bridge_port_transmit_packets_total", "Packets transmitted by the bridge port (OFPST_PORT).", func(p ofclient.PortStat) uint64 { return p.TxPackets }},
		{"ovn_bridge_port_receive_bytes_total", "Bytes received by the bridge port (OFPST_PORT).", func(p ofclient.PortStat) uint64 { return p.RxBytes }},
		{"ovn_bridge_port_transmit_bytes_total", "Bytes transmitted by the bridge port (OFPST_PORT).", func(p ofclient.PortStat) uint64 { return p.TxBytes }},
		{"ovn_bridge_port_receive_dropped_total", "Packets dropped by the bridge port on receive (OFPST_PORT).", func(p ofclient.PortStat) uint64 { return p.RxDropped }},
		{"ovn_bridge_port_transmit_dropped_total", "Packets dropped by the bridge port on transmit (OFPST_PORT).", func(p ofclient.PortStat) uint64 { return p.TxDropped }},
		{"ovn_bridge_port_receive_errors_total", "Receive errors of the bridge port (OFPST_PORT).", func(p ofclient.PortStat) uint64 { return p.RxErrors }},
		{"ovn_bridge_port_transmit_errors_total", "Transmit errors of the bridge port (OFPST_PORT).", func(p ofclient.PortStat) uint64 { return p.TxErrors }},
	}
	for _, c := range ifaceCounters {
		e.ifaceStats = append(e.ifaceStats, ifaceStatDesc{
			get: c.get,
			doc: prometheus.NewDesc(c.name, c.help, []string{"chassis", "interface", "port", "network"}, nil),
		})
	}
	internalCounters := []struct {
		name, help, key string
	}{
		{"ovn_ovs_interface_receive_packets_total", "Packets received by the OVS interface (OVSDB Interface.statistics of a kernel device; the counters survive ovs-vswitchd restart).", "rx_packets"},
		{"ovn_ovs_interface_transmit_packets_total", "Packets transmitted by the OVS interface (OVSDB Interface.statistics of a kernel device; the counters survive ovs-vswitchd restart).", "tx_packets"},
		{"ovn_ovs_interface_receive_bytes_total", "Bytes received by the OVS interface (OVSDB Interface.statistics of a kernel device; the counters survive ovs-vswitchd restart).", "rx_bytes"},
		{"ovn_ovs_interface_transmit_bytes_total", "Bytes transmitted by the OVS interface (OVSDB Interface.statistics of a kernel device; the counters survive ovs-vswitchd restart).", "tx_bytes"},
		{"ovn_ovs_interface_receive_dropped_total", "Packets dropped by the OVS interface on receive (OVSDB Interface.statistics; absent for tunnel vports, whose shared kernel device is reported by ovn_netdev_*).", "rx_dropped"},
		{"ovn_ovs_interface_transmit_dropped_total", "Packets dropped by the OVS interface on transmit (OVSDB Interface.statistics; absent for tunnel vports, whose shared kernel device is reported by ovn_netdev_*).", "tx_dropped"},
		{"ovn_ovs_interface_receive_errors_total", "Receive errors of the OVS interface (OVSDB Interface.statistics).", "rx_errors"},
		{"ovn_ovs_interface_transmit_errors_total", "Transmit errors of the OVS interface (OVSDB Interface.statistics).", "tx_errors"},
	}
	for _, c := range internalCounters {
		e.internalStats = append(e.internalStats, internalStatDesc{
			key: c.key,
			doc: prometheus.NewDesc(c.name, c.help, []string{"chassis", "interface", "type", "remote"}, nil),
		})
	}
	netdevCounters := []struct {
		name, help, sysfs string
	}{
		{"ovn_netdev_receive_dropped_total", "Packets dropped by the kernel network device (sysfs; for genev_sys_* this is the aggregate of all geneve tunnels on the host — OVS tunnel vports do not report drops).", "rx_dropped"},
		{"ovn_netdev_transmit_dropped_total", "Packets dropped by the kernel network device (sysfs; for genev_sys_* this is the aggregate of all geneve tunnels on the host — OVS tunnel vports do not report drops).", "tx_dropped"},
		{"ovn_netdev_receive_errors_total", "Receive errors of the kernel network device (sysfs).", "rx_errors"},
		{"ovn_netdev_transmit_errors_total", "Transmit errors of the kernel network device (sysfs).", "tx_errors"},
	}
	for _, c := range netdevCounters {
		e.netdevStats = append(e.netdevStats, netdevStatDesc{
			sysfs: c.sysfs,
			doc:   prometheus.NewDesc(c.name, c.help, []string{"chassis", "interface"}, nil),
		})
	}
	return e
}

// Describe implements prometheus.Collector.
func (e *Exporter) Describe(ch chan<- *prometheus.Desc) {
	ch <- e.up
	e.scrapeErrs.Describe(ch)
	ch <- e.scrapeDur
	ch <- e.lastScrape
	ch <- e.phaseDur
	ch <- e.flowsSeen
	ch <- e.sbObjects
	ch <- e.seriesEmit
	ch <- e.cacheHits
	ch <- e.cacheMiss
	ch <- e.sbAge
	ch <- e.sbReplicaUp
	ch <- e.sbEndpoint
	ch <- e.trafficPkts
	ch <- e.trafficByts
	ch <- e.routerPkts
	ch <- e.routerByts
	ch <- e.vmChassisPkts
	ch <- e.vmChassisByts
	ch <- e.netPkts
	ch <- e.netByts
	ch <- e.routerInfo
	ch <- e.vmInfo
	ch <- e.fipInfo
	ch <- e.fipPkts
	ch <- e.fipByts
	ch <- e.bridgePkts
	ch <- e.bridgeByts
	ch <- e.bridgeFlows
	ch <- e.bridgeTableFlows
	ch <- e.bridgeTableLookups
	ch <- e.bridgeTableMatched
	ch <- e.bridgeTableInfo
	for _, is := range e.ifaceStats {
		ch <- is.doc
	}
	for _, is := range e.internalStats {
		ch <- is.doc
	}
	for _, ns := range e.netdevStats {
		ch <- ns.doc
	}
}

// scrapeCtxHolder is the promhttp-compatible shim for request-scoped
// budgets: promhttp calls Collector.Collect without a context parameter,
// so the metrics HTTP handler pushes the request context before delegating
// and the Collect call picks it up inside scrape (after the single-flight
// mutex — the budget must start when the scrape actually begins, not while
// it is queued).
//
// The pushed context is deliberately DECOUPLED from the handler lifetime
// (context.WithoutCancel): pops are handed out by FIFO order, and with two
// concurrent scrapes an FIFO swap can hand scrape A the context pushed by
// request B. If that context died with B's handler (or B's client), a
// healthy scrape A would be aborted mid-flight with "budget exceeded" and
// emit partial results — the exact false-degradation the budget must not
// cause. The cost of the decoupling: a scrape whose client disconnected
// while queued is not aborted anymore, it runs when its turn comes and is
// bounded by its own budget (one wasted cycle per aborted queued scrape,
// max MaxRequestsInFlight). DropScrapeContext cancels a push that was
// never popped (a gather that failed before reaching Collect).
type scrapeCtxHolder struct {
	mu      sync.Mutex
	pending []scrapeCtxEntry
}

// scrapeCtxEntry is one queued push. key is the caller-supplied context
// (identity for remove); ctx is the decoupled context the scrape runs
// under; cancel releases it (called by the popper after the scrape, or by
// remove for a never-popped push).
type scrapeCtxEntry struct {
	key    context.Context
	ctx    context.Context
	cancel context.CancelFunc
}

func (h *scrapeCtxHolder) push(parent context.Context) {
	ctx, cancel := context.WithCancel(context.WithoutCancel(parent))
	h.mu.Lock()
	h.pending = append(h.pending, scrapeCtxEntry{key: parent, ctx: ctx, cancel: cancel})
	h.mu.Unlock()
}

// pop returns the oldest pending context with its cancel func (nil, nil
// when none was pushed — e.g. tests calling scrape directly). Ownership
// transfers to the caller, which must eventually call cancel; a dead entry
// at the head (canceled while queued) is discarded so a live scrape never
// inherits a dead parent.
func (h *scrapeCtxHolder) pop() (context.Context, context.CancelFunc) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for len(h.pending) > 0 {
		e := h.pending[0]
		h.pending[0] = scrapeCtxEntry{}
		h.pending = h.pending[1:]
		if len(h.pending) == 0 {
			h.pending = nil
		} else if cap(h.pending) > 16 && len(h.pending)*4 <= cap(h.pending) {
			compacted := make([]scrapeCtxEntry, len(h.pending))
			copy(compacted, h.pending)
			h.pending = compacted
		}
		if e.ctx.Err() != nil {
			e.cancel()
			continue
		}
		return e.ctx, e.cancel
	}
	return nil, nil
}

// ctxEqual reports whether two context values refer to the same identity
// without panicking if either implements context.Context with a non-comparable
// dynamic type (e.g. a struct containing a slice/map).
func ctxEqual(a, b context.Context) bool {
	if a == nil || b == nil {
		return a == b
	}
	ta, tb := reflect.TypeOf(a), reflect.TypeOf(b)
	if ta != tb || !ta.Comparable() {
		return false
	}
	return a == b
}

// remove cancels and drops the first pending entry pushed with ctx (no-op
// when it was already popped: the popper owns the cancel then).
func (h *scrapeCtxHolder) remove(ctx context.Context) {
	h.mu.Lock()
	for i, e := range h.pending {
		if ctxEqual(e.key, ctx) {
			e.cancel()
			copy(h.pending[i:], h.pending[i+1:])
			h.pending[len(h.pending)-1] = scrapeCtxEntry{}
			h.pending = h.pending[:len(h.pending)-1]
			if len(h.pending) == 0 {
				h.pending = nil
			}
			break
		}
	}
	h.mu.Unlock()
}

// Close releases long-lived background resources owned by the exporter
// (such as the OVN SB monitor replica connection).
func (e *Exporter) Close() { e.loader.Close() }

// PushScrapeContext registers an HTTP request context for the next Collect
// call: the scrape budget is derived from it inside scrape. The context is
// decoupled from the handler's lifetime (see scrapeCtxHolder): the
// handler's return does not cancel a scrape that runs under it, and a
// client disconnect while queued does not abort the scrape — the budget
// bounds it instead. Call immediately before serving the metrics endpoint
// and pair with defer DropScrapeContext(ctx).
func (e *Exporter) PushScrapeContext(ctx context.Context) { e.scrapeCtxs.push(ctx) }

// DropScrapeContext removes a previously pushed request context that was
// never picked up by a Collect call (e.g. the gather failed before
// reaching the collector), so it cannot leak into a later scrape.
func (e *Exporter) DropScrapeContext(ctx context.Context) { e.scrapeCtxs.remove(ctx) }

// budgetAvailable reports whether at least min wall time of the scrape
// budget remains. A context without a deadline (budget disabled) is always
// available.
func budgetAvailable(ctx context.Context, min time.Duration) bool {
	if ctx.Err() != nil {
		return false
	}
	dl, ok := ctx.Deadline()
	if !ok {
		return true
	}
	return time.Until(dl) >= min
}

type scrapeResult struct {
	st *state.State
	// ovs is the OVS-only part loaded this cycle (chassis identity, ofport
	// map). Kept separate from st so the chassis label follows the local
	// OVS DB even when the SB load fails or is budget-skipped — the
	// chassis identity never depended on SB availability.
	ovs *state.State
	// table 65 clone (jump) flows and delivery flows
	flows65 []ofclient.FlowStat
	// table 0 VIF ingress flows (only when vm section enabled)
	flows0 []ofclient.FlowStat
	// router-pipeline per-FIP tables (only when --traffic.fip):
	// lr_in_unsnat (ingress, ip4.dst == FIP) and lr_out_undnat (egress,
	// ip4.src == internal IP) — the resolved pair in fipDnatT/fipSnatT.
	fipDnat []ofclient.FlowStat
	fipSnat []ofclient.FlowStat
	// The RESOLVED FIP table pair this scrape used (explicit flags, cached
	// detection or fresh detection): the labels of the per-table
	// phase_duration/flows series. Zero when no tables were resolved this
	// scrape: a failed OF session, a suppressed no-inventory scrape, or an
	// auto-detection scrape that failed or found no local matches
	// (fipAllDump) — the per-table series stay absent then.
	fipDnatT uint8
	fipSnatT uint8
	// Total per-table flow counts captured during streaming OFPTT_ALL
	// detection so flows_seen reports true table sizes even when non-NAT
	// entries were discarded mid-stream.
	fipDnatFlowCount int
	fipSnatFlowCount int
	fipFlowCountsSet bool
	// fipTablesResolved marks that the FIP table pair in fipDnatT/fipSnatT
	// was actually resolved this scrape (explicit flags, the cached pair,
	// or a fresh detection — see fipDetect): the gate for the per-table
	// phase and flows series. A failed OF session or a suppressed
	// no-inventory scrape never resolves tables, so the per-table series
	// must not be emitted: zero tables would produce TWO identical
	// phase="0_dump" / flows{table="0"} series (a duplicate label set the
	// Prometheus registry rejects — every scrape would fail while the
	// socket is down).
	fipTablesResolved bool
	// fipAllDump marks an auto-detection scrape: ONE all-tables dump
	// replaced the two per-table dumps.
	fipAllDump bool

	// supplementary bridge statistics (independent of the sections)
	portStats  []ofclient.PortStat
	tableStats []ofclient.TableStat
	agg        *ofclient.AggregateStat
	// kernel-only device counters (sysfs, genev_sys_*), internal section
	netdev []netdevStat

	// cycle cost metrics
	durScrape  float64
	durOvnDB   float64
	durOVSDB   float64
	durOF65    float64
	durOF0     float64
	durOFPort  float64
	durOFTable float64
	durOFAgg   float64
	durNetdev  float64
	durFIPDnat float64
	durFIPSnat float64
	sbDPs      int
	sbPorts    int
	sbLFRows   int
	sbFIPs     int
	sbLoaded   bool
	// sbLoadRan marks that the OVN SB load phase actually executed (a
	// traffic section is enabled and the phase was not budget-skipped):
	// the ovn_db_load phase series is emitted only then — a 0 from a phase
	// that never ran would be misleading.
	sbLoadRan bool
	// flows65OK/flows0OK mark that the respective table dump ran and
	// succeeded: the per-table flows_seen dump-heaviness signal is
	// SB-independent and must not vanish with the SB load, but a dump
	// that never ran or failed must not report a misleading 0. They also
	// gate the <n>_dump phase series (a dump that never launched — dead
	// OF socket — would otherwise report a misleading 0; absence carries
	// the signal together with up=0).
	flows65OK bool
	flows0OK  bool
	// fipDnatOK/fipSnatOK/fipAllOK track whether each FIP OpenFlow dump ran
	// and succeeded, keeping FIP flows_seen and <t>_dump phase metrics
	// decoupled from SB/OVSDB availability and omitted on OF dump failures.
	fipDnatOK bool
	fipSnatOK bool
	fipAllOK  bool
	// aggRan/portRan/tableRan mark that the respective supplementary dump
	// goroutine actually launched (the OF session opened): the phase
	// series are emitted only then — a dead socket would otherwise emit
	// phase_duration=0 for dumps that never happened (the aggregate/
	// port/table data emission is already success-gated via
	// res.agg/res.portStats/res.tableStats).
	aggRan   bool
	portRan  bool
	tableRan bool
	// section health: routerOK/vmOK are false when the data required by the
	// section could not be collected, so up{section} is reported as 0.
	routerOK bool
	vmOK     bool
	fipROK   bool
	errs     map[string]error // source -> error
}

// Collect implements prometheus.Collector.
func (e *Exporter) Collect(ch chan<- prometheus.Metric) {
	e.emitScrape(ch, e.scrape())
}

func (e *Exporter) emitScrape(ch chan<- prometheus.Metric, res *scrapeResult) {
	chassis := e.chassisLabel(res)

	ch <- prometheus.MustNewConstMetric(e.scrapeDur, prometheus.GaugeValue, res.durScrape, chassis)
	ch <- prometheus.MustNewConstMetric(e.lastScrape, prometheus.GaugeValue, float64(time.Now().Unix()), chassis)
	ch <- prometheus.MustNewConstMetric(e.cacheHits, prometheus.CounterValue,
		float64(e.loader.SBHits()), chassis)
	ch <- prometheus.MustNewConstMetric(e.cacheMiss, prometheus.CounterValue,
		float64(e.loader.SBMisses()), chassis)
	// SB snapshot freshness and monitor health: the age grows monotonically
	// on the stale-serve path (the fallback does not refresh the load
	// timestamp), so it flags stale enrichment even when the sections
	// report up=1.
	ch <- prometheus.MustNewConstMetric(e.sbAge, prometheus.GaugeValue, e.loader.SBAge().Seconds(), chassis)
	sbReplicaUp := 0.0
	if e.loader.ReplicaHealthy() {
		sbReplicaUp = 1
	}
	ch <- prometheus.MustNewConstMetric(e.sbReplicaUp, prometheus.GaugeValue, sbReplicaUp, chassis)
	// Active SB endpoint (last-good winner; randomized per process with
	// --ovn.sb-endpoint-order=random): lets a fleet dashboard verify the
	// load spread across the advertised SB servers. Not emitted before the
	// first successful load (no endpoint to report yet).
	if ep := e.loader.SBEndpoint(); ep != "" {
		ch <- prometheus.MustNewConstMetric(e.sbEndpoint, prometheus.GaugeValue, 1, chassis, ep)
	}

	// Cycle cost: per-phase durations and object counts. A phase series is
	// emitted only when the phase actually executed — a dump that never
	// launched (dead OF socket) or a budget-skipped SB load would report a
	// misleading 0; absence carries the signal (up=0 on the affected
	// sections). ovs_db_load always runs and stays unconditional.
	if res.sbLoadRan {
		ch <- prometheus.MustNewConstMetric(e.phaseDur, prometheus.GaugeValue, res.durOvnDB, chassis, "ovn_db_load")
	}
	ch <- prometheus.MustNewConstMetric(e.phaseDur, prometheus.GaugeValue, res.durOVSDB, chassis, "ovs_db_load")
	if e.cfg.RouterPortsEnabled || e.cfg.VMPortsEnabled {
		if res.flows65OK {
			ch <- prometheus.MustNewConstMetric(e.phaseDur, prometheus.GaugeValue, res.durOF65,
				chassis, strconv.Itoa(int(e.cfg.TableLogToPhy))+"_dump")
		}
	}
	if e.cfg.VMPortsEnabled && res.flows0OK {
		ch <- prometheus.MustNewConstMetric(e.phaseDur, prometheus.GaugeValue, res.durOF0,
			chassis, strconv.Itoa(int(e.cfg.TablePhyToLog))+"_dump")
	}
	if e.cfg.OfAggregateEnabled && res.aggRan {
		ch <- prometheus.MustNewConstMetric(e.phaseDur, prometheus.GaugeValue, res.durOFAgg, chassis, "aggregate")
	}
	if e.cfg.OfPortStatsEnabled && res.portRan {
		ch <- prometheus.MustNewConstMetric(e.phaseDur, prometheus.GaugeValue, res.durOFPort, chassis, "port_dump")
	}
	if e.cfg.OfTableStatsEnabled && res.tableRan {
		ch <- prometheus.MustNewConstMetric(e.phaseDur, prometheus.GaugeValue, res.durOFTable, chassis, "table_dump")
	}
	if e.cfg.FIPEnabled {
		if res.fipAllDump {
			// Auto-detection scrape: ONE all-tables dump replaced both
			// per-table dumps. Emitted only when the dump actually succeeded.
			if res.fipAllOK {
				ch <- prometheus.MustNewConstMetric(e.phaseDur, prometheus.GaugeValue, res.durFIPDnat,
					chassis, "all_tables_dump")
			}
		} else if res.fipTablesResolved {
			// Per-table dumps at the resolved pair; emitted only when each
			// dump succeeded and resolved (never a misleading 0).
			if res.fipDnatOK {
				ch <- prometheus.MustNewConstMetric(e.phaseDur, prometheus.GaugeValue, res.durFIPDnat,
					chassis, strconv.Itoa(int(res.fipDnatT))+"_dump")
			}
			if res.fipSnatOK {
				ch <- prometheus.MustNewConstMetric(e.phaseDur, prometheus.GaugeValue, res.durFIPSnat,
					chassis, strconv.Itoa(int(res.fipSnatT))+"_dump")
			}
		}
	}
	if e.cfg.InternalPortsEnabled {
		ch <- prometheus.MustNewConstMetric(e.phaseDur, prometheus.GaugeValue, res.durNetdev, chassis, "netdev")
	}
	if res.sbLoaded {
		ch <- prometheus.MustNewConstMetric(e.sbObjects, prometheus.GaugeValue, float64(res.sbDPs), chassis, "datapath")
		ch <- prometheus.MustNewConstMetric(e.sbObjects, prometheus.GaugeValue, float64(res.sbPorts), chassis, "port")
		if e.cfg.FIPEnabled {
			ch <- prometheus.MustNewConstMetric(e.sbObjects, prometheus.GaugeValue, float64(res.sbLFRows), chassis, "logical_flow")
			ch <- prometheus.MustNewConstMetric(e.sbObjects, prometheus.GaugeValue, float64(res.sbFIPs), chassis, "fip")
		}
	}
	// flows_seen per dumped table: the OF dump-heaviness signal is
	// SB-independent and must not vanish with the SB load (it deliberately
	// sits OUTSIDE the sbLoaded block). It flows whenever the dumps ran
	// and succeeded; a dump that never ran or failed emits nothing — a 0
	// there would be a lie.
	if res.flows65OK && (e.cfg.RouterPortsEnabled || e.cfg.VMPortsEnabled) {
		ch <- prometheus.MustNewConstMetric(e.flowsSeen, prometheus.GaugeValue,
			float64(len(res.flows65)), chassis, strconv.Itoa(int(e.cfg.TableLogToPhy)))
	}
	if res.flows0OK && e.cfg.VMPortsEnabled {
		ch <- prometheus.MustNewConstMetric(e.flowsSeen, prometheus.GaugeValue,
			float64(len(res.flows0)), chassis, strconv.Itoa(int(e.cfg.TablePhyToLog)))
	}
	if e.cfg.FIPEnabled && res.fipTablesResolved {
		// Per-table flow counts at the resolved table numbers; decoupled from
		// SB health (res.fipROK) and emitted only when the OF dump succeeded.
		if res.fipFlowCountsSet {
			if res.fipAllOK {
				ch <- prometheus.MustNewConstMetric(e.flowsSeen, prometheus.GaugeValue,
					float64(res.fipDnatFlowCount), chassis, strconv.Itoa(int(res.fipDnatT)))
				ch <- prometheus.MustNewConstMetric(e.flowsSeen, prometheus.GaugeValue,
					float64(res.fipSnatFlowCount), chassis, strconv.Itoa(int(res.fipSnatT)))
			}
		} else {
			if res.fipDnatOK {
				ch <- prometheus.MustNewConstMetric(e.flowsSeen, prometheus.GaugeValue,
					float64(len(res.fipDnat)), chassis, strconv.Itoa(int(res.fipDnatT)))
			}
			if res.fipSnatOK {
				ch <- prometheus.MustNewConstMetric(e.flowsSeen, prometheus.GaugeValue,
					float64(len(res.fipSnat)), chassis, strconv.Itoa(int(res.fipSnatT)))
			}
		}
	}

	// A disabled section emits no series at all (no misleading up=0).
	// A degraded section (dumps failed, SB dead) still emits up=0 so
	// alerting on up==0 works; its traffic series are simply absent
	// (there is nothing trustworthy to emit without SB/OVS data).
	if e.cfg.RouterPortsEnabled {
		if res.routerOK {
			ch <- prometheus.MustNewConstMetric(e.up, prometheus.GaugeValue, 1, chassis, "router")
		} else {
			ch <- prometheus.MustNewConstMetric(e.up, prometheus.GaugeValue, 0, chassis, "router")
		}
	}
	if res.st != nil && e.cfg.RouterPortsEnabled && res.routerOK {
		n := e.emitRouter(ch, res)
		n += e.emitRouterInfo(ch, res, chassis)
		ch <- prometheus.MustNewConstMetric(e.seriesEmit, prometheus.GaugeValue, float64(n), chassis, "router")
	}

	if e.cfg.VMPortsEnabled {
		if res.vmOK {
			ch <- prometheus.MustNewConstMetric(e.up, prometheus.GaugeValue, 1, chassis, "vm")
		} else {
			ch <- prometheus.MustNewConstMetric(e.up, prometheus.GaugeValue, 0, chassis, "vm")
		}
	}
	if res.st != nil && e.cfg.VMPortsEnabled && res.vmOK {
		n := e.emitVM(ch, res)
		n += e.emitVMInfo(ch, res, chassis)
		ch <- prometheus.MustNewConstMetric(e.seriesEmit, prometheus.GaugeValue, float64(n), chassis, "vm")
	}

	// Per-FIP entry points: the single distributed router-vantage mode
	// (section "fip"). Section layout mirrors the port sections: a
	// disabled section emits nothing, a degraded one reports up=0 with
	// its traffic series absent. A detection that finds no FIP flows
	// realized on THIS chassis is healthy (up=1, traffic series absent —
	// see fipDetect's NoMatches handling).
	if e.cfg.FIPEnabled {
		if res.fipROK {
			ch <- prometheus.MustNewConstMetric(e.up, prometheus.GaugeValue, 1, chassis, "fip")
		} else {
			ch <- prometheus.MustNewConstMetric(e.up, prometheus.GaugeValue, 0, chassis, "fip")
		}
	}
	e.warnFIPInventoryEmpty(res)
	if res.st != nil && e.cfg.FIPEnabled && res.fipROK {
		n := e.emitFIPRouter(ch, res, chassis)
		n += e.emitFIPInfo(ch, res, chassis)
		ch <- prometheus.MustNewConstMetric(e.seriesEmit, prometheus.GaugeValue, float64(n), chassis, "fip")
	}

	// Supplementary bridge statistics: failures here do not degrade the
	// traffic sections, they only increment scrape_errors_total.
	if res.agg != nil {
		e.emitAggregate(ch, res, chassis)
	}
	if len(res.portStats) > 0 {
		n := e.emitPortStats(ch, res)
		ch <- prometheus.MustNewConstMetric(e.seriesEmit, prometheus.GaugeValue, float64(n), chassis, "bridge_port")
	}
	if e.cfg.InternalPortsEnabled {
		n := 0
		if res.st != nil || res.ovs != nil {
			n += e.emitInternalIfaceStats(ch, res, chassis)
		}
		n += e.emitNetdevStats(ch, res, chassis)
		ch <- prometheus.MustNewConstMetric(e.seriesEmit, prometheus.GaugeValue, float64(n), chassis, "internal")
	}
	if len(res.tableStats) > 0 {
		n := e.emitTableStats(ch, res, chassis)
		ch <- prometheus.MustNewConstMetric(e.seriesEmit, prometheus.GaugeValue, float64(n), chassis, "table")
	}

	// Static table reference (names from the OVN source); emitted once per
	// chassis so dashboards can label the live table statistics without the
	// OVN sources at hand. Part of the table-stats block: disabled with it.
	if e.cfg.OfTableStatsEnabled {
		for table, name := range ovnTableNames {
			ch <- prometheus.MustNewConstMetric(e.bridgeTableInfo, prometheus.GaugeValue, 1,
				chassis, strconv.Itoa(int(table)), name)
		}
	}

	sources := make([]string, 0, len(res.errs))
	for source := range res.errs {
		sources = append(sources, source)
	}
	sort.Strings(sources)
	// Log on failure/recovery transitions only: a persistently dead source
	// would otherwise spam an identical warning every scrape.
	e.logMu.Lock()
	var recovered []string
	for _, source := range sources {
		if !e.failingSources[source] {
			e.logger.Printf("[warn] scrape source %s: %v", source, res.errs[source])
		}
		e.failingSources[source] = true
		e.scrapeErrs.WithLabelValues(chassis, source).Inc()
	}
	for source := range e.failingSources {
		if _, still := res.errs[source]; !still {
			recovered = append(recovered, source)
		}
	}
	for _, source := range recovered {
		delete(e.failingSources, source)
	}
	e.logMu.Unlock()
	for _, source := range recovered {
		e.logger.Printf("[info] scrape source %s recovered", source)
	}
	e.scrapeErrs.Collect(ch)
}

func (e *Exporter) emitAggregate(ch chan<- prometheus.Metric, res *scrapeResult, chassis string) {
	ch <- prometheus.MustNewConstMetric(e.bridgePkts, prometheus.CounterValue, float64(res.agg.PacketCount), chassis)
	ch <- prometheus.MustNewConstMetric(e.bridgeByts, prometheus.CounterValue, float64(res.agg.ByteCount), chassis)
	ch <- prometheus.MustNewConstMetric(e.bridgeFlows, prometheus.GaugeValue, float64(res.agg.FlowCount), chassis)
}

// emitTableStats emits per-table occupancy and counters (OFPST_TABLE).
// OVS reports the full OpenFlow table space (0..253) even though the OVN
// pipeline occupies only its head; emitting every reported slot would add
// ~165 zero series per chassis per family for empty unnamed tables
// (89..253). A table is emitted when it is part of the OVN pipeline
// (ovnTableNames) or when it carries any non-zero stat, so an
// unknown-but-busy table still shows up. Returns the emitted series count.
func (e *Exporter) emitTableStats(ch chan<- prometheus.Metric, res *scrapeResult, chassis string) int {
	n := 0
	for _, ts := range res.tableStats {
		_, known := ovnTableNames[ts.TableID]
		if !known && ts.ActiveCount == 0 && ts.LookupCount == 0 && ts.MatchedCount == 0 {
			continue
		}
		table := strconv.Itoa(int(ts.TableID))
		ch <- prometheus.MustNewConstMetric(e.bridgeTableFlows, prometheus.GaugeValue,
			float64(ts.ActiveCount), chassis, table)
		ch <- prometheus.MustNewConstMetric(e.bridgeTableLookups, prometheus.CounterValue,
			float64(ts.LookupCount), chassis, table)
		ch <- prometheus.MustNewConstMetric(e.bridgeTableMatched, prometheus.CounterValue,
			float64(ts.MatchedCount), chassis, table)
		n += 3
	}
	return n
}

func (e *Exporter) scrape() *scrapeResult {
	// Single-flight: overlapping scrapes (a slow scrape exceeding the
	// interval, a second scraper, a manual probe) must not duplicate the
	// SB refresh and the OF dumps — that doubles the load on ovsdb-server
	// and the bridge exactly when the node is already degraded. A queued
	// scrape waits here for at most one cycle.
	e.scrapeMu.Lock()
	defer e.scrapeMu.Unlock()

	// Scrape budget: starts HERE (mutex acquisition), not at Collect
	// entry — a scrape queued behind a slow one must not pay for the
	// wait. The parent is the request context pushed by the metrics
	// handler when available, decoupled from the handler's lifetime (see
	// scrapeCtxHolder): an aborted client cancels neither this scrape nor
	// a concurrently queued one. Direct callers (tests) get a background
	// parent. Budget 0 disables.
	parent, parentCancel := e.scrapeCtxs.pop()
	if parent == nil {
		parent = context.Background()
		parentCancel = func() {}
	}
	defer parentCancel()
	ctx := parent
	cancel := func() {}
	if e.cfg.ScrapeBudget > 0 {
		ctx, cancel = context.WithTimeout(parent, e.cfg.ScrapeBudget)
	}
	defer cancel()

	res := &scrapeResult{errs: map[string]error{}, routerOK: true, vmOK: true, fipROK: true}
	// scrape_duration_seconds measures the scrape itself, not the wait in
	// the single-flight queue above: a scrape queued behind a slow one
	// must not report the queue wait as its own duration (the budget
	// already excludes queuing — see the comment at the Lock).
	start := time.Now()
	defer func() { res.durScrape = time.Since(start).Seconds() }()

	var wg sync.WaitGroup
	type timedErr struct {
		dur float64
		err error
		// skipped marks a phase that never started (the scrape-budget
		// pre-gate, failed OVS endpoint discovery, or no OVN SB endpoint):
		// its duration and error are bookkeeping, not a measurement — the
		// ovn_db_load phase series is not emitted for it.
		skipped bool
	}
	run := func(f func() error) *timedErr {
		te := &timedErr{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			t0 := time.Now()
			te.err = f()
			te.dur = time.Since(t0).Seconds()
		}()
		return te
	}

	// The OF dumps and both DB loads are data-independent (the mgmt
	// socket comes from the config, the chassis id is only a label at
	// emit time), so the phases overlap: wall time becomes max(ovsdb,
	// ovndb, of) instead of their sum. The goroutines write only the
	// captured locals; every res field is filled after the single Wait
	// below, so the result stays race-free.

	// Phase (goroutine): local OVS DB — chassis identity, ofport map,
	// and — unless an explicit endpoint is configured — the OVN SB
	// endpoint (Open_vSwitch external_ids:ovn-remote). ovs/ovsErr are
	// written before ovsDone closes, so the discovery goroutine below
	// reads them safely after <-ovsDone.
	var (
		ovs    *state.State
		ovsErr error
	)
	ovsDone := make(chan struct{})
	teOVS := run(func() error {
		defer close(ovsDone)
		ovs = &state.State{}
		ovsErr = ovs.LoadOVS(ctx, e.cfg.Bridge, e.cfg.OvsRundir)
		return ovsErr
	})

	// Phase (goroutine): OVN SB load, only needed by the traffic
	// sections. With an explicit --ovn.sb-endpoint it starts right away;
	// with auto-discovery it starts as soon as the OVS phase produced
	// the endpoint, while the OF dumps below keep running in parallel.
	// In both paths the scrape-budget guard applies: when less than
	// sbMinBudgetLeft remains, a fresh SB select cannot complete (dials
	// alone cost up to 5s per endpoint) and would only burn budget the
	// still-running OF dumps need — the phase records its error like any
	// other source failure instead of starting.
	// traffic gate covers every section that needs the SB load: the two
	// port sections and the FIP section (the FIP matching joins the
	// router-pipeline flows against the SB Logical_Flow inventory).
	traffic := e.cfg.RouterPortsEnabled || e.cfg.VMPortsEnabled || e.cfg.FIPEnabled
	explicitSB := state.ParseEndpoints(e.cfg.OvnSB)
	var (
		teSB *timedErr
		sbSt *state.State
	)
	// sbMinBudgetLeft is the minimum remaining budget for starting a new
	// SB select.
	const sbMinBudgetLeft = 2 * time.Second
	sbLoad := func(sbEndpoints []string) error {
		st, err := e.loader.LoadSBContext(ctx, sbEndpoints, state.ParseEndpoints(e.cfg.OvnNB))
		if err != nil {
			return err
		}
		sbSt = st
		return nil
	}
	skipSB := func() *timedErr {
		return &timedErr{err: fmt.Errorf("scrape budget exceeded: less than %s left, "+
			"not starting a new SB load", sbMinBudgetLeft), skipped: true}
	}
	// The 2s pre-gate exists to avoid starting a doomed full select. A
	// healthy monitor replica or warm in-memory SB cache/backoff serves its
	// snapshot with zero network cost and never checks the ctx — gating it
	// would flip up{router,vm} to 0 on scrapes where the OF dumps ate the
	// budget despite fresh, free data being available.
	sbGate := func(eps []string) bool {
		monitorHealthy := e.cfg.CacheSBMonitor && e.loader.ReplicaHealthy()
		return !monitorHealthy && !e.loader.CacheFresh(eps, state.ParseEndpoints(e.cfg.OvnNB)) && !budgetAvailable(ctx, sbMinBudgetLeft)
	}
	if traffic {
		if len(explicitSB) > 0 {
			if sbGate(explicitSB) {
				teSB = skipSB()
			} else {
				teSB = run(func() error { return sbLoad(explicitSB) })
			}
		} else {
			te := &timedErr{}
			teSB = te
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-ovsDone // endpoint discovery needs the local OVS DB
				t0 := time.Now()
				if ovsErr != nil {
					// Endpoint discovery already failed in teOVS; don't emit a
					// misleading secondary "no OVN SB endpoint" error on top.
					// The load never started, so this is not a measurement.
					te.skipped = true
					return
				}
				eps := ovs.SBEndpoints()
				if len(eps) == 0 {
					te.skipped = true
					te.err = fmt.Errorf("no OVN SB endpoint: set --ovn.sb-endpoint "+
						"or external_ids:ovn-remote in the local OVS DB (bridge %q, rundir %q)",
						e.cfg.Bridge, e.cfg.OvsRundir)
					return
				}
				if sbGate(eps) {
					te.dur = time.Since(t0).Seconds()
					sk := skipSB()
					te.err, te.skipped = sk.err, true
					return
				}
				te.err = sbLoad(eps)
				te.dur = time.Since(t0).Seconds()
			}()
		}
	}

	// All OpenFlow dumps share ONE management-socket session and run
	// concurrently — overlapped with the DB phases above: wall time
	// becomes max(ovsdb, ovndb, of) instead of sum(phase). The goroutines
	// are launched cheapest-first (port stats, table stats, then the flow
	// dumps, aggregate last) as a heuristic: goroutine start order usually
	// holds on the session's request queue, but is not guaranteed (the
	// goroutines race on the session's write mutex), so ovs-vswitchd may
	// not see the cheap requests first. Correctness is unaffected either
	// way. The post-Wait bookkeeping below keeps the original order, so
	// the warn-log and up=0 semantics stay unchanged.
	sess, sessErr := ofclient.OpenSessionContext(ctx, e.mgmtSock())
	if sessErr != nil {
		// The session covers every OF-based section; degrade them all.
		// The scrape continues: the netdev phase below is a local sysfs
		// read independent of the OF session and must keep flowing.
		// Both traffic sections must be gated on EITHER being enabled:
		// with only the vm section on, its flows0 could never be fetched,
		// so up{section="vm"}=1 would be a lie.
		// Distinct error keys per OF failure surface: a single shared "of"
		// key would let the last writer mask earlier failures (only one
		// scrape_errors_total increment instead of one per broken source).
		if e.cfg.RouterPortsEnabled || e.cfg.VMPortsEnabled {
			res.routerOK, res.vmOK = false, false
		}
		if e.cfg.FIPEnabled {
			res.fipROK = false
		}
		if e.cfg.RouterPortsEnabled || e.cfg.VMPortsEnabled || e.cfg.FIPEnabled {
			res.errs["of-session"] = sessErr
		}
		if e.cfg.OfAggregateEnabled {
			res.errs["of-aggregate"] = sessErr
		}
		if e.cfg.OfPortStatsEnabled {
			res.errs["of-port-stats"] = sessErr
		}
		if e.cfg.OfTableStatsEnabled {
			res.errs["of-table-stats"] = sessErr
		}
	}

	var (
		f65 []ofclient.FlowStat
		f0  []ofclient.FlowStat
		// router-pipeline per-FIP tables (--traffic.fip)
		fipDnat []ofclient.FlowStat
		fipSnat []ofclient.FlowStat
		// fipAll holds bare-NAT candidate flows from a dedicated all-tables
		// dump on an auto-detection scrape; fipAllTableCounts preserves true
		// per-table flow totals across filtered and retained flows.
		fipAll            []ofclient.FlowStat
		fipAllTableCounts map[uint8]int
		agg               ofclient.AggregateStat
		ps                []ofclient.PortStat
		ts                []ofclient.TableStat
	)
	var te65, te0, teAgg, tePort, teTable, teFipDnat, teFipSnat, teFipAll *timedErr
	// FIP dump shape: explicit flags or the cached detection pair ->
	// two per-table dumps; otherwise (auto mode, first FIP scrape or a
	// silent-vanish re-detection trigger) ONE dedicated streaming all-tables
	// dump feeds detection below. Suppressed no-inventory / backoff cooldown
	// states dump nothing at all.
	fipTables, fipMode := e.fipResolvedTables()
	if e.cfg.FIPEnabled && fipMode == fipDumpNone && !e.fipNoInv && e.fipProbeDegraded {
		res.fipROK = false
	}

	if sessErr == nil {
		defer sess.Close()
		// Launch cheap dumps first as a heuristic — goroutine start order
		// usually holds, but is not guaranteed (see the comment above);
		// correctness unaffected. The bookkeeping after wg.Wait() below
		// keeps the original logical order.
		if e.cfg.OfPortStatsEnabled {
			res.portRan = true // set on launch, in the main goroutine
			tePort = run(func() error {
				var err error
				ps, err = sess.DumpPortStatsContext(ctx)
				return err
			})
		}
		if e.cfg.OfTableStatsEnabled {
			res.tableRan = true // set on launch, in the main goroutine
			teTable = run(func() error {
				var err error
				ts, err = sess.DumpTableStatsContext(ctx)
				return err
			})
		}
		// Table 65 feeds both the router section and VM ingress counters.
		if e.cfg.RouterPortsEnabled || e.cfg.VMPortsEnabled {
			te65 = run(func() error {
				var err error
				f65, err = sess.DumpFlowsContext(ctx, e.cfg.TableLogToPhy)
				return err
			})
		}
		if e.cfg.VMPortsEnabled {
			te0 = run(func() error {
				var err error
				f0, err = sess.DumpFlowsContext(ctx, e.cfg.TablePhyToLog)
				return err
			})
		}
		if e.cfg.FIPEnabled {
			switch fipMode {
			case fipDumpTables:
				res.fipDnatT, res.fipSnatT = fipTables[0], fipTables[1]
				res.fipTablesResolved = true
				teFipDnat = run(func() error {
					var err error
					fipDnat, err = sess.DumpFlowsContext(ctx, fipTables[0])
					return err
				})
				teFipSnat = run(func() error {
					var err error
					fipSnat, err = sess.DumpFlowsContext(ctx, fipTables[1])
					return err
				})
			case fipDumpAll:
				res.fipAllDump = true
				teFipAll = run(func() error {
					fipSess, err := ofclient.OpenSessionContext(ctx, e.mgmtSock())
					if err != nil {
						return err
					}
					defer fipSess.Close()
					fipAll, fipAllTableCounts, err = fipSess.DumpAllFlowsFilteredContext(ctx, isBareNATCandidate)
					return err
				})
			case fipDumpNone:
				// Suppressed no-FIP or probe backoff: no dump runs.
			}
		}
		if e.cfg.OfAggregateEnabled {
			res.aggRan = true // set on launch, in the main goroutine
			teAgg = run(func() error {
				var err error
				agg, err = sess.DumpAggregateStatsContext(ctx)
				return err
			})
		}
	}

	// netdev is a local sysfs read, not part of the OF session, but it
	// joins the same parallel batch and the single Wait below (including
	// on the session-open failure path) so the scrape result is race-free.
	// The result is returned from the closure (not written into res
	// directly) to keep the phase invariant: goroutines fill only captured
	// locals, res fields are assigned after the Wait.
	var teNet *timedErr
	var netdev []netdevStat
	if e.cfg.InternalPortsEnabled {
		teNet = run(func() error {
			nd, err := readNetdevStats(e.cfg.NetdevSysfs)
			if err == nil {
				netdev = nd
			}
			return err
		})
	}
	wg.Wait()
	if teNet != nil && teNet.err == nil {
		res.netdev = netdev
	}

	// DB-phase bookkeeping (after the Wait: both phases above ran in
	// parallel with the OF dumps; section bookkeeping below keeps the
	// original sequential order, so the warn log and up=0 semantics stay
	// identical to the previous behavior).
	res.durOVSDB = teOVS.dur
	if teOVS.err != nil {
		// Without the OVS DB there is no chassis identity and no ofport
		// map: the traffic sections cannot produce trustworthy data
		// (up=0 flags it). The scrape continues: the supplementary bridge
		// statistics only need the mgmt socket, and their emit paths fall
		// back to ofport:N labels when the OVS DB is unavailable.
		res.errs["ovsdb"] = teOVS.err
		res.routerOK, res.vmOK = false, false
		res.fipROK = false
	} else {
		// Chassis identity follows the local OVS DB, independent of SB
		// availability (see scrapeResult.ovs).
		res.ovs = ovs
	}
	if traffic {
		res.durOvnDB = teSB.dur
		res.sbLoadRan = !teSB.skipped
		if teSB.err != nil {
			res.errs["sb"] = teSB.err
			res.routerOK, res.vmOK = false, false
			res.fipROK = false
		} else if sbSt != nil {
			// The cached snapshot is shared between concurrent scrapes
			// and must stay immutable (see Loader.LoadSB): fill the OVS
			// part of a private shallow copy instead. The maps are
			// shared but MergeOVS replaces them wholesale, so readers
			// of the original never observe a torn state.
			st := sbSt.Clone()
			st.MergeOVS(ovs)
			res.st = st
			res.sbDPs = len(st.Datapaths)
			res.sbPorts = len(st.PortByKey)
			res.sbLFRows = st.RawLFRows
			res.sbFIPs = len(st.FIPs)
			res.sbLoaded = true
		}
	} else {
		res.st = res.ovs
	}

	if te65 != nil {
		res.durOF65 = te65.dur
		if te65.err != nil {
			res.errs[fmt.Sprintf("of-table-%d", e.cfg.TableLogToPhy)] = te65.err
			res.routerOK, res.vmOK = false, false
			// No early return: the supplementary bridge/internal statistics
			// below are independent of the traffic sections and must keep
			// flowing on a degraded scrape.
		} else {
			res.flows65 = f65
			res.flows65OK = true
			if e.debug {
				clone := 0
				for _, f := range f65 {
					if f.HasClone {
						clone++
					}
				}
				e.logger.Printf("[debug] table %d: %d flows, %d clone", e.cfg.TableLogToPhy, len(f65), clone)
			}
		}
	}
	if te0 != nil {
		res.durOF0 = te0.dur
		if te0.err != nil {
			res.errs[fmt.Sprintf("of-table-%d", e.cfg.TablePhyToLog)] = te0.err
			res.vmOK = false // outbound vm counters are missing
		} else {
			res.flows0 = f0
			res.flows0OK = true
		}
	}
	if teFipDnat != nil {
		res.durFIPDnat = teFipDnat.dur
		if teFipDnat.err != nil {
			res.errs["of-fip-dnat"] = teFipDnat.err
			res.fipROK = false
		} else {
			res.fipDnat = fipDnat
			res.fipDnatOK = true
		}
	}
	if teFipSnat != nil {
		res.durFIPSnat = teFipSnat.dur
		if teFipSnat.err != nil {
			res.errs["of-fip-snat"] = teFipSnat.err
			res.fipROK = false
		} else {
			res.fipSnat = fipSnat
			res.fipSnatOK = true
		}
	}
	if teFipAll != nil {
		res.durFIPDnat = teFipAll.dur
		if teFipAll.err != nil {
			res.errs["of-fip-detect"] = teFipAll.err
			res.fipROK = false
			e.fipScheduleProbeBackoff(true)
		} else {
			res.fipAllOK = true
			if res.st != nil {
				// Auto-detection needs the SB inventory (loaded in parallel);
				// with the SB load failed fipROK is already false and the
				// error recorded — the next scrape (still no cached pair)
				// re-runs the all-tables dump.
				e.fipDetectWithCounts(res, fipAll, fipAllTableCounts)
			}
		}
	}
	if fipMode == fipDumpTables && res.fipROK && res.st != nil {
		// Silent-vanish re-detection accounting and override sanity check.
		e.fipNoteMatched(res)
		e.checkOverrideCommitTables(res)
	}
	e.fipNoteInventory(res)
	if teAgg != nil {
		res.durOFAgg = teAgg.dur
		if teAgg.err != nil {
			res.errs["of-aggregate"] = teAgg.err
		} else {
			res.agg = &agg
		}
	}
	if tePort != nil {
		res.durOFPort = tePort.dur
		if tePort.err != nil {
			res.errs["of-port-stats"] = tePort.err
		} else {
			res.portStats = ps
		}
	}
	if teTable != nil {
		res.durOFTable = teTable.dur
		if teTable.err != nil {
			res.errs["of-table-stats"] = teTable.err
		} else {
			res.tableStats = ts
			if e.cfg.FIPEnabled {
				e.fipNoteTableStats(ts)
			}
		}
	}
	if teNet != nil {
		res.durNetdev = teNet.dur
		if teNet.err != nil {
			res.errs["netdev"] = teNet.err
		}
	}
	return res
}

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

func (e *Exporter) mgmtSock() string {
	return filepath.Join(e.cfg.OvsRundir, e.cfg.Bridge+".mgmt")
}

// chassisLabel resolves the chassis label: explicit --chassis override wins,
// otherwise the system-id from the local OVS DB; "unknown" when the OVS DB
// could not be loaded this cycle. SB availability is irrelevant here — a
// failed or budget-skipped SB load must not relabel every metric of the
// cycle (that would orphan the previous chassis's series and reset
// scrape_errors_total under the new label exactly during a degradation).
func (e *Exporter) chassisLabel(res *scrapeResult) string {
	if e.cfg.Chassis != "" {
		return e.cfg.Chassis
	}
	if res.ovs != nil {
		return res.ovs.Chassis()
	}
	return "unknown"
}

// portNetwork resolves the network label for a port binding via the
// peer logical-switch datapath (state.RouterPortNetwork), keeping the
// traffic-series network label in the same label space as ovn_vm_port_info
// network (DisplayName of the switch datapath).
func portNetwork(p *state.Port, st *state.State) string {
	return st.RouterPortNetwork(p)
}

// emitRouter emits router port traffic counters from table-65 clone flows
// and returns the number of emitted series. The network-tier and router-tier
// rollup series are gated by --traffic.chassis-rollup.
func (e *Exporter) emitRouter(ch chan<- prometheus.Metric, res *scrapeResult) int {
	type aggKey struct {
		router, routerPort, network, direction string
	}
	agg := map[aggKey][2]float64{}
	// Router-level rollup: one (router, direction) pair for all ports of the
	// router - the cheap series fleet dashboards read.
	nodeAgg := map[[2]string][2]float64{}
	// Network-tier rollup (same single pass): one (network, direction) pair
	// per logical-router network.
	netAgg := map[[2]string][2]float64{}

	for _, f := range res.flows65 {
		if !f.HasClone {
			continue
		}
		meta, okM := f.Match.Metadata()
		reg15, okR := f.Match.Reg15()
		if !okM || !okR {
			continue
		}
		port, _, dir, router, routerPort, ok := res.st.RouterPort(meta, reg15)
		if !ok {
			if e.debug {
				e.logger.Printf("[debug] unresolved clone flow: metadata=%d reg15=%d", meta, reg15)
			}
			continue
		}
		network := portNetwork(port, res.st)
		k := aggKey{
			router:     router,
			routerPort: routerPort,
			network:    network,
			direction:  dir,
		}
		v := agg[k]
		v[0] += float64(f.PacketCount)
		v[1] += float64(f.ByteCount)
		agg[k] = v
		// Rollups are gated: skip the accumulation entirely when the
		// gate is off (the maps stay empty, emission below is skipped
		// by the same condition).
		if !e.cfg.TrafficChassisRollup {
			continue
		}
		nk := nodeAgg[[2]string{router, dir}]
		nk[0] += float64(f.PacketCount)
		nk[1] += float64(f.ByteCount)
		nodeAgg[[2]string{router, dir}] = nk
		net := netAgg[[2]string{network, dir}]
		net[0] += float64(f.PacketCount)
		net[1] += float64(f.ByteCount)
		netAgg[[2]string{network, dir}] = net
	}

	chassis := e.chassisLabel(res)
	for k, v := range agg {
		ch <- prometheus.MustNewConstMetric(e.trafficPkts, prometheus.CounterValue, v[0],
			"router", chassis, k.router, k.routerPort, k.network, k.direction)
		ch <- prometheus.MustNewConstMetric(e.trafficByts, prometheus.CounterValue, v[1],
			"router", chassis, k.router, k.routerPort, k.network, k.direction)
	}
	n := len(agg) * 2
	if e.cfg.TrafficChassisRollup {
		for k, v := range nodeAgg {
			ch <- prometheus.MustNewConstMetric(e.routerPkts, prometheus.CounterValue, v[0],
				chassis, k[0], k[1])
			ch <- prometheus.MustNewConstMetric(e.routerByts, prometheus.CounterValue, v[1],
				chassis, k[0], k[1])
		}
		for k, v := range netAgg {
			ch <- prometheus.MustNewConstMetric(e.netPkts, prometheus.CounterValue, v[0],
				"router", chassis, k[0], k[1])
			ch <- prometheus.MustNewConstMetric(e.netByts, prometheus.CounterValue, v[1],
				"router", chassis, k[0], k[1])
		}
		n += (len(nodeAgg) + len(netAgg)) * 2
	}
	return n
}

// emitRouterInfo emits the per-LRP info gauge from SB data (independent of
// whether flows exist on this chassis) and returns the emitted series count.
// Router inventory is chassis-global (every chassis sees the whole SB
// cluster), so every exporter emits the full set labeled with its own
// chassis: no single point of failure (a dead exporter must never take
// inventory data down with it), and per-chassis joins stay self-contained.
// Consumers must aggregate info with max/count, never sum — the same port
// is reported by every chassis.
func (e *Exporter) emitRouterInfo(ch chan<- prometheus.Metric, res *scrapeResult, chassis string) int {
	type routerPortKey struct {
		router string
		port   string
	}
	// SB churn (datapath/Port_Binding delete+recreate) can transiently
	// duplicate a (router, port) pair across rows; a duplicate label set
	// would reject the whole scrape, so keep exactly one row per key —
	// DETERMINISTICALLY: the Datapaths map iteration order must not decide
	// the winner, or the labels (network/ext_gw/addresses) would flap
	// between scrapes as the churn rows come and go. Preference: the
	// non-chassisredirect row (a chassisredirect row only stands in while
	// its peer patch port is unresolved), then the lowest UUID as a stable
	// tiebreak — the same scheme as emitVMInfo.
	type routerInfoCand struct {
		name string
		uuid string
		p    *state.Port
		dp   *state.Datapath
	}
	best := map[routerPortKey]routerInfoCand{}
	wins := func(a, b routerInfoCand) bool { // does a win over b?
		aCR := a.p.Type == "chassisredirect"
		bCR := b.p.Type == "chassisredirect"
		if aCR != bCR {
			return !aCR
		}
		return a.uuid < b.uuid
	}
	for _, dp := range res.st.Datapaths {
		if dp.Type != "logical-router" {
			continue
		}
		// Router ports: patch/chassisredirect/external ports of this router datapath.
		for _, p := range res.st.PortByDP[dp.TunnelKey] {
			if p.Type != "patch" && p.Type != "chassisredirect" && p.Type != "external" && p.Type != "l3gateway" {
				continue
			}
			name := p.LogicalPort
			if p.Type == "chassisredirect" {
				name = state.PeerName(p.LogicalPort)
				if peer := res.st.PortByName[name]; peer != nil {
					p = peer
				}
			}
			k := routerPortKey{router: res.st.DisplayName(dp), port: name}
			c := routerInfoCand{name: name, uuid: p.UUID, p: p, dp: dp}
			if prev, ok := best[k]; !ok || wins(c, prev) {
				best[k] = c
			}
		}
	}
	for _, c := range best {
		vals := make([]string, 0, 5+len(e.cms.Labels().RouterPortInfo))
		vals = append(vals,
			chassis,
			res.st.DisplayName(c.dp),
			c.name,
			res.st.RouterPortNetwork(c.p),
			strings.Join(res.st.RouterPortAddresses(c.p), ","),
		)
		vals = append(vals, e.cms.RouterPortInfoValues(c.p)...)
		ch <- prometheus.MustNewConstMetric(e.routerInfo, prometheus.GaugeValue, 1, vals...)
	}
	return len(best)
}

// deliversLocally reports whether a table-65 delivery flow outputs to the
// local interface of this VIF. Plain output flows also exist on remote
// chassis (output:tunnel-ofport for deliveries of VMs hosted elsewhere);
// without this check their traffic would be double counted as ingress of
// remote VIFs. Tunnel interfaces carry no iface-id, so a match against
// IfByOfPort identifies the local tap of exactly this logical port.
func deliversLocally(st *state.State, p *state.Port, f ofclient.FlowStat) bool {
	for _, op := range f.OutputPorts {
		if st.IfByOfPort[int64(op)] == p.LogicalPort {
			return true
		}
	}
	return false
}

// emitPortStats emits per-interface counters (OFPST_PORT). Interfaces are
// labeled with their OVS Interface.name; ports missing from the local OVS
// DB snapshot fall back to "ofport:<N>". Logical identity is attached where
// resolvable: VIF taps via iface-id, localnet-derived patch interfaces via
// their Port_Binding — the port label carries the logical port name and the
// network label the logical switch display name, which lets dashboards join drops to
// routed segments (logical router ports have no OVS interfaces in OVN
// 26.03; datapaths are consolidated into one pipeline). Counters reported
// as all-ones by ovs-vswitchd mean "unsupported for this port type"
// (tunnels and patch ports report drops/errors this way); they are
// normalized to 0, since a raw UINT64_MAX counter would produce garbage
// rates. Returns the emitted series count.
func (e *Exporter) emitPortStats(ch chan<- prometheus.Metric, res *scrapeResult) int {
	chassis := e.chassisLabel(res)
	// SB may be unavailable (res.st == nil: an unreachable SB cluster or a
	// schema this build cannot read); port statistics are bridge-level OVS
	// data and must still be emitted, with fallback "ofport:<N>" labels
	// instead of logical names.
	var (
		patchIf map[string]*state.Port
		ovsView = res.st
	)
	if ovsView == nil {
		ovsView = res.ovs
	}
	if res.sbLoaded && res.st != nil {
		patchIf = res.st.PatchIfaceMap(e.cfg.Bridge)
	}
	n := 0
	for _, ps := range res.portStats {
		name := ""
		portLabel, networkLabel := "", ""
		if ovsView != nil {
			name = ovsView.IfNameByOfPort[int64(ps.PortNo)]
			if ifaceID := ovsView.IfByOfPort[int64(ps.PortNo)]; ifaceID != "" {
				if res.sbLoaded && res.st != nil {
					if p := res.st.PortByName[ifaceID]; p != nil {
						portLabel = p.LogicalPort
						if dp := res.st.Datapaths[p.DPKey]; dp != nil {
							networkLabel = res.st.DisplayName(dp)
						}
					}
				} else {
					portLabel = ifaceID
				}
			} else if name != "" && res.sbLoaded && res.st != nil {
				if pb := patchIf[name]; pb != nil {
					portLabel = pb.LogicalPort
					if dp := res.st.Datapaths[pb.DPKey]; dp != nil {
						networkLabel = res.st.DisplayName(dp)
					}
				}
			}
		}
		if name == "" {
			name = "ofport:" + strconv.FormatUint(uint64(ps.PortNo), 10)
			// OpenFlow numbers the LOCAL port 0xFFFFFFFE; OVSDB lists it
			// as ofport 65534. Map it to the bridge name so the bridge's
			// own interface (and its drops, e.g. br-ex upcalls) is labeled
			// consistently with the internal section.
			if ps.PortNo == 0xFFFFFFFE {
				name = e.cfg.Bridge
			}
		}
		for _, is := range e.ifaceStats {
			v := is.get(ps)
			if v == ^uint64(0) {
				v = 0
			}
			ch <- prometheus.MustNewConstMetric(is.doc, prometheus.CounterValue,
				float64(v), chassis, name, portLabel, networkLabel)
			n++
		}
	}
	return n
}

// emitInternalIfaceStats emits the OVSDB Interface.statistics counters of every
// non-VIF OVS interface (tunnel vports, patch pairs, internal bridge
// devices, physical NICs). A counter missing from the stats map is skipped
// rather than emitted as 0: absence is the OVSDB signal for "this interface
// type does not report the counter" (geneve vports report no drops), while
// a false 0 would be indistinguishable from a healthy device. VM taps are
// not emitted here (they carry iface-id and are covered by the logical
// ovn_bridge_port_* metrics). Returns the emitted series count.
func (e *Exporter) emitInternalIfaceStats(ch chan<- prometheus.Metric, res *scrapeResult, chassis string) int {
	src := res.st
	if src == nil {
		src = res.ovs
	}
	if src == nil {
		return 0
	}
	n := 0
	for _, ii := range src.InternalIfaces {
		// Tunnels: label the remote by chassis name (SB Encap endpoint),
		// fall back to the raw options:remote_ip when unresolvable.
		remote := ii.Remote
		if res.st != nil {
			if name, ok := res.st.ChassisByEncapIP[ii.Remote]; ok && name != "" {
				remote = name
			}
		}
		for _, is := range e.internalStats {
			v, ok := ii.Stats[is.key]
			if !ok {
				continue
			}
			if v == ^uint64(0) {
				v = 0 // OVS UINT64_MAX "unsupported counter" (see emitPortStats)
			}
			ch <- prometheus.MustNewConstMetric(is.doc, prometheus.CounterValue,
				float64(v), chassis, ii.Name, ii.Type, remote)
			n++
		}
	}
	return n
}

// emitNetdevStats emits the sysfs counters of kernel-only devices
// (genev_sys_*), the aggregate drop/error counters of all geneve tunnels
// on the host. Returns the emitted series count.
func (e *Exporter) emitNetdevStats(ch chan<- prometheus.Metric, res *scrapeResult, chassis string) int {
	n := 0
	for _, nd := range res.netdev {
		for _, ns := range e.netdevStats {
			v, ok := nd.Stats[ns.sysfs]
			if !ok {
				continue
			}
			if v == ^uint64(0) {
				v = 0 // OVS UINT64_MAX "unsupported counter" (see emitPortStats)
			}
			ch <- prometheus.MustNewConstMetric(ns.doc, prometheus.CounterValue,
				float64(v), chassis, nd.Name)
			n++
		}
	}
	return n
}

// emitVM emits VM VIF traffic: inbound from table-65 delivery flows,
// outbound from table-0 in_port flows; returns the emitted series count.
func (e *Exporter) emitVM(ch chan<- prometheus.Metric, res *scrapeResult) int {
	type aggKey struct {
		port, network, direction string
	}
	agg := map[aggKey][2]float64{}
	// Chassis-level rollup of all local VIF traffic per direction: the cheap
	// series fleet dashboards read instead of scanning per-port families.
	nodeAgg := map[string][2]float64{}
	// Network-tier rollup (same single pass): one (network, direction) pair
	// per logical switch with local VIF traffic. Gated by
	// --traffic.chassis-rollup (the kind=vm chassis totals above are always
	// emitted: they are the only per-chassis totals).
	netAgg := map[[2]string][2]float64{}

	// Inbound: table 65, plain output (no clone), reg15+metadata, VIF port.
	for _, f := range res.flows65 {
		if f.HasClone || len(f.OutputPorts) == 0 {
			continue
		}
		meta, okM := f.Match.Metadata()
		reg15, okR := f.Match.Reg15()
		if !okM || !okR {
			continue
		}
		p, dp, ok := res.st.VIFPort(meta, reg15)
		if !ok || !deliversLocally(res.st, p, f) {
			continue
		}
		k := aggKey{port: p.LogicalPort, network: res.st.DisplayName(dp), direction: "ingress"}
		v := agg[k]
		v[0] += float64(f.PacketCount)
		v[1] += float64(f.ByteCount)
		agg[k] = v
		nv := nodeAgg["ingress"]
		nv[0] += float64(f.PacketCount)
		nv[1] += float64(f.ByteCount)
		nodeAgg["ingress"] = nv
		// Gated: network rollup accumulation is skipped when the gate
		// is off (chassis totals in nodeAgg stay unconditional).
		if !e.cfg.TrafficChassisRollup {
			continue
		}
		net := netAgg[[2]string{k.network, "ingress"}]
		net[0] += float64(f.PacketCount)
		net[1] += float64(f.ByteCount)
		netAgg[[2]string{k.network, "ingress"}] = net
	}

	// Outbound: table 0, priority 100, in_port match, no vlan/conjunction.
	for _, f := range res.flows0 {
		if f.Priority != 100 || f.Match.HasVLAN() || f.Match.HasConjID() {
			continue
		}
		inPort, ok := f.Match.InPort()
		if !ok {
			continue
		}
		ifaceID := res.st.IfByOfPort[int64(inPort)]
		if ifaceID == "" {
			continue
		}
		p, dp, ok := res.st.VIFPortByName(ifaceID)
		if !ok {
			continue
		}
		k := aggKey{port: p.LogicalPort, network: res.st.DisplayName(dp), direction: "egress"}
		v := agg[k]
		v[0] += float64(f.PacketCount)
		v[1] += float64(f.ByteCount)
		agg[k] = v
		nv := nodeAgg["egress"]
		nv[0] += float64(f.PacketCount)
		nv[1] += float64(f.ByteCount)
		nodeAgg["egress"] = nv
		if !e.cfg.TrafficChassisRollup {
			continue
		}
		net := netAgg[[2]string{k.network, "egress"}]
		net[0] += float64(f.PacketCount)
		net[1] += float64(f.ByteCount)
		netAgg[[2]string{k.network, "egress"}] = net
	}

	chassis := e.chassisLabel(res)
	for k, v := range agg {
		ch <- prometheus.MustNewConstMetric(e.trafficPkts, prometheus.CounterValue, v[0],
			"vm", chassis, "", k.port, k.network, k.direction)
		ch <- prometheus.MustNewConstMetric(e.trafficByts, prometheus.CounterValue, v[1],
			"vm", chassis, "", k.port, k.network, k.direction)
	}
	for dir, v := range nodeAgg {
		ch <- prometheus.MustNewConstMetric(e.vmChassisPkts, prometheus.CounterValue, v[0],
			chassis, dir)
		ch <- prometheus.MustNewConstMetric(e.vmChassisByts, prometheus.CounterValue, v[1],
			chassis, dir)
	}
	n := len(agg)*2 + len(nodeAgg)*2
	if e.cfg.TrafficChassisRollup {
		for k, v := range netAgg {
			ch <- prometheus.MustNewConstMetric(e.netPkts, prometheus.CounterValue, v[0],
				"vm", chassis, k[0], k[1])
			ch <- prometheus.MustNewConstMetric(e.netByts, prometheus.CounterValue, v[1],
				"vm", chassis, k[0], k[1])
		}
		n += len(netAgg) * 2
	}
	return n
}

// emitVMInfo emits the VM port info gauge for the ports bound to this
// chassis (info is user-facing inventory; each chassis reports only its own
// ports so the union across chassis covers every port exactly once) and
// returns the emitted series count.
func (e *Exporter) emitVMInfo(ch chan<- prometheus.Metric, res *scrapeResult, chassis string) int {
	// SB churn (LSP delete/recreate) can transiently duplicate logical_port
	// across rows; a duplicate label set would reject the whole scrape, so
	// keep exactly one row per port — DETERMINISTICALLY: the PortByUUID
	// map iteration order must not decide the winner, or the labels
	// would flap between scrapes as the churn rows come and go. Preference:
	// CMS-specific tiebreak via e.cms.PreferVMInfoPort, then the lowest UUID.
	type vmInfoCand struct {
		uuid string
		p    *state.Port
		dp   *state.Datapath
	}
	best := map[string]vmInfoCand{}
	wins := func(a, b vmInfoCand) bool { // does a win over b?
		if cmp := e.cms.PreferVMInfoPort(a.p, b.p); cmp != 0 {
			return cmp > 0
		}
		return a.uuid < b.uuid
	}
	for uuid, p := range res.st.PortByUUID {
		if p.Type != "" || !res.st.IsLocalPort(p) {
			continue
		}
		dp := res.st.Datapaths[p.DPKey]
		if dp == nil || dp.Type != "logical-switch" {
			continue
		}
		c := vmInfoCand{uuid: uuid, p: p, dp: dp}
		if prev, ok := best[p.LogicalPort]; !ok || wins(c, prev) {
			best[p.LogicalPort] = c
		}
	}
	n := 0
	for _, c := range best {
		vals := make([]string, 0, 4+len(e.cms.Labels().VMPortInfo))
		vals = append(vals,
			chassis,
			c.p.LogicalPort,
			res.st.DisplayName(c.dp),
			strings.Join(res.st.PortAddresses(c.p), ","),
		)
		vals = append(vals, e.cms.VMPortInfoValues(c.p)...)
		ch <- prometheus.MustNewConstMetric(e.vmInfo, prometheus.GaugeValue, 1, vals...)
		n++
	}
	return n
}

func hasLogicalRouterDP(st *state.State) bool {
	for _, dp := range st.Datapaths {
		if dp.Type == "logical-router" {
			return true
		}
	}
	return false
}

// warnFIPInventoryEmpty guards against the silent parser degradation: the
// strict SB Logical_Flow parser yields zero FIPs if a future OVN changes the
// northd action or match formats, while up{section="fip"} stays 1 (it
// reflects OF/SB health only) and series_emitted{section="fip"} merely
// drops to 0 — nothing would log it. The design plan promised "0 FIP + warn
// (no quiet degradation)", so the condition (flag on, section healthy, empty
// inventory) logs a WARN — deduped to once per episode (fipEmptyRecovered
// clears the flag once the inventory is non-empty again on a healthy
// scrape, see fipDetectRecovered): a legitimately FIP-free landscape must
// not warn on every scrape.
//
// In addition, every OVN logical router carries default lr_in_dnat /
// lr_out_snat flows even when zero FIPs are configured, so RawLFRows == 0
// while logical routers exist catches a server-side monitor_cond where filter
// malfunction (e.g. AND semantics on an exotic OVSDB build or missing
// external_ids:stage-name) separately via fipZeroLFWarned.
func (e *Exporter) warnFIPInventoryEmpty(res *scrapeResult) {
	if !e.cfg.FIPEnabled || !res.fipROK || res.st == nil {
		return
	}
	if len(res.st.FIPs) != 0 {
		// Condition resolved: reset the dedup so a later empty episode
		// warns again.
		e.fipZeroLFRecovered(res.st.RawLFRows)
		e.fipEmptyRecovered()
		return
	}
	if res.st.RawLFRows > 0 {
		e.fipZeroLFRecovered(res.st.RawLFRows)
	} else if hasLogicalRouterDP(res.st) {
		e.logMu.Lock()
		zeroWarned := e.fipZeroLFWarned
		if !zeroWarned && e.logger != nil {
			e.fipZeroLFWarned = true
		}
		e.logMu.Unlock()
		if !zeroWarned && e.logger != nil {
			e.logger.Printf("[warn] SB Logical_Flow monitor/select returned 0 rows while logical routers exist — server-side monitor_cond where filter may have used AND semantics or external_ids:stage-name is absent; per-FIP metrics will be empty (check ovn_port_metrics_sb_objects{type=\"logical_flow\"} or disable --cache.sb-monitor)")
		}
	}
	e.logMu.Lock()
	warned := e.fipEmptyWarned
	if !warned && e.logger != nil {
		e.fipEmptyWarned = true
	}
	e.logMu.Unlock()
	if !warned && e.logger != nil {
		e.logger.Printf("[warn] per-FIP inventory is empty while the section is healthy (up=1) — parser found no dnat+snat pairs in SB Logical_Flow (raw_lf_rows=%d); check OVN version / northd action format compatibility", res.st.RawLFRows)
	}
}

// emitFIPInfo emits the floating-ip entry point inventory for the ports
// bound to this chassis (the fleet-wide union covers every bound entry
// point once, mirroring emitVMInfo). FIPs whose logical address is not
// carried by any local port are reported by the chassis where their port
// lives; an unassociated FIP has no port and emits nothing here.
// Virtual VIP ports (e.g. Octavia / keepalived) are never bound themselves:
// they are reported from the chassis that realizes them (the virtual
// binding's chassis column, else the first bound parent), so the union
// still covers them exactly once.
func (e *Exporter) emitFIPInfo(ch chan<- prometheus.Metric, res *scrapeResult, chassis string) int {
	type fipInfoKey struct {
		router, fip, logicalIP, port string
	}
	seen := map[fipInfoKey]bool{}
	n := 0
	for _, fip := range res.st.FIPs {
		for _, p := range res.st.FIPPortCandidates(fip) {
			var local bool
			switch p.Type {
			case "virtual":
				vc := res.st.VirtualPortChassis(p)
				local = vc != "" && vc == res.st.ChassisID
			case "":
				local = res.st.IsLocalPort(p)
			}
			if !local {
				continue
			}
			k := fipInfoKey{
				router:    fip.RouterName,
				fip:       fip.ExternalIP,
				logicalIP: fip.LogicalIP,
				port:      p.LogicalPort,
			}
			if seen[k] {
				continue
			}
			seen[k] = true
			vals := make([]string, 0, 5+len(e.cms.Labels().FIPInfo))
			vals = append(vals,
				chassis,
				fip.RouterName,
				fip.ExternalIP,
				fip.LogicalIP,
				p.LogicalPort,
			)
			vals = append(vals, e.cms.FIPInfoValues(p)...)
			ch <- prometheus.MustNewConstMetric(e.fipInfo, prometheus.GaugeValue, 1, vals...)
			n++
		}
	}
	return n
}

// emitFIPRouter emits the per-FIP traffic (distributed router vantage):
// counters of the router-pipeline flows that match a FIP directly.
// Ingress (direction "ingress"): the FIP ingress table (lr_in_unsnat —
// auto-detected, see fiptables_detect.go) flows with an exact
// ip4.dst == FIP match. Egress: the FIP egress table (lr_out_undnat) flows
// with an exact ip4.src == the FIP's internal address match (the reverse
// map from the Logical_Flow inventory resolves it). unsnat/undnat capture
// the FULL bidirectional traffic: measured live, a dnat_and_snat FIP's
// reply packets are conntrack-rewritten at undnat and NEVER reach the snat
// commit table (n_packets=0 there), while unsnat sees every inbound packet
// to the FIP external IP — the dnat/snat commit tables alone miss the
// reply half. Flows are attributed to the router
// datapath via the metadata match, so a shared logical/external address
// across routers never cross-counts. The count closure applies the same
// flow-shape discipline as detectFIPTables/countFIPMatchedFlows — no
// conjunction-auxiliary flows, metadata must be present, and ONLY the bare
// ct(...,nat) translation shape counts: detector, vanish probe and emitter
// accept exactly the same shapes, so commit-shaped flows (nat(src/dst=...))
// that migrate into a renumbered table during the 3-scrape vanish grace
// window are never emitted as FIP traffic. Returns the emitted series count.
func (e *Exporter) emitFIPRouter(ch chan<- prometheus.Metric, res *scrapeResult, chassis string) int {
	type fipKey struct {
		router, fip, direction, cmsKey string
	}
	type fipAgg struct {
		pkts, byts float64
		cmsVals    []string
	}
	agg := map[fipKey]fipAgg{}
	// CMS traffic values are resolved once per FIP up front (a full
	// FIPPortCandidates walk inside the loop below would be O(flows*FIPs));
	// indexed by the FIP inventory index.
	cmsValsByFIP := make([][]string, len(res.st.FIPs))
	cmsKeysByFIP := make([]string, len(res.st.FIPs))
	for i, fip := range res.st.FIPs {
		vals := e.cms.FIPTrafficValues(res.st, fip)
		cmsValsByFIP[i] = vals
		cmsKeysByFIP[i] = strings.Join(vals, "\x00")
	}
	count := func(flows []ofclient.FlowStat, direction string) {
		ingress := direction == "ingress"
		for i := range flows {
			f := &flows[i]
			meta, indexes, ok := fipFlowRouterMatches(f, res.st, ingress)
			if !ok {
				continue
			}
			for _, idx := range indexes {
				fip := res.st.FIPs[idx]
				if fip.RouterDPKey != meta {
					// Same address on a different router: this flow
					// belongs to the router the metadata points at.
					continue
				}
				k := fipKey{
					router:    fip.RouterName,
					fip:       fip.ExternalIP,
					direction: direction,
					cmsKey:    cmsKeysByFIP[idx],
				}
				v := agg[k]
				v.pkts += float64(f.PacketCount)
				v.byts += float64(f.ByteCount)
				if v.cmsVals == nil {
					v.cmsVals = cmsValsByFIP[idx]
				}
				agg[k] = v
			}
		}
	}
	count(res.fipDnat, "ingress")
	count(res.fipSnat, "egress")
	for k, v := range agg {
		vals := make([]string, 0, 4+len(v.cmsVals))
		vals = append(vals, chassis, k.router, k.fip, k.direction)
		vals = append(vals, v.cmsVals...)
		ch <- prometheus.MustNewConstMetric(e.fipPkts, prometheus.CounterValue, v.pkts, vals...)
		ch <- prometheus.MustNewConstMetric(e.fipByts, prometheus.CounterValue, v.byts, vals...)
	}
	return len(agg) * 2
}
