// Package collector implements the Prometheus collector that joins
// OpenFlow flow statistics with OVN SB metadata.
//
// SPDX-License-Identifier: Apache-2.0
package collector

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/config"
	"github.com/janotherson/ovn-port-metrics-exporter/internal/ofclient"
	"github.com/janotherson/ovn-port-metrics-exporter/internal/ovsdbclient"
	"github.com/janotherson/ovn-port-metrics-exporter/internal/state"
)

// Exporter is the top-level Prometheus collector.
type Exporter struct {
	cfg    *config.Config
	logger *slog.Logger
	debug  bool
	cms    state.CMS
	loader *state.Loader

	// Warn deduplication for scrape sources and FIP episode-scoped warnings.
	warns warnTracker

	// FIP table auto-detection state (--of.table.fip-* left at 0). Touched
	// only by the single active doScrape execution.
	fip fipDetector

	// In-flight single-flight sharing and optional TTL coalescing state.
	flightMu sync.Mutex
	inFlight *scrapeFlight
	lastRes  *scrapeResult
	lastDone time.Time

	// Non-blocking background warmup lifecycle (started by Start, stopped by Close).
	startOnce   sync.Once
	startCtx    context.Context
	startCancel context.CancelFunc
	startWG     sync.WaitGroup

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

// New builds the exporter without spawning background warmup goroutines; call
// Start explicitly in the daemon to begin warmup.
func New(cfg *config.Config, logger *slog.Logger) *Exporter {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	cmsName := cfg.CMS
	if cmsName == "" {
		cmsName = "none"
	}
	cms, err := state.NewCMS(cmsName)
	if err != nil {
		logger.Warn("invalid CMS profile; defaulting to \"none\"", "err", err)
		cms, _ = state.NewCMS("none")
	}
	loader := state.NewLoaderWithLogger(cfg.CacheSBTTL, logger)
	labels := cms.Labels()
	loader.CMS = cms
	loader.MonitorEnabled = cfg.CacheSBMonitor
	loader.SelectFallback = cfg.CacheSBSelectFallback
	loader.EndpointOrder = cfg.SBEndpointOrder
	loader.FIPEnabled = cfg.FIPEnabled
	loader.OmitVIFs = !cfg.VMPortsEnabled && !cfg.FIPEnabled && !cfg.OfPortStatsEnabled
	loader.NeedPortMAC = (cfg.RouterPortsEnabled || cfg.VMPortsEnabled) && cms.Name() == "none"

	if cfg.OvnSSLCA != "" || cfg.OvnSSLCert != "" || cfg.OvnSSLKey != "" {
		tlsCfg, err := ovsdbclient.LoadTLSConfig(cfg.OvnSSLCA, cfg.OvnSSLCert, cfg.OvnSSLKey)
		if err != nil {
			logger.Warn("ovn sb: failed to load explicit TLS config", "err", err)
			loader.SetTLSConfig(nil)
		} else {
			loader.SetTLSConfig(tlsCfg)
		}
	}
	if cfg.CacheSBMonitor && cfg.OvnNB != "" {
		// The monitor fast path (and the replica itself) is skipped when NB
		// endpoints are configured — the NB router-port map is only built by
		// the select path. Flag stays inert; warn so the operator notices.
		logger.Warn("ovn sb: --cache.sb-monitor has no effect while --ovn.nb-endpoint is set (NB router-port map requires the select path)")
	}
	startCtx, startCancel := context.WithCancel(context.Background())
	e := &Exporter{
		cfg:         cfg,
		logger:      logger,
		debug:       cfg.LogLevel == "debug",
		cms:         cms,
		loader:      loader,
		startCtx:    startCtx,
		startCancel: startCancel,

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
				"ingress table (lr_in_unsnat) matching ip4.dst/ip6.dst == FIP; direction=egress: "+
				"flows in the FIP egress table (lr_out_undnat) matching ip4.src/ip6.src == the "+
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

func (e *Exporter) trafficEnabled() bool {
	return e.cfg.RouterPortsEnabled || e.cfg.VMPortsEnabled || e.cfg.FIPEnabled
}

func (e *Exporter) hasExplicitTLS() bool {
	return e.cfg.OvnSSLCA != "" || e.cfg.OvnSSLCert != "" || e.cfg.OvnSSLKey != ""
}

func hasSSLEndpoint(eps []string) bool {
	for _, ep := range eps {
		if strings.HasPrefix(ep, "ssl:") {
			return true
		}
	}
	return false
}

func (e *Exporter) configureDiscoveredTLS(ovs *state.State, sbEndpoints, nbEndpoints []string) {
	if e.hasExplicitTLS() || ovs == nil {
		return
	}
	if !hasSSLEndpoint(sbEndpoints) && !hasSSLEndpoint(nbEndpoints) {
		return
	}
	if err := e.loader.ConfigureDiscoveredTLS(ovs.OvnSSLCA, ovs.OvnSSLCert, ovs.OvnSSLKey); err != nil {
		e.warns.WarnOnce("ovs-tls-discover", func() {
			e.logger.Warn("ovn sb: failed to load OVS-discovered TLS config", "err", err)
		})
		return
	}
	e.warns.Clear("ovs-tls-discover", nil)
}

// Start launches a single non-blocking background warmup goroutine when
// traffic sections are enabled. Calling Start multiple times is a no-op.
func (e *Exporter) Start() {
	e.startOnce.Do(func() {
		if !e.trafficEnabled() {
			return
		}
		e.startWG.Add(1)
		go func() {
			defer e.startWG.Done()
			e.warmup()
		}()
	})
}

func (e *Exporter) warmup() {
	explicitSB := state.ParseEndpoints(e.cfg.OvnSB)
	nbEps := state.ParseEndpoints(e.cfg.OvnNB)
	if e.cfg.CacheSBMonitor && len(nbEps) == 0 {
		if len(explicitSB) > 0 {
			if !e.hasExplicitTLS() && hasSSLEndpoint(explicitSB) {
				delay := 500 * time.Millisecond
				for attempt := 0; attempt < 3 && e.startCtx.Err() == nil; attempt++ {
					if ovs, err := e.loadOVSWarmup(); err == nil {
						e.configureDiscoveredTLS(ovs, explicitSB, nil)
						break
					}
					if attempt == 2 {
						break
					}
					timer := time.NewTimer(delay)
					select {
					case <-e.startCtx.Done():
						timer.Stop()
						return
					case <-timer.C:
					}
					delay *= 2
				}
			}
			if e.startCtx.Err() != nil {
				return
			}
			e.loader.WarmMonitor(explicitSB)
			return
		}
		// Auto-discover SB endpoints from local OVS, retrying briefly while
		// startCtx is alive if OVS is not yet ready.
		delay := 500 * time.Millisecond
		for attempt := 0; attempt < 5 && e.startCtx.Err() == nil; attempt++ {
			ovs, err := e.loadOVSWarmup()
			if err == nil {
				eps := ovs.SBEndpoints()
				if len(eps) > 0 {
					e.configureDiscoveredTLS(ovs, eps, nil)
					e.loader.WarmMonitor(eps)
					return
				}
			}
			if attempt == 4 {
				return
			}
			timer := time.NewTimer(delay)
			select {
			case <-e.startCtx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			if delay < 2*time.Second {
				delay *= 2
			}
		}
		return
	}

	warmCtx := e.startCtx
	cancel := func() {}
	if e.cfg.ScrapeBudget > 0 {
		warmCtx, cancel = context.WithTimeout(e.startCtx, e.cfg.ScrapeBudget)
	}
	defer cancel()

	ovs, ovsErr := e.loader.LoadOVS(warmCtx, e.cfg.Bridge, e.cfg.OvsRundir)
	sbEps := explicitSB
	if len(sbEps) == 0 && ovsErr == nil {
		sbEps = ovs.SBEndpoints()
	}
	if len(sbEps) == 0 || e.startCtx.Err() != nil {
		return
	}
	if ovsErr == nil {
		e.configureDiscoveredTLS(ovs, sbEps, nbEps)
	}
	_, _ = e.loader.LoadSBContext(warmCtx, sbEps, nbEps)
}

func (e *Exporter) loadOVSWarmup() (*state.State, error) {
	warmCtx := e.startCtx
	cancel := func() {}
	if e.cfg.ScrapeBudget > 0 {
		warmCtx, cancel = context.WithTimeout(e.startCtx, e.cfg.ScrapeBudget)
	}
	defer cancel()
	return e.loader.LoadOVS(warmCtx, e.cfg.Bridge, e.cfg.OvsRundir)
}

// Ready reports whether the exporter is ready to serve traffic scrapes. When
// all traffic sections are disabled, it is immediately ready.
func (e *Exporter) Ready() bool {
	if !e.trafficEnabled() {
		return true
	}
	return e.loader.ReplicaHealthy() || e.loader.HasSnapshot()
}

// Close stops background warmup, waits for it to finish, and releases
// long-lived background resources owned by the exporter.
func (e *Exporter) Close() {
	if e.startCancel != nil {
		e.startCancel()
	}
	e.startWG.Wait()
	e.loader.Close()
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

// Collect implements prometheus.Collector.
func (e *Exporter) Collect(ch chan<- prometheus.Metric) {
	e.CollectWithContext(context.Background(), ch)
}

// CollectWithContext runs a scrape scoped to ctx (for waiting on an in-flight
// flight) and emits the collected metrics to ch.
func (e *Exporter) CollectWithContext(ctx context.Context, ch chan<- prometheus.Metric) {
	if res := e.scrape(ctx); res != nil {
		e.emitScrape(ch, res)
	}
}

type ctxCollector struct {
	exp *Exporter
	ctx context.Context
}

func (c ctxCollector) Describe(ch chan<- *prometheus.Desc) { c.exp.Describe(ch) }
func (c ctxCollector) Collect(ch chan<- prometheus.Metric) { c.exp.CollectWithContext(c.ctx, ch) }

// CollectorFor returns a lightweight prometheus.Collector adapter that calls
// CollectWithContext with ctx.
func (e *Exporter) CollectorFor(ctx context.Context) prometheus.Collector {
	if ctx == nil {
		ctx = context.Background()
	}
	return ctxCollector{exp: e, ctx: ctx}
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
