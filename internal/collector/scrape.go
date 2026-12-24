// SPDX-License-Identifier: Apache-2.0

package collector

import (
	"context"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/ofclient"
	"github.com/janotherson/ovn-port-metrics-exporter/internal/state"
)

type scrapeFlight struct {
	done chan struct{}
	res  *scrapeResult
}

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
	recordOnce sync.Once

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
	// lr_in_unsnat (ingress, ip4.dst/ip6.dst == FIP) and lr_out_undnat
	// (egress, ip4.src/ip6.src == internal IP) — the resolved pair in fipDnatT/fipSnatT.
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
	completedAt time.Time
	durScrape   float64
	durOvnDB    float64
	durOVSDB    float64
	durOF65     float64
	durOF0      float64
	durOFPort   float64
	durOFTable  float64
	durOFAgg    float64
	durNetdev   float64
	durFIPDnat  float64
	durFIPSnat  float64
	sbDPs       int
	sbPorts     int
	sbLFRows    int
	sbFIPs      int
	sbLoaded    bool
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

// scrape executes a single-flight scrape with in-flight sharing and optional
// --scrape.coalesce TTL result reuse. Waiters canceling ctx leave the shared
// flight intact for all other callers.
func (e *Exporter) scrape(ctx context.Context) *scrapeResult {
	if ctx == nil {
		ctx = context.Background()
	}
	e.flightMu.Lock()
	if e.cfg.ScrapeCoalesce > 0 && e.lastRes != nil && time.Since(e.lastDone) < e.cfg.ScrapeCoalesce {
		res := e.lastRes
		e.flightMu.Unlock()
		return res
	}
	if e.inFlight != nil {
		f := e.inFlight
		e.flightMu.Unlock()
		select {
		case <-f.done:
			return f.res
		case <-ctx.Done():
			return nil
		}
	}
	f := &scrapeFlight{done: make(chan struct{})}
	e.inFlight = f
	e.flightMu.Unlock()

	published := false
	defer func() {
		if !published {
			e.flightMu.Lock()
			if e.inFlight == f {
				e.inFlight = nil
			}
			close(f.done)
			e.flightMu.Unlock()
		}
	}()

	res := e.doScrape(ctx)
	e.recordScrapeSideEffects(res)

	e.flightMu.Lock()
	f.res = res
	e.lastRes = res
	e.lastDone = time.Now()
	e.inFlight = nil
	close(f.done)
	published = true
	e.flightMu.Unlock()

	return res
}

// recordScrapeSideEffects updates warning state and scrape error counters
// exactly once per scrapeResult so coalesced requests never double-count or
// double-log.
func (e *Exporter) recordScrapeSideEffects(res *scrapeResult) {
	if res == nil {
		return
	}
	res.recordOnce.Do(func() {
		chassis := e.chassisLabel(res)
		e.warnFIPInventoryEmpty(res)
		e.warns.SyncSources(
			res.errs,
			func(source string, err error) {
				e.logger.Warn("scrape source failed", "source", source, "err", err)
			},
			func(source string) {
				e.logger.Info("scrape source recovered", "source", source)
			},
		)
		for source := range res.errs {
			e.scrapeErrs.WithLabelValues(chassis, source).Inc()
		}
	})
}

func (e *Exporter) emitScrape(ch chan<- prometheus.Metric, res *scrapeResult) {
	if res == nil {
		return
	}
	// Defensive: ensures synthetic scrapeResult values passed directly in unit
	// tests still record side effects once; no-op for results from scrape().
	e.recordScrapeSideEffects(res)

	chassis := e.chassisLabel(res)
	completed := res.completedAt
	if completed.IsZero() {
		completed = time.Now()
	}

	ch <- prometheus.MustNewConstMetric(e.scrapeDur, prometheus.GaugeValue, res.durScrape, chassis)
	ch <- prometheus.MustNewConstMetric(e.lastScrape, prometheus.GaugeValue, float64(completed.Unix()), chassis)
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

	e.scrapeErrs.Collect(ch)
}

func (e *Exporter) doScrape(parentCtx context.Context) *scrapeResult {
	// Detach from the initiating client's cancellation so one disconnected
	// client never poisons another waiter sharing this flight; bound the
	// cycle strictly by ScrapeBudget when configured.
	parent := context.WithoutCancel(parentCtx)
	ctx := parent
	cancel := func() {}
	if e.cfg.ScrapeBudget > 0 {
		ctx, cancel = context.WithTimeout(parent, e.cfg.ScrapeBudget)
	}
	defer cancel()

	res := &scrapeResult{errs: map[string]error{}, routerOK: true, vmOK: true, fipROK: true}
	start := time.Now()
	defer func() {
		res.completedAt = time.Now()
		res.durScrape = res.completedAt.Sub(start).Seconds()
	}()

	var wg sync.WaitGroup
	type timedErr struct {
		dur     float64
		err     error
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

	// Phase (goroutine): local OVS DB — chassis identity, ofport map, SSL
	// paths, and (unless explicit endpoint is set) external_ids:ovn-remote.
	var (
		ovs    *state.State
		ovsErr error
	)
	ovsDone := make(chan struct{})
	teOVS := run(func() error {
		defer close(ovsDone)
		st, err := e.loader.LoadOVS(ctx, e.cfg.Bridge, e.cfg.OvsRundir)
		ovs, ovsErr = st, err
		return err
	})

	traffic := e.trafficEnabled()
	explicitSB := state.ParseEndpoints(e.cfg.OvnSB)
	explicitNB := state.ParseEndpoints(e.cfg.OvnNB)
	var (
		teSB *timedErr
		sbSt *state.State
	)
	const sbMinBudgetLeft = 2 * time.Second
	sbLoad := func(sbEndpoints []string) error {
		st, err := e.loader.LoadSBContext(ctx, sbEndpoints, explicitNB)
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
	sbGate := func(eps []string) bool {
		monitorHealthy := e.cfg.CacheSBMonitor && e.loader.ReplicaHealthy()
		return !monitorHealthy && !e.loader.CacheFresh(eps, explicitNB) && !budgetAvailable(ctx, sbMinBudgetLeft)
	}
	if traffic {
		if len(explicitSB) > 0 {
			needsOVSTLS := !e.hasExplicitTLS() && (hasSSLEndpoint(explicitSB) || hasSSLEndpoint(explicitNB))
			if needsOVSTLS {
				te := &timedErr{}
				teSB = te
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-ovsDone
					t0 := time.Now()
					if ovsErr == nil {
						e.configureDiscoveredTLS(ovs, explicitSB, explicitNB)
					}
					if sbGate(explicitSB) {
						te.dur = time.Since(t0).Seconds()
						sk := skipSB()
						te.err, te.skipped = sk.err, true
						return
					}
					te.err = sbLoad(explicitSB)
					te.dur = time.Since(t0).Seconds()
				}()
			} else if sbGate(explicitSB) {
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
				<-ovsDone
				t0 := time.Now()
				if ovsErr != nil {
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
				e.configureDiscoveredTLS(ovs, eps, explicitNB)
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

	sess, sessErr := ofclient.OpenSessionContext(ctx, e.mgmtSock())
	if sessErr != nil {
		if e.cfg.RouterPortsEnabled || e.cfg.VMPortsEnabled {
			res.routerOK, res.vmOK = false, false
		}
		if e.cfg.FIPEnabled {
			res.fipROK = false
		}
		if e.trafficEnabled() {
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
		f65               []ofclient.FlowStat
		f0                []ofclient.FlowStat
		fipDnat           []ofclient.FlowStat
		fipSnat           []ofclient.FlowStat
		fipAll            []ofclient.FlowStat
		fipAllTableCounts map[uint8]int
		agg               ofclient.AggregateStat
		ps                []ofclient.PortStat
		ts                []ofclient.TableStat
	)
	var te65, te0, teAgg, tePort, teTable, teFipDnat, teFipSnat, teFipAll *timedErr
	fipTables, fipMode := e.fipResolvedTables()
	if e.cfg.FIPEnabled && fipMode == fipDumpNone && !e.fip.noInv && e.fip.probeDegraded {
		res.fipROK = false
	}

	if sessErr == nil {
		defer sess.Close()
		if e.cfg.OfPortStatsEnabled {
			res.portRan = true
			tePort = run(func() error {
				var err error
				ps, err = sess.DumpPortStatsContext(ctx)
				return err
			})
		}
		if e.cfg.OfTableStatsEnabled {
			res.tableRan = true
			teTable = run(func() error {
				var err error
				ts, err = sess.DumpTableStatsContext(ctx)
				return err
			})
		}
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
			}
		}
		if e.cfg.OfAggregateEnabled {
			res.aggRan = true
			teAgg = run(func() error {
				var err error
				agg, err = sess.DumpAggregateStatsContext(ctx)
				return err
			})
		}
	}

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

	res.durOVSDB = teOVS.dur
	if teOVS.err != nil {
		res.errs["ovsdb"] = teOVS.err
		res.routerOK, res.vmOK = false, false
		res.fipROK = false
	} else {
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
			st := sbSt.Clone()
			if ovs != nil {
				st.MergeOVS(ovs)
			}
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
				e.logger.Debug("table dumped", "table", e.cfg.TableLogToPhy, "flows", len(f65), "clone", clone)
			}
		}
	}
	if te0 != nil {
		res.durOF0 = te0.dur
		if te0.err != nil {
			res.errs[fmt.Sprintf("of-table-%d", e.cfg.TablePhyToLog)] = te0.err
			res.vmOK = false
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
			e.fip.scheduleProbeBackoff(true)
		} else {
			res.fipAllOK = true
			if res.st != nil {
				e.fipDetectWithCounts(res, fipAll, fipAllTableCounts)
			}
		}
	}
	if fipMode == fipDumpTables && res.fipROK && res.st != nil {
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
