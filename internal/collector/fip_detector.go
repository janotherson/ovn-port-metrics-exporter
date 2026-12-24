// SPDX-License-Identifier: Apache-2.0

package collector

import (
	"fmt"
	"log/slog"
	"time"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/config"
	"github.com/janotherson/ovn-port-metrics-exporter/internal/ofclient"
)

const (
	warnKeyFIPEmpty          = "fip:empty"
	warnKeyFIPZeroLF         = "fip:zero_lf"
	warnKeyFIPNoMatches      = "fip:no_matches"
	warnKeyFIPReserved       = "fip:reserved"
	warnKeyFIPAmbiguous      = "fip:ambiguous"
	warnKeyFIPOverrideCommit = "fip:override_commit"
)

// fipDetector holds the stateful FIP table auto-detection machine
// (--of.table.fip-* left at 0). All fields are owned by the single active
// doScrape call.
type fipDetector struct {
	detected       *[2]uint8
	prevPair       *[2]uint8
	vanish         int
	noInv          bool
	nextProbe      time.Time
	probeFails     int
	probeDegraded  bool
	lastTableFlows map[uint8]uint32
}

// scheduleProbeBackoff advances the exponential cooldown before the next
// all-tables auto-detection probe (1m, 2m, 4m, 8m, capped at 15m). degraded
// distinguishes healthy NoMatches (up=1 during cooldown) from broken
// Ambiguous/collision/dump failures (up=0 during cooldown).
func (d *fipDetector) scheduleProbeBackoff(degraded bool) {
	d.probeDegraded = degraded
	if fipDetectBackoffBase <= 0 {
		return
	}
	shift := d.probeFails
	if shift > 10 {
		shift = 10
	}
	delay := fipDetectBackoffBase << shift
	if fipDetectBackoffMax > 0 && delay > fipDetectBackoffMax {
		delay = fipDetectBackoffMax
	}
	d.nextProbe = time.Now().Add(delay)
	d.probeFails++
}

func (d *fipDetector) clearProbeBackoff() {
	d.nextProbe = time.Time{}
	d.probeFails = 0
	d.probeDegraded = false
}

// noteTableStats watches OFPST_TABLE occupancy changes while auto-detection is
// backed off: if any non-reserved logical-pipeline table transitions 0 -> >0
// (or any active count changes while degraded), the probe backoff is cleared so
// the next scrape re-probes immediately instead of waiting for the cooldown.
func (d *fipDetector) noteTableStats(ts []ofclient.TableStat, phyToLog, logToPhy uint8) {
	if len(ts) == 0 {
		return
	}
	cur := make(map[uint8]uint32, len(ts))
	for _, s := range ts {
		if s.TableID < 8 || s.TableID > 63 ||
			s.TableID == phyToLog || s.TableID == logToPhy {
			continue
		}
		if s.ActiveCount > 0 {
			cur[s.TableID] = s.ActiveCount
		}
	}
	if !d.nextProbe.IsZero() && d.lastTableFlows != nil {
		reset := false
		for t, n := range cur {
			prev := d.lastTableFlows[t]
			if prev == 0 && n > 0 {
				reset = true
				break
			}
			if d.probeDegraded && prev != n {
				reset = true
				break
			}
		}
		if !reset && d.probeDegraded {
			for t := range d.lastTableFlows {
				if cur[t] == 0 {
					reset = true
					break
				}
			}
		}
		if reset {
			d.nextProbe = time.Time{}
			d.probeFails = 0
		}
	}
	d.lastTableFlows = cur
}

// resolvedTables resolves the FIP dump shape for this scrape: explicit
// --of.table.fip-dnat/--of.table.fip-snat flags win, otherwise the cached pair
// is served until it vanishes. Suppressed no-inventory or active backoff dumps
// nothing.
func (d *fipDetector) resolvedTables(cfg *config.Config) ([2]uint8, fipDumpMode) {
	if cfg.TableFIPDnat != 0 || cfg.TableFIPSnat != 0 {
		return [2]uint8{cfg.TableFIPDnat, cfg.TableFIPSnat}, fipDumpTables
	}
	if d.noInv {
		return [2]uint8{}, fipDumpNone
	}
	if d.detected != nil {
		return *d.detected, fipDumpTables
	}
	if !d.nextProbe.IsZero() && time.Now().Before(d.nextProbe) {
		return [2]uint8{}, fipDumpNone
	}
	return [2]uint8{}, fipDumpAll
}

// detectWithCounts runs table detection on one all-tables dump, updates the
// cached pair, and fills the scrape result.
func (d *fipDetector) detectWithCounts(cfg *config.Config, res *scrapeResult, flows []ofclient.FlowStat, counts map[uint8]int, warns *warnTracker, logger *slog.Logger) {
	dnat, snat, out := detectFIPTables(flows, res.st)
	switch out {
	case fipDetectOK:
	case fipDetectNoInventory:
		d.clearProbeBackoff()
		d.noInv = true
		return
	case fipDetectNoMatches:
		d.scheduleProbeBackoff(false)
		warns.WarnOnce(warnKeyFIPNoMatches, func() {
			if logger != nil {
				logger.Warn("fip table auto-detection: no FIP flows realized on this chassis (SB inventory non-empty; the FIP router may be realized on other nodes); re-probing with backoff")
			}
		})
		return
	default:
		res.fipROK = false
		d.scheduleProbeBackoff(true)
		warns.WarnOnce(warnKeyFIPAmbiguous, func() {
			if logger != nil {
				logger.Warn("fip table auto-detection is ambiguous: flows matching the SB FIP inventory with a bare-nat ct action DO exist, but one table won both roles (ingress and egress resolved to the same table) — not emitting fip this scrape; check the router pipeline on the bridge or pin --of.table.fip-dnat/--of.table.fip-snat explicitly")
			}
		})
		return
	}
	if fipPairCollides(dnat, snat, cfg.TablePhyToLog, cfg.TableLogToPhy) {
		res.fipROK = false
		d.scheduleProbeBackoff(true)
		warns.WarnOnce(warnKeyFIPReserved, func() {
			if logger != nil {
				logger.Warn(fmt.Sprintf("fip table auto-detection resolved to a reserved table pair %d/%d (--of.table.phy-to-log/--of.table.log-to-phy or table 0/65 by default) — per-table series would collide with the ordinary scrape families; not emitting fip this scrape; check --of.table.phy-to-log/--of.table.log-to-phy or pin --of.table.fip-dnat/--of.table.fip-snat to the true non-colliding lr_in_unsnat/lr_out_undnat tables", dnat, snat))
			}
		})
		return
	}
	d.noInv = false
	d.clearProbeBackoff()
	d.lastTableFlows = nil
	old := d.prevPair
	if old == nil {
		old = d.detected
	}
	d.prevPair = nil
	d.detected = &[2]uint8{dnat, snat}
	res.fipTablesResolved = true
	warns.ClearAny([]string{warnKeyFIPNoMatches, warnKeyFIPReserved, warnKeyFIPAmbiguous}, func() {
		if logger != nil {
			logger.Info("fip table auto-detection recovered (tables resolved)")
		}
	})
	res.fipDnatT, res.fipSnatT = dnat, snat
	res.fipDnat = flowsByTable(flows, dnat)
	res.fipSnat = flowsByTable(flows, snat)
	if counts != nil {
		res.fipDnatFlowCount = counts[dnat]
		res.fipSnatFlowCount = counts[snat]
		res.fipFlowCountsSet = true
	}
	switch {
	case old != nil && ((*old)[0] != dnat || (*old)[1] != snat):
		if logger != nil {
			logger.Warn(fmt.Sprintf("fip tables changed: %d/%d -> %d/%d (ovn-controller reprogrammed the router pipeline; auto-detection followed)",
				(*old)[0], (*old)[1], dnat, snat))
		}
	case old == nil:
		if logger != nil {
			logger.Info(fmt.Sprintf("fip tables auto-detected: ingress(unsnat)=%d egress(undnat)=%d", dnat, snat))
		}
	}
}

// noteMatched updates the silent-vanish re-detection state for a scrape served
// from the cached pair (auto mode only).
func (d *fipDetector) noteMatched(cfg *config.Config, res *scrapeResult) {
	if cfg.TableFIPDnat != 0 || cfg.TableFIPSnat != 0 {
		return
	}
	if len(res.st.FIPs) == 0 {
		d.vanish = 0
		return
	}
	if dnatN, snatN := countFIPMatchedFlows(res.fipDnat, res.fipSnat, res.st); dnatN > 0 && snatN > 0 {
		d.vanish = 0
		return
	}
	d.vanish++
	if d.vanish < 3 {
		return
	}
	d.prevPair = d.detected
	d.detected = nil
	d.vanish = 0
}

// noteInventory re-arms the suppressed all-tables dump once the SB FIP
// inventory is non-empty again.
func (d *fipDetector) noteInventory(res *scrapeResult, logger *slog.Logger) {
	if !d.noInv || res.st == nil || len(res.st.FIPs) == 0 {
		return
	}
	d.noInv = false
	d.clearProbeBackoff()
	if logger != nil {
		logger.Info("per-FIP inventory is non-empty again; fip table re-detection resumes on the next scrape")
	}
}

// Exporter delegation helpers preserving a concise call surface.
func (e *Exporter) fipNoteTableStats(ts []ofclient.TableStat) {
	e.fip.noteTableStats(ts, e.cfg.TablePhyToLog, e.cfg.TableLogToPhy)
}

func (e *Exporter) fipResolvedTables() ([2]uint8, fipDumpMode) {
	return e.fip.resolvedTables(e.cfg)
}

func (e *Exporter) fipDetect(res *scrapeResult, flows []ofclient.FlowStat) {
	e.fip.detectWithCounts(e.cfg, res, flows, nil, &e.warns, e.logger)
}

func (e *Exporter) fipDetectWithCounts(res *scrapeResult, flows []ofclient.FlowStat, counts map[uint8]int) {
	e.fip.detectWithCounts(e.cfg, res, flows, counts, &e.warns, e.logger)
}

func (e *Exporter) fipNoteMatched(res *scrapeResult) {
	e.fip.noteMatched(e.cfg, res)
}

func (e *Exporter) fipNoteInventory(res *scrapeResult) {
	e.fip.noteInventory(res, e.logger)
}

func (e *Exporter) warnFIPDetectNoMatches() {
	e.warns.WarnOnce(warnKeyFIPNoMatches, func() {
		if e.logger != nil {
			e.logger.Warn("fip table auto-detection: no FIP flows realized on this chassis (SB inventory non-empty; the FIP router may be realized on other nodes); re-probing with backoff")
		}
	})
}

// checkOverrideCommitTables warns once per episode when explicit
// --of.table.fip-dnat/--of.table.fip-snat flags point at commit tables
// (lr_in_dnat/lr_out_snat) whose NAT(src/dst=...) flows are filtered out by
// emitFIPRouter, causing silent zero-series emission.
func (e *Exporter) checkOverrideCommitTables(res *scrapeResult) {
	if (e.cfg.TableFIPDnat == 0 && e.cfg.TableFIPSnat == 0) || !res.fipROK || res.st == nil || len(res.st.FIPs) == 0 {
		return
	}
	dnatN, snatN := countFIPMatchedFlows(res.fipDnat, res.fipSnat, res.st)
	if dnatN > 0 || snatN > 0 {
		e.warns.Clear(warnKeyFIPOverrideCommit, nil)
		return
	}
	hasCommitMatch := func(flows []ofclient.FlowStat, ingress bool) bool {
		for i := range flows {
			f := &flows[i]
			if f.Match.HasConjID() || !f.HasNAT || (!f.NATSrc && !f.NATDst) {
				continue
			}
			meta, hasMeta := f.Match.Metadata()
			if !hasMeta {
				continue
			}
			dp := res.st.Datapaths[meta]
			if dp == nil || dp.Type != "logical-router" {
				continue
			}
			var idxs []int
			if ingress {
				if ip, ok := f.Match.IPDst(); ok {
					idxs = res.st.FIPsByExternalIP[ip]
				}
			} else {
				if ip, ok := f.Match.IPSrc(); ok {
					idxs = res.st.FIPsByLogicalIP[ip]
				}
			}
			for _, idx := range idxs {
				if res.st.FIPs[idx].RouterDPKey == meta {
					return true
				}
			}
		}
		return false
	}
	if !hasCommitMatch(res.fipDnat, true) && !hasCommitMatch(res.fipSnat, false) {
		return
	}
	e.warns.WarnOnce(warnKeyFIPOverrideCommit, func() {
		if e.logger != nil {
			e.logger.Warn(fmt.Sprintf("explicit --of.table.fip-dnat=%d / --of.table.fip-snat=%d matched commit-shaped NAT flows (lr_in_dnat/lr_out_snat) and 0 bare-nat flows — emitting zero FIP traffic series with up=1; remove the overrides to use 0/0 auto-detection or point them at the pre-NAT lr_in_unsnat/lr_out_undnat tables (13/46 on OVN 24.03, 13/49 on OVN 26.03)",
				e.cfg.TableFIPDnat, e.cfg.TableFIPSnat))
		}
	})
}

// warnFIPInventoryEmpty guards against silent parser degradation: when FIP is
// enabled and healthy with an empty inventory, log a warning once per episode.
// Also catches server-side monitor_cond filtering returning 0 Logical_Flow rows
// while logical routers exist.
func (e *Exporter) warnFIPInventoryEmpty(res *scrapeResult) {
	if !e.cfg.FIPEnabled || !res.fipROK || res.st == nil {
		return
	}
	if len(res.st.FIPs) != 0 {
		e.warns.Clear(warnKeyFIPZeroLF, func() {
			if e.logger != nil {
				e.logger.Info(fmt.Sprintf("SB Logical_Flow filter recovered (received %d raw rows)", res.st.RawLFRows))
			}
		})
		e.warns.Clear(warnKeyFIPEmpty, func() {
			if e.logger != nil {
				e.logger.Info("per-FIP inventory recovered (non-empty)")
			}
		})
		return
	}
	if res.st.RawLFRows > 0 {
		e.warns.Clear(warnKeyFIPZeroLF, func() {
			if e.logger != nil {
				e.logger.Info(fmt.Sprintf("SB Logical_Flow filter recovered (received %d raw rows)", res.st.RawLFRows))
			}
		})
	} else if hasLogicalRouterDP(res.st) {
		e.warns.WarnOnce(warnKeyFIPZeroLF, func() {
			if e.logger != nil {
				e.logger.Warn("SB Logical_Flow monitor/select returned 0 rows while logical routers exist — server-side monitor_cond where filter may have used AND semantics or external_ids:stage-name is absent; per-FIP metrics will be empty (check ovn_port_metrics_sb_objects{type=\"logical_flow\"} or disable --cache.sb-monitor)")
			}
		})
	}
	e.warns.WarnOnce(warnKeyFIPEmpty, func() {
		if e.logger != nil {
			e.logger.Warn(fmt.Sprintf("per-FIP inventory is empty while the section is healthy (up=1) — parser found no dnat+snat pairs in SB Logical_Flow (raw_lf_rows=%d); check OVN version / northd action format compatibility", res.st.RawLFRows))
		}
	})
}
