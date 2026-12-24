// SPDX-License-Identifier: Apache-2.0

package collector

import (
	"strconv"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/state"
)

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

// emitPortStats emits per-interface counters (OFPST_PORT). Interfaces are
// labeled with their OVS Interface.name; ports missing from the local OVS
// DB snapshot fall back to "ofport:<N>". Logical identity is attached where
// resolvable: VIF taps via iface-id, localnet-derived patch interfaces via
// their Port_Binding. Counters reported as all-ones by ovs-vswitchd mean
// "unsupported for this port type" and are normalized to 0.
func (e *Exporter) emitPortStats(ch chan<- prometheus.Metric, res *scrapeResult) int {
	chassis := e.chassisLabel(res)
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
// devices, physical NICs). Missing counters are skipped rather than emitted as
// 0. Returns the emitted series count.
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
				v = 0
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
				v = 0
			}
			ch <- prometheus.MustNewConstMetric(ns.doc, prometheus.CounterValue,
				float64(v), chassis, nd.Name)
			n++
		}
	}
	return n
}
