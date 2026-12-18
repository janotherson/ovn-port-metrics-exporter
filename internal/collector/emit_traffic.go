// SPDX-License-Identifier: Apache-2.0

package collector

import (
	"strings"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/ofclient"
	"github.com/janotherson/ovn-port-metrics-exporter/internal/state"
)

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
				e.logger.Debug("unresolved clone flow", "metadata", meta, "reg15", reg15)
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
	type routerInfoCand struct {
		name string
		uuid string
		p    *state.Port
		dp   *state.Datapath
	}
	best := map[routerPortKey]routerInfoCand{}
	wins := func(a, b routerInfoCand) bool {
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
	wantCMS := len(e.cms.Labels().RouterPortInfo)
	for _, c := range best {
		vals := make([]string, 0, 5+wantCMS)
		vals = append(vals,
			chassis,
			res.st.DisplayName(c.dp),
			c.name,
			res.st.RouterPortNetwork(c.p),
			strings.Join(res.st.RouterPortAddresses(c.p), ","),
		)
		vals = append(vals, state.AlignLabelValues(e.cms.RouterPortInfoValues(c.p), wantCMS)...)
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

// emitVM emits VM VIF traffic: inbound from table-65 delivery flows,
// outbound from table-0 in_port flows; returns the emitted series count.
func (e *Exporter) emitVM(ch chan<- prometheus.Metric, res *scrapeResult) int {
	type aggKey struct {
		port, network, direction string
	}
	agg := map[aggKey][2]float64{}
	nodeAgg := map[string][2]float64{}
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
	type vmInfoCand struct {
		uuid string
		p    *state.Port
		dp   *state.Datapath
	}
	best := map[string]vmInfoCand{}
	wins := func(a, b vmInfoCand) bool {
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
	wantCMS := len(e.cms.Labels().VMPortInfo)
	n := 0
	for _, c := range best {
		vals := make([]string, 0, 4+wantCMS)
		vals = append(vals,
			chassis,
			c.p.LogicalPort,
			res.st.DisplayName(c.dp),
			strings.Join(res.st.PortAddresses(c.p), ","),
		)
		vals = append(vals, state.AlignLabelValues(e.cms.VMPortInfoValues(c.p), wantCMS)...)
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

// emitFIPInfo emits the floating-ip entry point inventory for the ports
// bound to this chassis (the fleet-wide union covers every bound entry
// point once, mirroring emitVMInfo).
func (e *Exporter) emitFIPInfo(ch chan<- prometheus.Metric, res *scrapeResult, chassis string) int {
	type fipInfoKey struct {
		router, fip, logicalIP, port string
	}
	seen := map[fipInfoKey]bool{}
	wantCMS := len(e.cms.Labels().FIPInfo)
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
			vals := make([]string, 0, 5+wantCMS)
			vals = append(vals,
				chassis,
				fip.RouterName,
				fip.ExternalIP,
				fip.LogicalIP,
				p.LogicalPort,
			)
			vals = append(vals, state.AlignLabelValues(e.cms.FIPInfoValues(p), wantCMS)...)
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
// ip4.dst/ip6.dst == FIP match. Egress: the FIP egress table (lr_out_undnat)
// flows with an exact ip4.src/ip6.src == the FIP's internal address match.
// unsnat/undnat capture the FULL bidirectional traffic. Flows are attributed
// to the router datapath via the metadata match, so a shared logical/external
// address across routers never cross-counts. Returns the emitted series count.
func (e *Exporter) emitFIPRouter(ch chan<- prometheus.Metric, res *scrapeResult, chassis string) int {
	type fipKey struct {
		router, fip, direction, cmsKey string
	}
	type fipAgg struct {
		pkts, byts float64
		cmsVals    []string
	}
	agg := map[fipKey]fipAgg{}
	wantCMS := len(e.cms.Labels().FIPTraffic)
	cmsValsByFIP := make([][]string, len(res.st.FIPs))
	cmsKeysByFIP := make([]string, len(res.st.FIPs))
	for i, fip := range res.st.FIPs {
		vals := state.AlignLabelValues(e.cms.FIPTrafficValues(res.st, fip), wantCMS)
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
