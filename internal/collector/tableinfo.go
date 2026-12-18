// Table reference derived from the OVN 24.03 baseline source (branch with
// OFTABLE_LOG_TO_PHY = 65): controller/lflow.h for the fixed table numbers
// and northd/northd.h PIPELINE_STAGE lists for the logical pipeline layout
// (table = pipeline base + stage index).
//
// Note on OVN 26.03+: newer OVN releases insert additional pipeline stages
// that shift downstream router NAT tables (24.03: unsnat=13, dnat=16,
// undnat=46, snat=48 -> 26.03: unsnat=13, dnat=18, undnat=49, snat=51).
// FIP accounting uses live OpenFlow auto-detection and adapts automatically.
// Descriptions explain what flows land in each table and what it is for,
// so dashboards can show it without consulting the OVN sources.
//
// SPDX-License-Identifier: Apache-2.0
package collector

// ovnTableNames maps an OpenFlow table number of the OVN pipeline to a
// human-readable description (what flows live there and why the table
// exists).
var ovnTableNames = map[uint8]string{
	0:  "Physical-to-logical entry: packets from local OVS interfaces (VM taps, tunnels, br-ex patch); matches in_port, sets logical port registers, submits to the pipeline",
	8:  "Pipeline stage 0 (ingress): port security L2 admission for VM ports (anti-spoofing: MAC/IP must match the port); routers admit packets from their interfaces",
	9:  "Stage 1 (ingress): L3 port security (ARP/ND spoof checks) on switches; router: neighbor lookup in SB MAC_Binding",
	10: "Stage 2 (ingress): FDB lookup for learned MACs on switches; router: learn neighbor from punted ARP/ND",
	11: "Stage 3 (ingress): router L3 processing - TTL/L4 checksum validation, IP options, packets to the router's own IPs (gateway/protective flows)",
	12: "Stage 4 (ingress): pre-ACL: decides conntrack commit for stateful ACLs; router: DHCP relay request processing",
	13: "Stage 5 (ingress): pre-LB: load balancer DNAT decisions (VIP to backend); router: un-SNAT of reply traffic",
	14: "Stage 6 (ingress): pre-stateful: conntrack zone commit; router: IP defragmentation before LB/CT",
	15: "Stage 7 (ingress): ACL hints (reply/established flow matching); router: load balancer affinity check",
	16: "Stage 8 (ingress): ACL evaluation - the main network-policy table (allow/drop/reject per security group); router: DNAT (floating IPs, dnat_and_snat)",
	17: "Stage 9 (ingress): ACL sampling; router: LB affinity learning",
	18: "Stage 10 (ingress): ACL actions (ct_commit for stateful ACLs); router: ECMP stateful handling",
	19: "Stage 11 (ingress): QoS marking for switch ports; router: IPv6 router advertisement options",
	20: "Stage 12 (ingress): LB affinity check; router: IPv6 RA responses",
	21: "Stage 13 (ingress): load balancer - the LB table (backend selection for VIP traffic); router: routing pre-checks",
	22: "Stage 14 (ingress): LB affinity learning; router: L3 routing - longest-prefix match over LR routes (the main routing table)",
	23: "Stage 15 (ingress): hairpin prep for LB traffic returning to the same VM; router: ECMP routing groups",
	24: "Stage 16 (ingress): NAT hairpin handling; router: route policies (policy-based routing)",
	25: "Stage 17 (ingress): hairpin conntrack handling; router: ECMP policy handling",
	28: "Stage 20 (ingress): router ARP/ND resolution - next-hop MAC lookup for routed packets",
	29: "Stage 21 (ingress): stateful ACL actions on switches; router: packet length vs egress MTU check",
	30: "Stage 22 (ingress): ARP/ND responder for switch port IPs; router: large-packet handling before delivery",
	31: "Stage 23 (ingress): DHCP offers (options built by ovn-controller); router: gateway redirect to the chassisredirect port",
	32: "Stage 24 (ingress): DHCP replies; router: network id / localnet checks",
	33: "Stage 25 (ingress): DNS lookup punts to ovn-controller; router: ARP/ND request generation for unresolved next-hops",
	34: "Stage 26 (ingress): DNS replies from OVN native DNS",
	35: "Stage 27 (ingress): external/localnet port handling",
	36: "Stage 28 (ingress): L2 lookup - the main switching table: destination MAC to logical port / router / multicast / flood",
	37: "Stage 29 (ingress): L2 unknown destination - flood to all logical switch ports",
	40: "Output section start: large-packet detection (packet size vs egress interface MTU)",
	41: "Large-packet processing (normalization/fragmentation before remote delivery)",
	42: "Remote output: flows delivering to tunnel ofports - cross-chassis traffic (encapsulation to a remote hypervisor)",
	43: "Local output: flows delivering to local interfaces (VM taps, localnet patches, local router ports)",
	44: "Loopback check: handles packets whose egress port equals the ingress port (hairpin without LB)",
	45: "Egress pipeline stage 0: pre-ACL on the egress side",
	46: "Egress stage 1: pre-LB; router: un-DNAT for traffic leaving through DNAT",
	47: "Egress stage 2: pre-stateful; router: post-un-DNAT processing",
	48: "Egress stage 3: ACL hints; router: SNAT (source NAT of routed egress traffic)",
	49: "Egress stage 4: ACL evaluation (egress security groups); router: post-SNAT",
	50: "Egress stage 5: ACL sampling; router: egress loop check",
	51: "Egress stage 6: ACL actions; router: delivery of routed packets back to the logical switch",
	52: "Egress stage 7: QoS on egress",
	53: "Egress stage 8: stateful actions (ct_commit) on egress",
	54: "Egress stage 9: port security checks on egress",
	55: "Egress stage 10: port security applied on egress",
	64: "Saves the original in_port before egress processing (needed by output/port-security checks)",
	65: "Logical-to-physical: the main delivery table. Per logical port: VM delivery to the local tap, router ports (clone flows - per-LRP counters), localnet output, or tunnel encapsulation to a remote chassis",
	66: "MAC binding: ARP/ND replies built by ovn-controller from SB MAC_Binding (resolution for punted traffic)",
	67: "MAC lookup: responses to ARP/ND punted from the pipeline",
	68: "LB hairpin check (conntrack): is the flow looping back to the same VM",
	69: "LB hairpin reply check",
	70: "SNAT hairpin check for hairpinned LB traffic",
	71: "FDB get: set/learn the logical port for learned MACs",
	72: "FDB lookup for punted packets",
	73: "Ingress port security CT check (prevents spoofed connections)",
	74: "Ingress port security ND/ARP check",
	75: "Egress port security CT check",
	76: "ECMP next-hop MAC handling",
	77: "ECMP next-hop handling",
	78: "LB affinity check (sticky sessions)",
	79: "MAC cache usage: tracking punted flows for MAC cache aging",
	80: "Conntrack zone lookup (packets punted to ovn-controller)",
	81: "Load original conntrack IPv4 destination (reply matching for LB/ACL)",
	82: "Load original conntrack IPv6 destination",
	83: "Load original conntrack transport destination port",
	85: "Save conntrack state for later pipeline stages",
}
