# OVN flow map (empirically validated on OVN 24.03 and 26.03)

This document records the OpenFlow layout the exporter relies on for the
L2/L3 per-port accounting. The router-pipeline tables used by the FIP
accounting (`lr_in_unsnat` / `lr_out_undnat`) are auto-detected from the
live flows (`13/46` on OVN 24.03, `13/49` on OVN 26.03).
All statements were verified with iperf between live VMs and by cross-checking
exporter counters against iperf bytes (all four legs of a routed path match
within ~0.2%; the residual is L2 framing overhead).

## Table 65 (OFTABLE_LOG_TO_PHY) — egress delivery

- **Clone flows (NXAST_CLONE, vendor 0x00002320, sub-action 42)**: routed
  traffic. The clone jump carries router-port resolution:
  - `metadata` = logical datapath tunnel key, `reg15` = logical port key;
  - `dp` = logical-router datapath, port = its LRP (or `cr-` redirect port)
    → router **egress**;
  - `dp` = logical-switch datapath, port = join LSP → router **ingress**
    (peer LRP resolved via NB `options:router-port` when NB is configured,
    else the `lrp-<lsp uuid>` neutron naming convention — verified live).
- **Plain output flows (no clone)**: VM delivery. Counted as VM ingress —
  but only when the output ofport is the local tap of that VIF (matches
  `Interface.external_ids:iface-id == logical_port`). Plain outputs to
  tunnel ofports are remote deliveries and must not be counted.

## Table 0 (OFTABLE_PHY_TO_LOG) — VM egress

- `in_port=<ofport>` priority 100, no VLAN/conjunction match: local VIF
  egress. `ofport -> iface-id -> Port_Binding.logical_port` resolution.

## Invariants

- L2 (intra-subnet) traffic never produces router-port series.
- Routed L3 traffic: `VM egress(sender) == LRP ingress == peer-LRP egress ==
  VM ingress(receiver)` byte-exactly.
- Both directions of a routed path are visible on the chassis where the
  packets physically flow (distributed routing); the peer LRP counters of a
  remote router port appear on the chassis hosting its `cr-` redirect.

## OVSDB notes

- `Port_Binding:peer` is gone in OVN 26.03; the peer lives in
  `options:peer`, and neutron mirrors NB `Logical_Router_Port.networks`
  into `neutron:cidrs` of the switch-side patch binding (SB-only LRP
  address resolution).
- `Logical_Router_Port` has no `type` column, so the exporter does not read
  it at all (SB-only LRP data comes from the switch-side patch binding, see
  above). For SB queries, `Logical_Flow` is filtered server-side via RFC 7047
  map subset matching (`external_ids includes ["map",[["stage-name",...]]]`)
  in both `monitor_cond_since` (single OR-ed entry) and `select` (two AND ops),
  and `Port_Binding` optionally filters `type != ""` when VIFs are unneeded;
  multi-member set conditions and string-column `actions includes` (which
  matches zero rows on OVN 26.03) are avoided in `where`.
