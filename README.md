# ovn-port-metrics-exporter

Prometheus exporter for per-port traffic counters of OVN logical ports —
logical router ports (LRP) and VM VIF ports — collected from OpenFlow flow
statistics on the local OVS integration bridge and enriched with OVN
Southbound metadata.

Designed for OVN 24.03 and 26.03 / OVS 3.x (including OVS 3.7). Runs on **every chassis** (compute and
network/gateway nodes) with host networking and read-only access to
`/run/openvswitch` plus reachability of the OVN SB/NB OVSDB endpoints.

Validated against a live containerized OpenStack deployment (OVN 26.03) on compute and
gateway chassis.

## How it works

There are no native per-LRP counters in the OVN databases. The counter
source is the OpenFlow flow set installed by `ovn-controller` on `br-int`
(flow table numbers default to OVN 24.03/26.03 — 65 and 0 — and are configurable):

| Flow | Table | Filter | Meaning |
|---|---|---|---|
| `metadata=<dp_key>, reg15=<port_key>` with `clone` | 65 (`log-to-phy`) | has NXAST_CLONE | datapath jump: LS→LR = router **ingress**, LR→LS = router **egress** |
| `metadata=<dp_key>, reg15=<port_key>, actions=output:<ofport>` | 65 | no clone, VIF port | traffic **delivered to the VM** (inbound) |
| `in_port=<ofport>` | 0 (`phy-to-log`) | priority 100, no VLAN, no conjunction | traffic **sent from the VM** (outbound) |

Enrichment (dp_key/port_key → router/port/network/direction and
optional CMS metadata) is resolved from OVN SB (`Datapath_Binding`,
`Port_Binding`) via a persistent OVSDB `monitor_cond_since` subscription
(`--cache.sb-monitor=true` by default) backed by a 30s TTL cache
(`--cache.sb-ttl`); the chassis label comes from the local OVS
`Open_vSwitch` `external_ids:system-id`.

### Ingress attribution and CMS profiles (`--cms`)

OVN 26.03 **removed** `Port_Binding:peer` from the Southbound schema
(verified on a live 26.03 deployment). Peer resolution and CMS metadata
enrichment are selected explicitly via `--cms` (`ORE_CMS`, default `"none"`;
allowed values: `"none"` | `"openstack"`; unknown values fail startup with no
`"auto"` mode or cross-CMS fallback chains):

- **`--cms=none` (default, strictly native OVN):** resolves join-LSP → LRP
  relations from optional NB `Logical_Switch_Port.options:router-port` (when
  `--ovn.nb-endpoint` is set) and native SB `Port_Binding.options:peer`, and
  reads addresses from `Port_Binding.mac` and `options:virtual-ip`. All
  OpenStack/Neutron heuristics and CMS-scoped Prometheus labels are disabled.
- **`--cms=openstack` (Neutron / Nova / Octavia):** evaluates OpenStack rules
  deterministically first — optional NB `options:router-port`, the Neutron
  join-LSP naming convention (`00000001-...` ↔ `lrp-00000001-...`),
  `options:peer`, and `neutron:device_id` == LR `Datapath_Binding.external_ids:name`
  — and emits OpenStack inventory labels (`ext_gw`, `project_id`, `device_id`,
  `fip`, `port_name`, `entry_kind`).

| Capability | `--cms=none` (default, native OVN) | `--cms=openstack` (Neutron / Nova / Octavia) |
|---|---|---|
| Datapath display name | `Datapath_Binding.external_ids:name` | `external_ids:name2` if non-empty, else `external_ids:name` |
| Join LSP → LRP (`ResolvePeerLRP`) | NB `options:router-port` (if configured) → `options:peer` | NB `options:router-port` (if configured) → `lrp-<lsp>` → `options:peer` → `neutron:device_id` == LR `name` |
| LRP / `cr-` → Switch LSP (`ResolvePeerLSP`) | `options:peer` (dereferencing `chassisredirect` first) | Dereference `chassisredirect` → strip `lrp-` prefix first → `options:peer` |
| Port & router `addresses` | `Port_Binding.mac` and `options:virtual-ip` (SB queries automatically include `Port_Binding.mac` when `--router-ports.enabled=true` or `--vm-ports.enabled=true` and `--cms=none`) | `neutron:cidrs` first, falling back to `Port_Binding.mac` / `options:virtual-ip` |
| Router port `network` | Display name of switch datapath (own or peer LSP's datapath) | Display name of switch datapath, else `neutron:network_name` |
| Duplicate VM info tie-break | Deterministic UUID order | Prefer port with non-empty `neutron:device_id`, else UUID order |
| CMS labels (`ext_gw`, `project_id`, `device_id`, `fip`, `port_name`, `entry_kind`) | **Absent** (omitted from metric label sets) | **Present** (populated from `neutron:*` `external_ids`) |

Peer LSP/LRP tunnel keys are **not** equal in general; attribution always
follows the peer relation above. Priority-1000 default-drop flows carry
no `clone` action and are excluded naturally.

A full walkthrough of the data path (OpenFlow dumps → OVSDB enrichment →
metric assembly) with diagrams lives in
[docs/architecture.md](docs/architecture.md). Upgrading from `v0.5.x`? See
[docs/migration-0.6.md](docs/migration-0.6.md).

## Metrics

Data metrics — both port kinds share the `ovn_port_traffic_*` families,
distinguished by the `kind` label (`router` / `vm`), while port inventory is
split into separate `ovn_router_port_info` and `ovn_vm_port_info` families.
`direction` is `ingress`/`egress` relative to the port object; kind-specific
labels are absent on the other kind, and CMS-scoped labels are omitted unless
`--cms=openstack` is selected:

- `ovn_port_traffic_packets_total{kind,chassis,router,port,network,direction}`
  — `kind="router"` (vm series carry only `kind,chassis,port,network,direction`)
- `ovn_port_traffic_bytes_total{...}`
- `ovn_router_port_info{chassis,router,port,network,addresses[,ext_gw]}` (gauge):
  logical router port inventory. `addresses` are comma-joined LRP IP networks
  (resolved from `neutron:cidrs` under `--cms=openstack`, or native
  `Port_Binding.mac` / `options:virtual-ip` under `--cms=none`). `ext_gw` is
  emitted only under `--cms=openstack`.
- `ovn_vm_port_info{chassis,port,network,addresses[,project_id,device_id,fip]}` (gauge):
  VM port inventory. `addresses` come from `Port_Binding.mac` /
  `options:virtual-ip` under `--cms=none` (via `Loader.NeedPortMAC` when
  `--router-ports.enabled=true` or `--vm-ports.enabled=true`), or `neutron:cidrs` under `--cms=openstack`.
  `project_id`, `device_id`, and `fip` are emitted only under `--cms=openstack`.

Fleet-level rollups — the same traffic, aggregated at the exporter so
cluster dashboards read 2–8 series per chassis instead of scanning the
per-port families (on a 100+ chassis fleet that is ~1k series instead of
tens of thousands):

- `ovn_router_traffic_packets_total{chassis,router,direction}` /
  `ovn_router_traffic_bytes_total{chassis,router,direction}`:
  one series per `(chassis, router, direction)` summing all router-port traffic
  of that router; gated by `--traffic.chassis-rollup` (default `false`).
- `ovn_chassis_vm_traffic_packets_total{chassis,direction}` /
  `ovn_chassis_vm_traffic_bytes_total{chassis,direction}`:
  one series per `(chassis, direction)` summing all local VIF traffic of the
  chassis; emitted whenever `--vm-ports.enabled` is set and the chassis has VM
  ports (a gateway/router-only chassis legitimately has none).
- `ovn_network_traffic_packets_total{kind,chassis,network,direction}` /
  `ovn_network_traffic_bytes_total{kind,chassis,network,direction}`:
  one series per `(kind, chassis, network, direction)` for both `kind="router"`
  and `kind="vm"`, aggregated in the same single flow pass and gated by
  `--traffic.chassis-rollup` (default `false`).

  `ovn_router_traffic_*` and `ovn_network_traffic_*` are gated by
  `--traffic.chassis-rollup` (default `false` in `v0.6.0`). Every chassis
  reports a series for every network/router it observes, so on a large fleet
  these families dominate ingestion; they are opt-in in favor of the
  recording rules (`recording-rules/ovn-port-metrics.rules.yaml`), which feed
  `dashboards/ovn-port-metrics-rules.json` (both traffic sections must be
  enabled — `--vm-ports.enabled` defaults to false — for the rules to see
  complete data). Enable `--traffic.chassis-rollup=true` only if consumers
  explicitly query those raw rollup families. With the gate off,
  `ovn_chassis_vm_traffic_*` stays emitted when `--vm-ports.enabled=true` — it
  is the only genuinely chassis-local rollup.

  ⚠ Reset semantics differ from the per-port families: the rollup sums a
  changing set of per-port counters, and a reset of ONE member port
  (ovn-controller restart, flow re-creation) drops the whole rollup
  series, so `rate()` compensates the full drop as a reset — the spike
  is amplified by the member port count. Use the rollups for fleet-level
  trends; use the per-port families for precise single-object analysis.

Per-FIP entry points (traffic by floating address, regardless of binding;
opt-in with `--traffic.fip`):

- `ovn_fip_traffic_{packets,bytes}_total{chassis,router,fip,direction[,project_id]}`
  (gate `--traffic.fip`) — the exact north-south counters at the router
  termination point: flows matching the addresses themselves (ingress,
  `ip4.dst`/`ip6.dst == FIP`; egress, `ip4.src`/`ip6.src` match the FIP's internal address), so
  the value never depends on where the FIP is
  bound. Both IPv4 and IPv6 `dnat_and_snat` FIPs are supported with strict
  address-family matching, RFC 5952 canonicalization, and exact `/32` or `/128`
  OpenFlow matching (masked prefixes and IPv4-mapped IPv6 are rejected).
  Distributed vantage: works on ANY node — gateway nodes report the
  external leg, compute nodes the DVR leg — and the fleet total for a FIP
  is `sum by (fip)` across `chassis` (each packet passes exactly one
  realization). The FIP inventory is parsed from the OVN **Southbound**
  `Logical_Flow` table (the `ct_dnat`/`ct_snat` flow pair northd
  materializes for every FIP; only complete dnat+snat pairs on a router
  datapath count) — no `--ovn.nb-endpoint` needed. Costs two extra
  flow-table dumps per scrape on every chassis where the router datapath
  is realized; the table numbers are **auto-detected** from the switch's
  live flows: one all-tables dump at startup fingerprints the
  unsnat/undnat flow shapes (`ip`/`ip6` match on an inventory address with a
  bare `ct(...,nat)` action) against the SB inventory, the resolved pair
  is cached and re-detected only when the flows silently vanish (e.g.
  after an OVN upgrade — a WARN logs the old→new table change), so the
  exporter follows ovn-controller's actual programming and mixed
  SB/controller upgrades are handled. `--of.table.fip-dnat` /
  `--of.table.fip-snat` are explicit overrides (0 = auto-detect, the
  default; on OVN 24.03 the tables are 13 (lr_in_unsnat) / 46
  (lr_out_undnat); on OVN 26.03 they are 13 / 49). Accounting semantics: unsnat/undnat capture the FULL
  bidirectional FIP traffic — measured live, a dnat_and_snat FIP's reply
  packets are conntrack-rewritten at undnat and NEVER reach the snat
  commit table (n_packets=0 there), so dnat/snat-style commit tables miss
  the reply half. Counters reset when northd recomputes the flows
  (FIP rebind, OVN config change) — expect `rate()` reset spikes.
- `ovn_fip_info{chassis,router,fip,logical_ip,port[,project_id,port_name,entry_kind,device_id]}`
  (value 1, with `--traffic.fip`) — entry point inventory: the FIP, its
  router, and the port currently bound to it. `entry_kind` (under
  `--cms=openstack`): `lb` (octavia load balancer VIP port; `device_id` = LB id),
  `vm` (tenant VIF — keepalived VIPs appear as `vm`, allowed_address_pairs are
  not represented in OVN), empty otherwise. Info is emitted by the chassis the
  port is bound to (fleet-wide union covers each entry point once; aggregate
  with `max`/`count`, never `sum`).

  CMS-scoped labels (`project_id` on `ovn_fip_traffic_*`; `project_id`,
  `port_name`, `entry_kind`, and `device_id` on `ovn_fip_info`) are populated
  from Neutron `external_ids` only when `--cms=openstack` is set; under the
  default `--cms=none`, those labels are omitted from the label set while the
  series and core OVN labels stay intact. Never SUM `direction` (double
  counting), and never SUM the FIP families with the per-port families — the
  same packets are counted in both.

  The FIP inventory is built from SB `Logical_Flow` (`match`, `actions`,
  `logical_datapath`), filtered **server-side** to only the two FIP NAT stages:
  `monitor_cond_since` sends a single `Logical_Flow` monitor request whose
  `where` array OR-combines `external_ids includes ["map",[["stage-name","lr_in_dnat"]]]`
  and `"lr_out_snat"` (`ovsdb-server` in `ovsdb/monitor.c` forbids repeating columns
  across multiple monitor requests for the same table), while `select` queries (`--cache.sb-monitor=false`
  or `--ovn.nb-endpoint`) send two ops (`lf_dnat` / `lf_snat`) that also require
  `logical_datapath != ["set",[]]`. This cuts `Logical_Flow` wire traffic from
  hundreds of megabytes down to only the NAT stage rows (identical conditions
  across all nodes so `sb-relay` shares one `ovsdb_monitor` cache fleet-wide);
  client-side Phase 1 filters out non-FIP and dp-group rows inside those stages
  without storing them.
  Auto-detection uses a streaming `OFPTT_ALL` dump on an isolated session with
  exponential probe backoff (1m–15m) on failures and resets when flow counts
  change or FIP inventory changes. Keep `--vm-ports.enabled` off unless needed
  and size container `GOMEMLIMIT` according to the flow/binding scale of the
  deployment.

Bridge-level supplementary statistics (cheap fixed-size OpenFlow queries,
independent of the flow-table size; failures do not affect `up`):

- `ovn_bridge_flow_packets_total{chassis}` / `ovn_bridge_flow_bytes_total{chassis}` /
  `ovn_bridge_flows{chassis}` — totals across every table of the bridge
  (`OFPST_AGGREGATE`, single reply). Cross-check of the per-port series
  (sums must not exceed the aggregate) and a flow-count canary.
- `ovn_bridge_table_flows{chassis,table}` — active flows per flow table
  (`OFPST_TABLE`), without dumping any flows: shows where the bridge's
  flows actually live (lflow tables vs ACL/NAT tables) and is a cheap
  canary for flow growth. `ovn_bridge_table_lookups_total{...}` /
  `ovn_bridge_table_matched_total{...}` — cumulative per-table datapath
  activity (which table is hot). OVS reports the whole OpenFlow table
  space (0..253); only OVN pipeline tables (see `ovn_bridge_table_info`)
  and tables with any non-zero stat are emitted — the empty unnamed
  slots 89..253 are filtered out at the exporter.
- `ovn_bridge_table_info{chassis,table,name}` — static reference for the
  OVN pipeline tables (value always 1): what each table is, with names
  taken from the OVN 24.03 baseline source (`controller/lflow.h` table numbers and
  `northd/northd.h` `PIPELINE_STAGE` stage lists, branch with
  `OFTABLE_LOG_TO_PHY` = 65; OVN 26.03 shifts downstream router stages such as
  `dnat=18, undnat=49, snat=51`, while FIP accounting auto-detects live tables).
  Lets dashboards label live table statistics without consulting the OVN sources.
- `ovn_bridge_port_{receive,transmit}_{packets,bytes,dropped,errors}_total{chassis,interface,port,network}`
  — per-port counters of the bridge (`OFPST_PORT`): VIF taps, tunnels,
  localnet patch ports. This is the only source of interface-level
  drops/errors. Interfaces are labeled with their OVS `Interface.name`;
  ports missing from the local OVS DB snapshot fall back to `ofport:<N>`.
  `port`/`network` carry the logical identity where it exists (VIF taps via
  `iface-id`, localnet patches via their `Port_Binding`); logical router
  ports have no OVS interfaces at all in OVN 26.03 (datapaths are
  consolidated into a single pipeline), so router drops are visible only
  through the interfaces of the router's networks. Counters reported as
  all-ones by ovs-vswitchd ("unsupported for this port type", typical for
  tunnel/patch drops) are normalized to 0. Cardinality: ~8 series per
  bridge port; disable with `--of.port-stats.enabled=false`.

Internal OVS interfaces (non-VIF: tunnel vports, patch pairs, internal
bridge devices br-ex/br-int, physical NICs), gated by
`--ovs.internal-ports.enabled` (default true):

- `ovn_ovs_interface_{receive,transmit}_{packets,bytes,dropped,errors}_total{chassis,interface,type,remote}`
  — counters from the OVSDB `Interface.statistics` column (sourced from kernel
  device counters, so values survive `ovs-vswitchd` restarts and reset only when
  the interface is recreated or the host reboots). A counter absent from the stats
  map is not emitted: tunnel vports (geneve/vxlan/stt/gre) report only
  packets/bytes, while drops/errors surface on the shared kernel device instead
  (below). `type` is the OVS `Interface.type` ("" = physical NIC), `remote`
  the tunnel `options:remote_ip` resolved to the SB chassis name via
  `Chassis.encaps` + `Encap.ip` (raw IP when unresolvable). Note that OpenFlow
  port drop metrics (`ovn_bridge_port_*_dropped_total`) also cover bound bridge
  ports, so dashboards aggregating cluster drops should filter `port!=""` on
  `ovn_bridge_port_*` to avoid double-counting internal bridge interfaces alongside
  `ovn_ovs_interface_*`.
- `ovn_netdev_{receive,transmit}_{dropped,errors}_total{chassis,interface}`
  — sysfs counters of the shared geneve kernel device (`genev_sys_*`),
  which is absent from the OVS DB and aggregates all geneve tunnels of the
  host: the only source of real tunnel drops/errors (e.g. TX drops towards
  a congested/failed peer).

`direction` is relative to the port object: `ingress` = traffic entering the
port, `egress` = leaving it. Empirically validated invariants (iperf on a
live deployment, see docs/flow-map.md):

- L2 (intra-subnet) traffic never touches router ports; only the VM ports
  of the sending/receiving chassis move.
- For routed L3 traffic the byte counters of all four legs match exactly
  (VM egress of the sender == router-LRP ingress == peer-LRP egress == VM
  ingress of the receiver, within ~0.2% of the iperf payload; the residual
  is L2 framing overhead).
- `ovn_router_port_info` and `ovn_vm_port_info` are user-facing inventory,
  not chassis monitoring. Router info is chassis-global (every exporter sees
  the whole SB cluster), so every exporter emits the full router inventory
  labeled with its own chassis — the fleet survives the loss of any single
  exporter without losing inventory. Aggregate router info with `max`/`count`,
  never `sum`: the same port is reported by every chassis. VM info is emitted
  only by the chassis the port is bound to (each port appears exactly once).

Self metrics (`ovn_port_metrics_*`, gauges reflect the last scrape cycle):

- `ovn_port_metrics_up{chassis,section}` — 1 if the last scrape of the section succeeded, 0 if it degraded (dumps failed, SB/OVS DB unavailable); absent only when the section is disabled (`section`: `router`, `vm`, `fip`)
- `ovn_port_metrics_scrape_errors_total{chassis,source}` — cumulative scrape errors by source
- `ovn_port_metrics_scrape_duration_seconds{chassis}` — duration of the last scrape cycle
- `ovn_port_metrics_last_scrape_timestamp_seconds{chassis}` — unix time of the last cycle completion
- `ovn_port_metrics_phase_duration_seconds{chassis,phase}` — per-phase duration (`ovn_db_load`,
  `ovs_db_load`, `all_tables_dump` (FIP auto-detection scrapes),
  `<table>_dump`, `aggregate`, `port_dump`, `table_dump`,
  `netdev`, plus the `--traffic.fip` table dumps when enabled)
- `ovn_port_metrics_dumped_flows{chassis,table}` — flows fetched in the last OF dump
- `ovn_port_metrics_sb_objects{chassis,type}` — OVN SB objects loaded in the last cycle (`datapath`, `port`, plus `logical_flow` (pre-filter rows from SB) and `fip` when `--traffic.fip` is enabled; warns once per episode if `logical_flow` drops to 0 while logical routers exist)
- `ovn_port_metrics_series_emitted{chassis,section}` — series count per section (`router`, `vm`, `fip`, `bridge_port`, `internal` (includes netdev), `table`)
- `ovn_port_metrics_sb_cache_hits_total{chassis}` / `ovn_port_metrics_sb_cache_misses_total{chassis}` — SB cache
  effectiveness (`--cache.sb-ttl`, default 30s; 0 = load SB on every scrape).
  On refresh errors the previous snapshot is served, so a flaky SB does not
  blank the metrics.
- `ovn_port_metrics_sb_age_seconds{chassis}` — age in seconds of the served SB snapshot (grows
  monotonically when SB refreshes fail and stale enrichment is served)
- `ovn_port_metrics_sb_replica_up{chassis}` — `1` when the persistent SB monitor replica is
  healthy and seeded, `0` when disabled or fallen back to full SELECTs
- `ovn_port_metrics_sb_endpoint_info{chassis,endpoint}` — `1` for the SB endpoint currently in
  use (the sticky last-good endpoint; cluster distribution = `count by (endpoint)`)
- The SB snapshot is backed by a persistent `monitor_cond_since` (`update3`)
  replica (`--cache.sb-monitor`, default on, with automatic fallback to
  `monitor_cond` and — when no server-side `where` filters are active —
  RFC 7047 v1 `monitor`; `NoV1Fallback` refuses v1 fallback when `--traffic.fip`
  or VIF omission requires `where` filtering so a legacy server cannot pull the
  unfiltered `Logical_Flow` table): while healthy, scrapes read its
  unlocked snapshot without issuing per-scrape SELECTs, and reconnects resume
  via incremental delta from `last_txn_id`. With `--cache.sb-select-fallback`
  disabled (default), the monitor starts directly on cold start (no duplicate
  initial SELECT), serves the cached snapshot during temporary reconnects, and
  fails over across HA endpoints inside the monitor; set
  `--cache.sb-select-fallback=true` to restore full-SELECT fallback during
  monitor outages. `Port_Binding` includes the `mac` column whenever
  `--traffic.fip=true` or ((`--router-ports.enabled=true` or `--vm-ports.enabled=true`)
  and `--cms=none`, via `Loader.NeedPortMAC`) and omits it otherwise; when `--vm-ports.enabled=false`,
  `--traffic.fip=false`, and `--of.port-stats.enabled=false`, `Port_Binding`
  also filters out VM VIF rows server-side (`type != ""`).

Counters reset on ovn-controller restart/recompute — use `rate()` in
dashboards. Full router traffic = `sum by (router)` across `chassis`
(or read `ovn_router_traffic_*` when `--traffic.chassis-rollup=true`, or the
recommended `ovn:router_traffic_bytes:rate5m` recording rule). Shipped Grafana
dashboards (`dashboards/*.json`) and recording rules
(`recording-rules/ovn-port-metrics.rules.yaml`) expect Prometheus/VictoriaMetrics
external relabel labels `environment` and `bundle` on scraped series.

## Running

```
# --cms: "none" (default, native OVN) or "openstack" (Neutron / Nova / Octavia).
# --ovn.sb-endpoint: empty by default: auto-discovered from OVS
# external_ids:ovn-remote; set explicitly (unix:<path>, tcp:<host>:<port>,
# or ssl:<host>:<port>) to override.
# --ovn.ssl-ca / --ovn.ssl-cert / --ovn.ssl-key: optional PEM files for OVSDB
# ssl: TLS/mTLS endpoints (TLS 1.2+ enforced; cert and key must be set together).
# When unset and an ssl: endpoint is used, paths are auto-discovered from the
# local OVSDB SSL table (ca_cert, certificate, private_key).
# --ovn.sb-endpoint-order: candidate order for multi-endpoint HA lists:
# random (default) shuffles once per process; an endpoint that disappears
# from the advertised lists and returns draws a fresh rank (sticky-random,
# the fleet spreads across servers); advertised keeps the ovn-remote order.
# --ovn.nb-endpoint: empty by default (SB-only resolution). Setting NB
# endpoints joins the NB Logical_Switch_Port router-port map via periodic
# select queries (disabling --cache.sb-monitor / --cache.sb-select-fallback).
ovn-port-metrics-exporter \
  --cms=none \
  --web.listen-address=:10555 \
  --ovs.rundir=/run/openvswitch \
  --ovn.sb-endpoint= \
  --ovn.sb-endpoint-order=random \
  --ovn.nb-endpoint= \
  --ovs.bridge=br-int \
  --router-ports.enabled=true \
  --vm-ports.enabled=false \
  --traffic.fip=false \
  --traffic.chassis-rollup=false \
  --ovs.internal-ports.enabled=true \
  --of.port-stats.enabled=true \
  --of.aggregate.enabled=true \
  --of.table-stats.enabled=true \
  --cache.sb-monitor=true \
  --cache.sb-select-fallback=false
```

Section toggles: `--router-ports.enabled`, `--vm-ports.enabled`, and
`--traffic.fip` gate the traffic sections (a disabled section emits no series;
only when all three are disabled is the OVN SB load skipped entirely).
`--cms` (`ORE_CMS`, default `"none"`) selects the CMS metadata adapter
(`"none"` | `"openstack"`; unknown values fail startup).
`--traffic.chassis-rollup` (default `false`) enables the opt-in
`ovn_router_traffic_*` and `ovn_network_traffic_*` rollup families (leaving it
`false` saves fleet cardinality when `recording-rules/` provide the same
aggregations).
The three supplementary blocks
(`of.port-stats`, `of.aggregate`, `of.table-stats`) are cheap fixed-size
queries — leave them on unless their series are truly not needed.

All flags have `ORE_*` environment variable fallbacks (see `--help`; the
prefix is a legacy of the original project name, kept for compatibility).

Other flags worth knowing: `--ovn.ssl-ca` / `--ovn.ssl-cert` / `--ovn.ssl-key`
(OVSDB `ssl:` TLS/mTLS PEM paths, `ORE_OVN_SSL_CA` / `ORE_OVN_SSL_CERT` /
`ORE_OVN_SSL_KEY`; TLS 1.2+ enforced, cert and key validated symmetrically and
fail-fast at startup, with automatic fallback to the local OVSDB `SSL` table),
`--cache.sb-ttl` (SB snapshot TTL, default 30s),
`--scrape.budget` (wall-time budget for one scrape cycle), `--scrape.coalesce`
(`ORE_SCRAPE_COALESCE`, default `0`: optional TTL to reuse a completed scrape
result across rapid/concurrent scrapes; in-flight sharing is always active),
`--of.table.log-to-phy` / `--of.table.phy-to-log` / `--of.table.fip-dnat` /
`--of.table.fip-snat` (flow table numbers), `--web.metrics-path` (metrics URL
path), `--chassis` (chassis label override), `--log.level` (`info` | `debug`,
default `info`), `--log.format` (`ORE_LOG_FORMAT`, `text` | `json`, default
`text`, backed by `log/slog`), `--netdev.sysfs` (sysfs root for the geneve
device counters) — see `--help` for the full list.

HTTP endpoints:
- `--web.metrics-path` (default `/metrics`, matched strictly — unrelated paths return `404`). Concurrent HTTP scrape requests are bounded by a semaphore (`4`; excess requests receive `503 Service Unavailable`). Overlapping scrapes share one in-flight collection cycle (with detached scrape-budget context and once-only side-effect recording so errors/logs are never double-counted).
- `/healthz` — lightweight liveness probe returning `200 OK` with body `ok\n` (reserved; rejected as `--web.metrics-path`).
- `/readyz` — readiness probe returning `200 OK` (`ok\n`) when all traffic sections are disabled, or when the SB monitor replica is healthy/seeded or a snapshot is loaded; returns `503 Service Unavailable` (`not ready\n`) while cold/unseeded (reserved; rejected as `--web.metrics-path`). On startup, `Exporter.Start()` triggers non-blocking background warmup before serving requests.

The binary reports its build version with `--version` (stamped via `-ldflags -X main.version`, falling back to `runtime/debug.ReadBuildInfo` module version when built without `-ldflags`).

### In a container

The container image runs as uid `65534` (`nonroot` / `nobody`). The host OVS sockets
(`/run/openvswitch/db.sock`, `<bridge>.mgmt`) are root-owned `0660`, so
add the supplementary group that owns the socket directory (`--group-add <gid of /run/openvswitch>`) or run as root (`--user 0`) only where sockets require UID 0. Give the process headroom via
`GOMEMLIMIT` (e.g. `512MiB`) — the working set is dominated by the SB
state plus in-flight OpenFlow dump replies.

```
docker run -d --name ovn-port-metrics-exporter \
  --network host \
  --read-only \
  --cap-drop=ALL \
  --group-add <ovs-gid> \
  -e GOMEMLIMIT=512MiB \
  -v /run/openvswitch:/run/openvswitch:ro \
  --stop-timeout 15 \
  <registry>/ovn-port-metrics-exporter:vX.Y.Z
```

`--network host` is required (per-chassis counters + local unix
sockets); the mount can be read-only. `--stop-timeout 15` keeps docker
from SIGKILLing the exporter during its 10s graceful shutdown.

## Security

The metrics endpoint is unauthenticated and exposes OVN topology and
address inventory (fixed IPs, FIPs, `logical_ip`, `addresses`, plus per-port
traffic counters). When `--cms=openstack` is enabled, it additionally exposes
OpenStack inventory labels (`project_id`, `device_id`, `port_name`, `fip`,
`entry_kind`, `ext_gw`); under the default `--cms=none`, those CMS labels are
omitted. It must only be reachable from the management network — firewall the
port or restrict it at the load balancer/service discovery level. There are no
plans for in-exporter authN/authZ; scrape via Prometheus is expected to
stay inside a trusted mgmt zone.
Requires access to:
- `<ovs.rundir>/<bridge>.mgmt` — OpenFlow stats (local unix socket;
  counters are per-chassis, so the exporter must run on every chassis),
- `<ovs.rundir>/db.sock` — chassis system-id, ofport↔iface-id mapping,
- OVN SB endpoint (`unix:`, `tcp:`, or `ssl:`) — metadata enrichment,
- OVN NB endpoint (optional, see above; supports `unix:`, `tcp:`, or `ssl:`).

`cmd/loaddebug` loads SB state directly (via one-shot `select` by default, or
`monitor_cond_since` with `--monitor`) from one or more comma-separated
endpoints and prints resolved datapaths, ports, pre-filter `Logical_Flow` rows (`lf_rows`), FIPs, and skipped-row counts
for troubleshooting (`unix:/run/ovn/ovnsb_db.sock` by default; `--cms` defaults
to `"none"`; supports `ssl:` endpoints via `--ovn.ssl-ca`, `--ovn.ssl-cert`,
and `--ovn.ssl-key`; also warns on stderr if `--fip` sees `lf_rows=0` while logical routers exist):

```
go run ./cmd/loaddebug [--cms=none|openstack] [--monitor] [--fip=false] [--omit-vifs] [--ovn.nb-endpoint=...] [--ovn.ssl-ca=...] [--ovn.ssl-cert=...] [--ovn.ssl-key=...] [sb-endpoint[,sb-endpoint...]]
```

## Implementation notes

- OpenFlow 1.3 client is hand-rolled (OFPST_FLOW multipart with
  `OFPSF_REPLY_MORE` handling; the reply-side MORE flag is set by OVS
  automatically when a reply exceeds 64KiB — `ofpmp_reserve`). Hello negotiation
  accepts switch hellos with version `>= 0x04` (e.g. OVS 3.7 proactive `0x06` /
  OpenFlow 1.5) unless an `OFPHET_VERSIONBITMAP` element omits bit 4, while keeping
  OpenFlow 1.3 (`0x04`) wire framing for all outgoing requests. Note that
  `OFPMPF_REQ_MORE` on the *request* means "another request piece
  follows" and must NOT be set on single-message requests (OVS answers
  `OFPBRC_MULTIPART_REQUEST_TIMEOUT` otherwise; see `ofp-msgs.c`).
- An empty OXM match has `ofp_match.length == 4` (+4 padding); encoding
  8 makes OVS parse 4 zero bytes as an unknown field
  (`OFPBMC_BAD_FIELD`, `nx_pull_raw`).
- OF dumps for FIP mode (`--traffic.fip`) run on every
  chassis when the flag is on; the per-chassis cost is near-zero where the
  tables are empty (fixed-size replies).
- Multiple flows mapping to the same (router, port, direction)
  are summed; if ovn-controller ever installs overlapping flows this
  could double count (not observed on 26.03).
- Table-0 conjunction-auxiliary flows (port security) are excluded by
  conjunction-id/VLAN absence + priority-100 filter.

## License

Apache-2.0
