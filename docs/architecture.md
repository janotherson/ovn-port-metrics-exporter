# Architecture: how the exporter extracts data

This document describes the data path of `ovn-port-metrics-exporter`: where
the counters come from, how they are attributed to logical ports, and where
the enrichment metadata lives. The empirical OpenFlow layout behind it is
recorded separately in [flow-map.md](flow-map.md).

## Layer 1 — traffic: OpenFlow stats from `br-int`

The exporter does not shell out to `ovs-ofctl`; it ships its own minimal
OpenFlow 1.3 client (`internal/ofclient`). It connects to the bridge
management unix socket `<rundir>/<bridge>.mgmt` (the socket `ovs-vswitchd`
keeps for controllers), negotiates OpenFlow 1.3 against switches greeting with
version `>= 0x04` (e.g. OVS 3.7 proactive `0x06` / OF 1.5, checking
`OFPHET_VERSIONBITMAP` bit 4 when present), and issues `OFPST_FLOW` dumps of two tables
(table numbers default to OVN 24.03/26.03 — 65 and 0 — and are configurable); with
`--traffic.fip` two more router-pipeline tables are dumped per scrape
(see the FIP section below):

| Table | Contents | Classification |
|---|---|---|
| **65** (`OFTABLE_LOG_TO_PHY`) | delivery of packets from the logical topology into the physical one | Flows whose action list contains **NXAST_CLONE** (vendor `0x00002320`, sub-action 42) are **router** flows: the clone jump carries the router-port resolution (`metadata` = logical datapath tunnel key, `reg15` = logical port key). Datapath = logical router → router port **egress** (the LRP itself, or its `cr-` redirect port); datapath = logical switch (join LSP) → **ingress** on the peer LRP. Flows **without clone** deliver traffic to a VM. |
| **0** (`OFTABLE_PHY_TO_LOG`) | reception of packets from the physical side | `in_port=<ofport>` priority 100 with no VLAN/conjunction match = **egress of the local VM VIF** (`ofport → iface-id → Port_Binding`). |

From every flow the exporter takes `n_packets` / `n_bytes`, the match keys
(`metadata`, `reg15`, `in_port`) and the effective output ofport.

Important nuance: a plain-output flow in table 65 counts as VM **ingress**
only when the output ofport is the **local tap** of that VIF
(`Interface.external_ids:iface-id == Port_Binding.logical_port`, check
`deliversLocally` in the collector). An output to a tunnel ofport is a
remote delivery and must not be counted — otherwise a cross-chassis path
would be double-counted.

## Layer 2 — metadata: OVN SB, local OVS DB, and CMS adapters

`internal/ovsdbclient` is a minimal RFC 7047 JSON-RPC client supporting
`unix:`, `tcp:`, and `ssl:` (TLS 1.2+ / mTLS via `internal/ovsdbclient/tls.go`
`LoadTLSConfig`) with structured `log/slog` logging (`ClientOptions`). The old
global `ovsdbclient.Shared` singleton has been removed; `Loader` owns its
persistent local OVS and remote SB clients and closes them cleanly in
`Loader.Close()`. `internal/state` is decomposed into focused files
(`model.go`, `sb.go`, `ovs.go`, `loader.go`, `cms.go`, `fip.go`, `replica.go`)
and attaches the selected `CMS` metadata adapter (`internal/state/cms.go`,
`--cms=none|openstack`, default `"none"`):

- **OVN SB** (`unix:`, `tcp:`, or `ssl:`): the endpoint list is auto-discovered
  from the local OVS DB (`Open_vSwitch.external_ids:ovn-remote`) and enables HA
  failover: the order is shuffled once per process (default
  `--ovn.sb-endpoint-order=random`); an endpoint that disappears from the
  advertised lists and returns draws a fresh rank, the last good one is
  sticky, failed endpoints cool down before being retried. When an `ssl:`
  endpoint is used for SB or NB, TLS/mTLS uses `--ovn.ssl-ca` /
  `--ovn.ssl-cert` / `--ovn.ssl-key` (`ORE_OVN_SSL_CA` / `ORE_OVN_SSL_CERT` /
  `ORE_OVN_SSL_KEY`) validated fail-fast at startup (TLS 1.2+ minimum,
  symmetric cert/key check); when no explicit TLS flags are set, paths are
  auto-discovered from the local OVSDB `SSL` table (`ca_cert`, `certificate`,
  `private_key`) via `Loader.ConfigureDiscoveredTLS` (re-opening clients only
  when the discovered path tuple changes). Tables: `Datapath_Binding`,
  `Port_Binding`, `Chassis`, `Encap` (and `Logical_Flow` when `--traffic.fip` is
  enabled). `Port_Binding.mac` is included whenever `FIPEnabled` or
  `Loader.NeedPortMAC` (`(cfg.RouterPortsEnabled || cfg.VMPortsEnabled) && cfg.CMS == "none"`) is true.
  Through the active `CMS` adapter, this yields logical port names, datapath
  display names, peer LRP/LSP resolution, port/LRP addresses
  (`Port_Binding.mac` / `options:virtual-ip` under `none`, or `neutron:cidrs`
  first under `openstack`), optional CMS metadata labels (`ext_gw`,
  `project_id`, `device_id`, `fip`, `port_name`, `entry_kind`), and — gated
  by `--traffic.fip` — the floating-IP inventory. Port locality (`IsLocalPort`)
  matches the binding's chassis or `options:requested-chassis` against the local
  `system-id`. NB is optional and disabled by default (setting
  `--ovn.nb-endpoint` bypasses the SB monitor replica / `--cache.sb-monitor`
  and `--cache.sb-select-fallback`, using periodic `select` queries under
  `--cache.sb-ttl` to join the NB `Logical_Switch_Port` router-port map).
- **Local OVS DB** (`<rundir>/db.sock`): the `iface-id ↔ ofport` mapping
  that ties flow ofports back to logical ports, the local chassis identity
  (`external_ids:system-id`), `external_ids:ovn-remote`, and local `SSL` table
  paths (`ca_cert`, `certificate`, `private_key`).
- **TTL cache (default 30s), conditional monitor & parsed-row cache**: the SB
  snapshot is reused between scrapes (`--cache.sb-ttl`, 0 disables caching).
  When enabled (default), an SB `monitor_cond_since` (`update3`) replica
  (`--cache.sb-monitor`, falling back to `monitor_cond` — and to RFC 7047 v1
  `monitor` only when no server-side `where` filters are active, as
  `NoV1Fallback` blocks v1 fallback for `--traffic.fip` and VIF omission) keeps
  the SB state continuously up to date and resumes across
  disconnects via `last_txn_id` delta. `sbReplica` caches immutable parsed
  records per UUID (`parsedDPs`, `parsedPorts`, `parsedChassis`,
  `parsedEncaps`, `parsedLFs`) during `applyCond` so `Snapshot()` only links
  and indexes pre-parsed structs without mutating cached rows — when a port's
  `DPKey` differs due to out-of-order `Datapath_Binding` arrival or a
  `tunnel_key` change, `buildStateFromParsed` shallow-copies `*Port` before
  assigning `DPKey`. With `--cache.sb-select-fallback=false` (default), the
  replica starts directly on cold start, serves the last cached snapshot during
  temporary reconnects, and rotates across HA endpoints inside the monitor
  without firing parallel `select` queries. The OVS DB part is re-read on every
  scrape via a `Loader`-owned persistent client and merged into a private copy
  of the snapshot (`Clone()` + `MergeOVS`, preserving the `CMS` adapter), so
  readers always see a consistent, immutable view.

## Layer 3 — metric assembly: `internal/collector`

`internal/collector` is decomposed into focused files: `exporter.go` (lifecycle,
descriptors, `Start()`, `Ready()`, `CollectorFor()`), `scrape.go` (in-flight
coalescing, budget-bounded parallel phases, `recordOnce` side-effect dedup),
`emit_traffic.go` (router, VM, rollup, and FIP emission), `emit_bridge.go`
(aggregate, table, bridge-port, and internal-interface emission), `netdev.go`
(sysfs `genev_sys_*` reader), `fip_detector.go` (auto-detection state machine
and backoff), `fiptables_detect.go` (live flow fingerprinting), `warn.go`
(`warnTracker` episode-scoped warning dedup), and `tableinfo.go` (pipeline
table reference names).

HTTP serving and scrape coordination:
- **Structured logging (`log/slog`)**: configured via `--log.level=info|debug`
  and `--log.format=text|json` (`ORE_LOG_FORMAT`, default `text`).
- **Non-blocking startup warmup & `/readyz`**: `Exporter.Start()` warms the SB
  monitor replica (or initial snapshot) in a background goroutine without
  blocking HTTP startup. `/readyz` returns `200 OK` (`ok\n`) when traffic
  sections are disabled, when the SB monitor replica is healthy/seeded, or when
  a snapshot is loaded; otherwise `503 Service Unavailable` (`not ready\n`).
  Both `/healthz` and `/readyz` are reserved against `--web.metrics-path`.
- **Bounded concurrency & in-flight scrape coalescing**: the metrics handler
  guards requests with a bounded semaphore (`4` concurrent HTTP requests;
  excess callers receive `503 Service Unavailable`) and registers a lightweight
  per-request context-aware adapter (`Exporter.CollectorFor(r.Context())`,
  replacing the legacy `PushScrapeContext` queue shim). Overlapping scrapes
  share one in-flight `scrapeFlight` whose `doScrape` runs under a detached
  `context.WithoutCancel` context bounded by `--scrape.budget` (default `45s`)
  so one client disconnecting never aborts other waiters. `scrapeResult.recordOnce`
  ensures warning transitions and `ovn_port_metrics_scrape_errors_total`
  increments run exactly once per scrape result. Setting `--scrape.coalesce`
  (`ORE_SCRAPE_COALESCE`, default `0`) additionally reuses a completed
  `scrapeResult` for that TTL window across rapid scrapes.

On each `/metrics` collection cycle (phases run in parallel goroutines;
wall time is the max of the OpenFlow, OVS and OVSDB phases, bounded by
`--scrape.budget`, default 45s):

1. dumps tables 65 and 0 (`ofclient`),
2. resolves `(dp_key, port_key)` pairs through the state snapshot and `CMS`
   adapter into `(router, port, network, direction)` / VM-port identities,
3. emits `ovn_port_traffic_{packets,bytes}_total` per port and direction,
   plus the `ovn_router_port_info` and `ovn_vm_port_info` inventory families
   (CMS-scoped labels included only under `--cms=openstack`),
4. emits the fleet-level rollups:
   - `ovn_router_traffic_{packets,bytes}_total` (`chassis,router,direction`):
     router-port flows summed per `(router, direction)` inside the same pass
     over table-65 clone flows, gated by `--traffic.chassis-rollup` (default
     `false`; opt-in in favor of `recording-rules/`),
   - `ovn_chassis_vm_traffic_{packets,bytes}_total` (`chassis,direction`):
     VM flows summed per `(chassis, direction)`, emitted whenever
     `--vm-ports.enabled=true`,
   - `ovn_network_traffic_{packets,bytes}_total` (`kind,chassis,network,direction`):
     gated by `--traffic.chassis-rollup` (default `false`).
   A rollup series sums a changing set of per-port counters: a reset of one
   member port drops the whole rollup and `rate()` amplifies the spike by the
   member count (documented in the metric help text).

Info emission: `ovn_vm_port_info` is emitted only by the chassis hosting
the port binding (each series exists exactly once across the cluster).
`ovn_router_port_info` is chassis-global inventory, so every exporter
emits the full router inventory labeled with its own chassis — the fleet
keeps serving inventory after the loss of any single exporter, and
per-chassis joins stay self-contained. Consumers must aggregate router
info with `max`/`count` (the same port is reported by every chassis);
the dashboards shipped in this repo do exactly that.
Scrape phase durations, flow counts, SB cache stats, and section health are
exposed as `ovn_port_metrics_*` self metrics (`ovn_port_metrics_up{chassis,section}`,
`ovn_port_metrics_series_emitted{chassis,section}`, `ovn_port_metrics_dumped_flows`,
`ovn_port_metrics_sb_cache_{hits,misses}_total`).

Table statistics (`OFPST_TABLE`) are filtered at emission: OVS reports
the entire OpenFlow table space 0..253 while the OVN pipeline occupies
only its head, so a table is emitted when it is known to the pipeline
reference (`ovnTableNames`, the source of `ovn_bridge_table_info`) or
when it carries any non-zero stat — empty unnamed slots produce no
series.

Alongside the flow-derived families the same scrape also emits, from the
bridge and the local system: per-port OpenFlow stats (`OFPST_PORT` →
`ovn_bridge_port_*`), bridge aggregates (`OFPST_AGGREGATE` →
`ovn_bridge_flows`, `ovn_bridge_flow_*`), per-table statistics (`OFPST_TABLE` →
`ovn_bridge_table_*`), OVSDB `Interface.statistics` (`ovn_ovs_interface_*`),
and the kernel drop counters of tunnel devices (sysfs → `ovn_netdev_*`).

## Per-FIP entry point accounting (distributed router vantage)

This section summarizes the FIP/VIP extraction design: the parser
details, VIP resolution and the operational caveats.

A FIP in OVN is a `dnat_and_snat` rule of the NB `NAT` table, which northd
materializes in the SB `Logical_Flow` table as a flow pair on the logical-
router datapath: `match: ip4.dst == <FIP>` / `ip6.dst == <FIP>` with
`actions: ct_dnat(<ip>);` (lr_in_dnat stage) and `match: ip4.src == <internal>` /
`ip6.src == <internal>` with `actions: ct_snat(<FIP>);` (lr_out_snat stage). The
exporter keeps a single FIP mode and needs no NB access at all — the exporter
stays SB-only:

- **Inventory from SB `Logical_Flow` (`internal/state/fip.go` & `sb.go`).** Both `monitor_cond_since` and `select`
  filter `Logical_Flow` **server-side** to only the two FIP NAT stages and
  request only `match`, `actions`, and `logical_datapath`:
  - `monitor_cond_since` uses **one** `<monitor-cond-request>` entry whose `where`
    array OR-combines (ovsdb-server's `ovsdb_condition_match_any_clause` in
    `ovsdb/condition.c`; the exporter-side builder is `lfMonitorWhere` in
    `internal/state/sb.go`)
    `external_ids includes ["map",[["stage-name","lr_in_dnat"]]]` and
    `external_ids includes ["map",[["stage-name","lr_out_snat"]]]` (`ovsdb-server`
    in `ovsdb/monitor.c` forbids listing the same column in multiple monitor entries
    per table, adding `logical_datapath != ["set",[]]` inside `monitor_cond` `where`
    would OR-match every non-dp-group flow in the DB, and `NoV1Fallback` prevents
    falling back to v1 `monitor` when server-side `where` filters are required);
  - `select` uses two AND-evaluated ops (`lf_dnat` and `lf_snat`), each pairing
    the `stage-name` clause with `logical_datapath != ["set",[]]`.
  `northd` stamps `external_ids:stage-name` unconditionally in OVN 24.03 and
  26.03, and using the same map-membership conditions on every node lets
  `sb-relay` share a single `ovsdb_monitor` cache across the fleet. Distributed
  Routers always populate `logical_datapath` (per-router `inport`/`outport`
  matches prevent datapath-group sharing); note that multiple Gateway Routers
  (`options:chassis`) sharing an identical `dnat_and_snat` `(external_ip, logical_ip)`
  rule merge into a `Logical_DP_Group` with an empty `logical_datapath` and are
  excluded (either server-side in `select` or in `parseLFRow`/`buildFIPsFromParsed`).
  Client-side Phase 1 filters out non-FIP rows inside those
  two stages, and a strict parser re-validates every row (statement-level single-IP
  `ct_dnat`/`ct_snat` actions, a single bare host address per `ip4.dst`/`ip6.dst`
  or `ip4.src`/`ip6.src` token, strict family parity between match and action,
  RFC 5952 canonicalization via `netip.ParseAddr` — LB backends' multi-arg
  `ct_dnat`, hairpin `ct_dnat`, subnet SNAT CIDRs, zone IDs, and IPv4-mapped IPv6
  addresses are skipped). Because every logical router carries default `lr_in_dnat` /
  `lr_out_snat` rows even with zero FIPs configured, the pre-filter row count
  (`RawLFRows`) is exposed as `ovn_port_metrics_sb_objects{type="logical_flow"}`
  alongside `type="fip"` and logs a once-per-episode `slog` `WARN` if 0 rows arrive
  while logical routers exist (smoke-check against AND-semantics or missing
  `external_ids:stage-name`). The two halves are joined on `(logical_datapath, internal, fip)`:
  only pairs present on BOTH sides form a FIP (a dnat-only rule does not pass
  the join — a FIP entry point is a bidirectional mapping). Pairs on a
  non-router datapath are skipped. (Note: OVSDB string-column `includes` on
  `actions` matches zero rows, whereas map-column `includes` on `external_ids`
  is native RFC 7047 map subset matching.)
- **Traffic from the router pipeline** (`--traffic.fip`, family
  `ovn_fip_traffic_*`). Two extra dumps: `lr_in_unsnat` for ingress —
  flows matching `ip4.dst`/`ip6.dst == FIP` with a bare `ct(...,nat)` action — and
  `lr_out_undnat` for egress — flows matching `ip4.src`/`ip6.src ==` the internal
  address, same bare-nat shape. `internal/ofclient/client.go` decodes both
  IPv4 (`OXM_OF_IPV4_SRC`/`OXM_OF_IPV4_DST`) and exact `/128` IPv6
  (`OXM_OF_IPV6_SRC`/`OXM_OF_IPV6_DST`, rejecting masked prefixes
  `0x80003520`/`0x80003720` and IPv4-mapped IPv6 literals) in RFC 5952 form;
  `internal/collector/fiptables_detect.go` matches via `IPDst()`/`IPSrc()`. The unsnat/undnat stages carry the FULL
  bidirectional FIP traffic: for a `dnat_and_snat` record the reply packets
  are conntrack-rewritten at undnat and never reach the snat commit table's
  `ip4.src`/`ip6.src ==` flows (measured live: n_packets=0 there), while unsnat sees
  every inbound packet to the FIP external IP. Flows are attributed to the
  router via the metadata match, so a shared address on different routers
  never cross-counts. This is the exact north-south traffic at the
  termination point, independent of binding — including keepalived failover.
  Cost: two extra dumps per scrape on every chassis where the router
  datapath is realized (empty on chassis without it). Table numbers are
  auto-detected by default from the switch's live flows via a streaming
  `OFPTT_ALL` dump on an isolated session (`DumpAllFlowsFilteredContext`)
  with exponential probe backoff (1m–15m) on failures, re-detecting when FIP
  flows silently vanish or switch inventories appear — follows what
  `ovn-controller` actually programmed, correct under mixed SB/controller
  upgrades; `--of.table.fip-dnat`/`--of.table.fip-snat` remain explicit
  overrides (with a once-per-episode WARN if pinned to commit-shaped tables
  instead of unsnat/undnat). Version reference: on OVN 24.03 unsnat=13,
  dnat=16, undnat=46, snat=48; on OVN 26.03 unsnat=13, dnat=18, undnat=49,
  snat=51 (the new pipeline inserts pass-through stages at the old numbers).

Entry point inventory: `ovn_fip_info` reports FIP → router → bound port
per chassis hosting the port (port resolved via the
`logical_ip → Port_Binding mac addresses` join). Virtual VIP ports
(Port_Binding `type=virtual`) are never bound themselves: their inventory
series is reported from the chassis of the virtual binding's chassis column
when populated, else from the first bound parent from `options:virtual-parents`
(the active octavia amphora); with no bound parent the entry point is realized
nowhere and emits no inventory series. Under `--cms=openstack`, `CMS` adds
`project_id`, `port_name`, `entry_kind` (`lb` = octavia VIP port, `vm` =
tenant VIF / keepalived VIP), and `device_id` on `ovn_fip_info` plus
`project_id` on `ovn_fip_traffic_*`; under the default `--cms=none`, these
CMS-scoped labels are omitted entirely.

Counting rules (documented in the metric help texts): never SUM
`direction`; never SUM the FIP families with `ovn_port_traffic_*` (the
same packets are counted in both); `sum by (fip)` across `chassis` is the
fleet total (a FIP's flows live on one chassis at a time; during a DVR
rebind both chassis may emit briefly).

## Data path diagram

```mermaid
flowchart TB
    subgraph NODE["Chassis: compute / gateway (each runs its own exporter instance)"]
        direction TB
        subgraph EXP["ovn-port-metrics-exporter :10555"]
            direction TB
            COL["internal/collector<br/>in-flight coalescing · TTL reuse<br/>CollectorFor(ctx) · /readyz warmup"]
            OF["internal/ofclient<br/>own OpenFlow 1.3 client<br/>OFPST_FLOW dumps (IPv4 + IPv6)"]
            ST["internal/state (Loader + CMS)<br/>HA failover · parsed-row cache<br/>Clone + MergeOVS snapshot"]
            DB["internal/ovsdbclient<br/>RFC 7047 JSON-RPC (unix/tcp/ssl)<br/>TLS 1.2+ / mTLS · log/slog"]
        end

        subgraph OVS["Local OVS / OVN data plane"]
            MGMT["br-int.mgmt<br/>OpenFlow mgmt unix socket"]
            OVSDB["<rundir>/db.sock<br/>local OVS DB<br/>(iface-id ↔ ofport, SSL table)"]
            T65["table 65<br/>LOG_TO_PHY"]
            T0["table 0<br/>PHY_TO_LOG"]
            OVSCH["Open_vSwitch<br/>external_ids:ovn-remote"]
        end
    end

    subgraph CLUSTER["OVN cluster (SB reachable from all nodes)"]
        SBN["OVN SB ovn-sb db<br/>(tcp:/ssl: list for HA)"]
        SBN2["OVN SB standby"]
    end

    PROM["Prometheus<br/>scrape /metrics (interval is<br/>a deployment setting)<br/>external label bundle=cluster"]
    GRAF["Grafana dashboard<br/>ovn-port-metrics"]

    COL -- "parallel: OF dumps" --> OF
    OF -- "unix OFPST_FLOW / TABLE / PORT" --> MGMT
    MGMT --- T65
    MGMT --- T0
    OF -- "flow stats:<br/>packets/bytes, metadata,<br/>reg15, in_port, actions" --> COL

    COL -- "parallel: resolve metadata" --> ST
    ST -- "monitor_cond_since (select fallback opt-in)" --> DB
    DB -- "unix" --> OVSDB
    DB -- "tcp/ssl, random sticky-order<br/>(HA failover + cooldown)" --> SBN
    SBN -.- SBN2
    OVSCH -- "auto-discovery of<br/>SB endpoint list" --> OVSDB
    ST -- "ports, routers, addresses<br/>(Port_Binding.mac / neutron:cidrs),<br/>chassis, locality, CMS labels" --> COL

    COL -- "metrics" --> PROM
    PROM --> GRAF
```

## Table 65 flow classification

```mermaid
flowchart TB
    F["table 65 flow<br/>metadata = dp tunnel key, reg15 = port key"] --> CL{"action contains<br/>NXAST_CLONE?"}
    CL -- "yes (clone)" --> DP{"dp = ?"}
    DP -- "logical router datapath" --> EGR["router LRP (or cr- redirect port)<br/>EGRESS of router port"]
    DP -- "logical switch datapath" --> ING["join LSP → peer LRP<br/>INGRESS of router port<br/>(via CMS.ResolvePeerLRP)"]
    CL -- "no (plain output)" --> TAP{"output ofport is<br/>local tap of the VIF?"}
    TAP -- "yes" --> VMI["VM INGRESS<br/>(deliversLocally)"]
    TAP -- "no (tunnel port)" --> SKIP["skip — remote delivery,<br/>avoids cross-chassis double count"]
    T0["table 0: in_port priority 100,<br/>no VLAN/conjunction"] --> VME["VM EGRESS<br/>(in_port ofport → iface-id)"]
```

## Invariants (validated with iperf, ~0.2% residual)

- L2 (intra-subnet) traffic never produces router-port series.
- Routed L3 traffic holds byte-exact:
  `VM egress(sender) == LRP ingress == peer-LRP egress == VM ingress(receiver)`.
- Both directions of a routed path are visible on the chassis where the
  packets physically flow (distributed routing); the peer LRP counters of a
  remote router port appear on the chassis hosting its `cr-` redirect.

## CMS metadata enrichment separation (`v0.6.0`)

### Design rationale

- **Single codebase over parallel release lines:** splitting vanilla OVN and
  OpenStack into separate exporter branches/binaries would duplicate more than
  95% of the codebase — OpenFlow framing, OVSDB monitor state machine, HA
  failover, scrape budget, and bridge/sysfs collectors — and is explicitly avoided.
- **Explicit adapter selection over stacked fallback chains:** chaining implicit
  cross-CMS fallbacks (`try CMS A -> try CMS B -> try native OVN`) does not
  scale cleanly when additional CMS integrations are introduced:
  - a **native OVN** deployment turns off all OpenStack heuristics explicitly
    and resolves solely from native OVN schema columns/options;
  - an **OpenStack** deployment evaluates OpenStack attribution and naming rules
    **first** and deterministically rather than as a tail fallback;
  - future CMS layers (for example `ovn-kubernetes` reading `k8s.ovn.org/*`)
    plug into a clean boundary rather than adding yet another branch to core
    lookup helpers.

### `internal/state/cms.go` architecture

In `v0.6.0`, CMS-specific label extraction and peer/display-name resolution sit
behind the explicit `CMS` interface in `internal/state/cms.go`, selected at
startup via `--cms` (`ORE_CMS`, default `"none"`, allowed values `"none"` |
`"openstack"`):

```mermaid
flowchart LR
    CORE["OVN Core (CMS-agnostic)<br/>OF dumps · SB monitor_cond_since · native bindings"]
    ADAPT["Selected CMS Adapter (--cms)<br/>internal/state/cms.go"]
    NONE["none (default, native OVN)<br/>options:peer · name · mac · virtual-ip"]
    OS["openstack (Neutron / Nova / Octavia)<br/>neutron:* · name2 · lrp-* · entry_kind"]
    K8S["future CMS (e.g. ovn-kubernetes)<br/>k8s.ovn.org/* annotations"]
    COL["Collector & Prometheus metrics"]

    CORE --> ADAPT
    ADAPT --> NONE
    ADAPT --> OS
    ADAPT -.-> K8S
    NONE --> COL
    OS --> COL
    K8S -.-> COL
```

- **Slimmed `CMS` interface, schema validation, and factory (`NewCMS`):**
  - `Name() string`
  - `DatapathDisplayName(dp *Datapath) string`
  - `ResolvePeerLRP(lsp *Port, st *State) (lrpName string, routerDP *Datapath, ok bool)`
  - `ResolvePeerLSP(lrp *Port, st *State) (*Port, bool)`
  - `PortAddresses(p *Port) []string`
  - `PortNetworkFallback(p *Port) string`
  - `PreferVMInfoPort(a, b *Port) int`
  - `Labels() LabelSchema` (`RouterPortInfo`, `VMPortInfo`, `FIPInfo`, `FIPTraffic`)
  - `RouterPortInfoValues(p *Port) []string`
  - `VMPortInfoValues(p *Port) []string`
  - `FIPInfoValues(p *Port) []string`
  - `FIPTrafficValues(st *State, fip FIP) []string`
  - Shared router-port traversal (`State.RouterPortAddresses` and
    `State.RouterPortNetwork`) is hoisted into `internal/state/model.go` so
    adapters supply only metadata extraction and fallback logic.
  - `ValidateCMS(c CMS) error` verifies Prometheus label-name syntax, rejects
    duplicates or collisions with base family labels, and checks nil-safe value
    slice lengths against `Labels()`. `AlignLabelValues(vals, want)` guards
    metric emission without allocating when lengths already match.
  - `NewCMS(name string) (CMS, error)` accepts `"none"` and `"openstack"`, runs
    `ValidateCMS`, and rejects unknown values at startup.
- **State & Loader wiring:**
  - `State.CMS() CMS` returns `cmsNone{}` when the internal `cms` field is nil
    (zero-value structs never panic); `State.SetCMS(CMS)` defaults nil to
    `cmsNone{}`; `State.Clone()` preserves `cms` via shallow struct copy.
  - `State.DisplayName(dp *Datapath)` and `State.PortAddresses(p *Port)`
    delegate directly to `s.CMS()`.
  - `Loader.CMS` and `Loader.NeedPortMAC` (`(cfg.RouterPortsEnabled || cfg.VMPortsEnabled) && cfg.CMS == "none"`)
    propagate to `sbReplica` and `buildSBStateWithCMS` / `loadSBWithOpts`, ensuring
    `Port_Binding.mac` is included whenever `fipEnabled || needPortMAC` so native
    OVN router and VM `addresses` work without Neutron.
- **`none` adapter (default — strictly native OVN):**
  - Zero references to `neutron:*`, `lrp-<uuid>`, `external_ids:name2`,
    `octavia*`, or `compute:*`.
  - `DatapathDisplayName` returns `dp.Name` only; `ResolvePeerLRP` checks
    optional NB `lspRouterPort` then native `options:peer` -> `PortByName[peer]`
    -> logical-router datapath; `ResolvePeerLSP` dereferences `chassisredirect`
    via `PeerName` then checks native `options:peer` -> logical-switch datapath;
    `PortAddresses` returns deduplicated `p.Addresses` (`Port_Binding.mac` and
    `options:virtual-ip`); `PortNetworkFallback` returns `""`;
    `PreferVMInfoPort` returns `0` (UUID tiebreak); `Labels()` and all four
    `*Values()` methods return empty/`nil`, so CMS labels are omitted from
    Prometheus descriptors.
- **`openstack` adapter (Neutron / Nova / Octavia):**
  - Evaluates OpenStack attribution first (`dp.Name2` fallback `dp.Name`,
    `lrp-<uuid>` join resolution + `neutron:device_id` LR match, `neutron:cidrs`
    addresses, `neutron:network_name` fallback, `neutron:device_id` VM info
    preference) and appends CMS labels: `ext_gw` on `ovn_router_port_info`;
    `project_id`, `device_id`, `fip` on `ovn_vm_port_info`; `project_id`,
    `port_name`, `entry_kind` (`lb` / `vm` / `""`), `device_id` on `ovn_fip_info`;
    and `project_id` on `ovn_fip_traffic_*`.

## Dashboard & Recording Rules Parity Verification

`internal/collector/dashboard_parity_test.go` verifies shipped assets against
the live `Exporter.Describe` output for both `--cms=openstack` and `--cms=none`:
- checks every PromQL expression across `dashboards/*.json` and
  `recording-rules/ovn-port-metrics.rules.yaml` for balanced delimiters, valid
  metric names, and valid selector/grouping/join labels (including `by`,
  `without`, `on`, `ignoring`, `group_left`, `group_right`, and `label_replace` /
  `label_join` destination labels);
- performs strict structural YAML validation on
  `recording-rules/ovn-port-metrics.rules.yaml` (top-level `groups:`, even
  indentation, non-empty group names, `rules:` ordering, and `expr:` parsing).
