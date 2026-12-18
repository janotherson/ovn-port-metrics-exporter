# Changelog

## v0.5.2 (2026-12-18)

Initial public release of `ovn-port-metrics-exporter` (`v0.5.2`), tested against OVN 24.03 / 26.03 and OVS 3.x (including OpenFlow 1.3 hello negotiation against switches advertising OF 1.4/1.5 `0x05`/`0x06` and `OFPHET_VERSIONBITMAP` bit 4).

### Highlights

- **Per-port OVN traffic & inventory metrics (`ovn_port_traffic_*`, `ovn_port_info`):**
  - Collects logical router port (LRP, `--router-ports.enabled=true`) and VM VIF port (`--vm-ports.enabled=false`) counters directly via OpenFlow 1.3 (`br-int`, `OFTABLE_LOG_TO_PHY=65` / `OFTABLE_PHY_TO_LOG=0`) and enriches them from OVN Southbound + local OVS DB (`SB-only` by default via `neutron` `external_ids` and `neutron:cidrs`, with optional `--ovn.nb-endpoint`).
  - Emits redundant chassis-local `ovn_port_info{kind="router"}` across every node for self-contained joins (aggregate router info series with `max`/`count`, never `sum`), and aligns router `network` labels with peer logical-switch `DisplayName`.
- **Distributed per-FIP traffic accounting (`--traffic.fip`):**
  - `ovn_fip_router_traffic_{packets,bytes}_total{chassis,project,router,fip,direction}` counts router-pipeline traffic in `lr_in_unsnat` (`ingress`, `ip4.dst == <FIP>`) and `lr_out_undnat` (`egress`, `ip4.src == <internal IP>`) regardless of binding location; fleet total is `sum by (fip)`.
  - `ovn_fip_info{...}` exposes bound entry points (`entry_kind`: `lb` / `vm` / empty), degrading cleanly to empty OpenStack labels on vanilla OVN.
  - Automatic FIP OpenFlow table detection (`--of.table.fip-dnat=0`, `--of.table.fip-snat=0`) via a streaming `OFPTT_ALL` dump on an isolated session (OVN 24.03: `13`/`46`; OVN 26.03: `13`/`49`), re-probing with exponential backoff (`1m`–`15m`) if flows disappear for 3 consecutive healthy scrapes.
- **Conditional OVN SB monitor, server-side filtering & double-hit elimination:**
  - Persistent `monitor_cond_since` (`update3`) replica (`--cache.sb-monitor=true`, default) with `last_txn_id` delta resume and automatic `monitor_cond` fallback on older servers, unlocked `Snapshot()` reads, and two-phase `apply()`. `NoV1Fallback` disables falling back to RFC 7047 v1 `monitor` whenever server-side `where` filtering is active (`--traffic.fip` or VIF omission), preventing legacy v1 servers from streaming the unfiltered `Logical_Flow` table.
  - **Server-side `Logical_Flow` filtering:** restricts `monitor_cond_since` (one `Logical_Flow` request with OR-ed `external_ids includes ["map", [["stage-name", "lr_in_dnat"]]]` / `"lr_out_snat"` clauses) and `select` queries (`lf_dnat`, `lf_snat`, adding non-empty `logical_datapath`) to only the two FIP NAT stages and requests only `match`, `actions`, and `logical_datapath` — enabling shared `ovsdb_monitor` caching across the fleet on `sb-relay`.
  - **`Logical_Flow` row-count smoke-check:** exposes pre-filter `Logical_Flow` and resolved `fip` counts via `ovn_port_metrics_sb_objects{type="logical_flow"|"fip"}` (and `lf_rows` in `cmd/loaddebug`), and logs a once-per-episode `[warn]` when 0 raw `Logical_Flow` rows arrive while logical routers exist (flagging AND-semantics `where` evaluation or missing `external_ids:stage-name`).
  - **Server-side `Port_Binding` filtering:** omits `mac` when `--traffic.fip=false`, and filters out VM VIF rows (`type != ""`) when `--vm-ports.enabled=false`, `--traffic.fip=false`, and `--of.port-stats.enabled=false` are all off.
  - **Monitor-only mode (`--cache.sb-select-fallback=false`, env `ORE_CACHE_SB_SELECT_FALLBACK`, default `false`):** eliminates startup and reconnect `select` double-hits by seeding the replica directly (`WaitSeeded`), serving stale snapshots during reconnects (`ovn_port_metrics_sb_age_seconds`), failing over across HA endpoints inside `sbReplica`, and preserving full-jitter triangular-ladder resubscribe backoff (`1, 3, 6, 10, 15, 21, 28, 30m` cap).
- **Rollups, bridge stats, OVS internal & netdev counters:**
  - Per-chassis `ovn_network_traffic_*` and `ovn_traffic_{packets,bytes}_total{kind="router"}` rollups computed in one flow pass and gated by `--traffic.chassis-rollup=true`.
  - `OFPST_AGGREGATE` (`ovn_bridge_flows`, `ovn_bridge_flow_*`), `OFPST_TABLE` (`ovn_bridge_table_*`, `ovn_bridge_table_info`), `OFPST_PORT` (`ovn_interface_*`), OVSDB `Interface.statistics` (`ovn_ovs_interface_*`), and sysfs `genev_sys_*` drop counters (`ovn_netdev_*`) with `UINT64_MAX` normalization.
- **Scrape safety, packaging, rules & dashboards:**
  - Parallel OpenFlow dumps over a multiplexed `Session`, single-flight scrape guard bounded by `--scrape.budget=45s`, sticky-random HA endpoint selection (`--ovn.sb-endpoint-order=random`), and 512 MiB OVSDB frame decode cap.
  - `/healthz`, strict `--web.metrics-path`, `--version`, multi-arch `scratch` `Dockerfile`, `cmd/loaddebug`, recording rules ([`recording-rules/ovn-port-metrics.rules.yaml`](recording-rules/ovn-port-metrics.rules.yaml)), and Grafana dashboards ([`dashboards/ovn-port-metrics.json`](dashboards/ovn-port-metrics.json), [`dashboards/ovn-port-metrics-rules.json`](dashboards/ovn-port-metrics-rules.json), [`dashboards/ovn-port-metrics-fip.json`](dashboards/ovn-port-metrics-fip.json)).
