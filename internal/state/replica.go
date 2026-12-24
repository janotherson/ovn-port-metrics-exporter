// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
	"crypto/tls"
	"log/slog"
	"maps"
	"math/rand/v2"
	"reflect"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/ovsdbclient"
)

// sbReplica keeps a live copy of the SB tables via an RFC 7047 monitor
// subscription on a persistent connection. Full SB loads happen only on
// startup and after connection loss instead of on every cache miss.
//
// Snapshot semantics match Loader's TTL cache: the returned *State is
// immutable and shared between concurrent scrapes (callers Clone() before
// merging the OVS part). Parsed immutable row records are cached per UUID
// alongside r.rows so Snapshot() only links/indexes pre-parsed records.
type sbReplica struct {
	fipEnabled     bool
	omitVIFs       bool
	needPortMAC    bool
	cms            CMS
	tlsCfg         *tls.Config
	logger         *slog.Logger
	immediateFirst bool

	mu        sync.Mutex
	endpoints []string // candidate SB endpoints in failover order
	epIdx     int      // index into endpoints of the active ep
	ep        string
	epChanged bool
	cli       *ovsdbclient.Client
	rows      map[string]map[string]ovsdbclient.Row // table -> uuid -> row (for update2/update3 diffs)

	// Per-UUID immutable parsed caches updated incrementally during applyCond.
	parsedDPs     map[string]*parsedDP
	parsedPorts   map[string]*parsedPort
	parsedChassis map[string]chassisEntry
	parsedEncaps  map[string]string
	parsedLFs     map[string]parsedLF

	// lfRawUUIDs tracks UUIDs of all Logical_Flow rows received from SB before
	// Phase 1 client-side filtering drops non-FIP/default rows. Feeds State.RawLFRows.
	lfRawUUIDs map[string]struct{}
	built      *State // invalidated on any change
	epoch      uint64 // bumped on endpoint change / reset / initial dump
	gen        uint64 // bumped on every state mutation/reset
	alive      bool
	seeded     bool
	seededAt   time.Time
	seededCh   chan struct{} // closed while seeded==true; replaced when seeded clears
	lastTxnID  string        // latest OVSDB txn UUID from monitor_cond_since / update3

	ladderScale time.Duration

	stopOnce sync.Once
	stopCh   chan struct{}
	done     chan struct{}
}

const ladderCapMinutes = 30

func ladderWindow(fails int, scale time.Duration) time.Duration {
	n := fails + 1
	minutes := n * (n + 1) / 2
	if minutes > ladderCapMinutes {
		minutes = ladderCapMinutes
	}
	return time.Duration(minutes) * scale
}

func fullJitter(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	return time.Duration(rand.Int64N(int64(d)))
}

var defaultLadderScale = time.Minute

func newSBReplica(ep string, fipEnabled bool) *sbReplica {
	return newSBReplicaWithOpts(ep, fipEnabled, false)
}

func newSBReplicaWithOpts(ep string, fipEnabled, omitVIFs bool) *sbReplica {
	return newSBReplicaEndpoints([]string{ep}, fipEnabled, omitVIFs, false)
}

func newSBReplicaEndpoints(endpoints []string, fipEnabled, omitVIFs, immediateFirst bool) *sbReplica {
	return newSBReplicaEndpointsWithCMS(endpoints, fipEnabled, omitVIFs, false, immediateFirst, nil)
}

func newSBReplicaEndpointsWithCMS(endpoints []string, fipEnabled, omitVIFs, needPortMAC, immediateFirst bool, cms CMS) *sbReplica {
	return newSBReplicaWithOptions(endpoints, fipEnabled, omitVIFs, needPortMAC, immediateFirst, cms, nil, nil)
}

func newSBReplicaWithOptions(endpoints []string, fipEnabled, omitVIFs, needPortMAC, immediateFirst bool, cms CMS, tlsCfg *tls.Config, logger *slog.Logger) *sbReplica {
	if cms == nil {
		cms = cmsNone{}
	}
	var clonedTLS *tls.Config
	if tlsCfg != nil {
		clonedTLS = tlsCfg.Clone()
	}
	eps := slices.Clone(endpoints)
	ep := ""
	if len(eps) > 0 {
		ep = eps[0]
	}
	return &sbReplica{
		endpoints:      eps,
		ep:             ep,
		cli:            ovsdbclient.NewClientWithOptions(ep, ovsdbclient.ClientOptions{TLSConfig: clonedTLS, Logger: logger}),
		fipEnabled:     fipEnabled,
		omitVIFs:       omitVIFs,
		needPortMAC:    needPortMAC,
		cms:            cms,
		tlsCfg:         clonedTLS,
		logger:         logger,
		immediateFirst: immediateFirst,
		rows:           map[string]map[string]ovsdbclient.Row{},
		parsedDPs:      map[string]*parsedDP{},
		parsedPorts:    map[string]*parsedPort{},
		parsedChassis:  map[string]chassisEntry{},
		parsedEncaps:   map[string]string{},
		parsedLFs:      map[string]parsedLF{},
		seededCh:       make(chan struct{}),
		ladderScale:    defaultLadderScale,
		stopCh:         make(chan struct{}),
		done:           make(chan struct{}),
	}
}

func (r *sbReplica) clientOpts() ovsdbclient.ClientOptions {
	return ovsdbclient.ClientOptions{
		TLSConfig: r.tlsCfg,
		Logger:    r.logger,
	}
}

func (r *sbReplica) initParsedLocked() {
	r.rows = map[string]map[string]ovsdbclient.Row{}
	r.parsedDPs = map[string]*parsedDP{}
	r.parsedPorts = map[string]*parsedPort{}
	r.parsedChassis = map[string]chassisEntry{}
	r.parsedEncaps = map[string]string{}
	r.parsedLFs = map[string]parsedLF{}
}

func (r *sbReplica) clearRowsLocked() {
	r.rows = nil
	r.parsedDPs = nil
	r.parsedPorts = nil
	r.parsedChassis = nil
	r.parsedEncaps = nil
	r.parsedLFs = nil
	r.lfRawUUIDs = nil
}

// Endpoint returns the SB endpoint this replica currently follows.
func (r *sbReplica) Endpoint() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.ep
}

// setEndpoints updates the replica's HA failover candidate list.
func (r *sbReplica) setEndpoints(eps []string) {
	if len(eps) == 0 {
		return
	}
	r.mu.Lock()
	r.endpoints = slices.Clone(eps)
	if idx := slices.Index(r.endpoints, r.ep); idx >= 0 {
		r.epIdx = idx
		r.mu.Unlock()
		return
	}
	r.epIdx = 0
	r.ep = r.endpoints[0]
	oldCli := r.cli
	r.cli = ovsdbclient.NewClientWithOptions(r.ep, r.clientOpts())
	r.alive = false
	r.epChanged = true
	if r.seeded {
		r.seeded = false
		r.seededCh = make(chan struct{})
	}
	r.clearRowsLocked()
	r.lastTxnID = ""
	r.built = nil
	r.epoch++
	r.gen++
	r.mu.Unlock()
	if oldCli != nil {
		oldCli.Close()
	}
}

// WaitSeeded blocks until the replica is alive and seeded, stopped, or ctx is done.
func (r *sbReplica) WaitSeeded(ctx context.Context) bool {
	for {
		r.mu.Lock()
		if r.alive && r.seeded {
			r.mu.Unlock()
			return true
		}
		ch := r.seededCh
		r.mu.Unlock()
		select {
		case <-ch:
			if r.healthy() {
				return true
			}
			select {
			case <-r.stopCh:
				return false
			case <-ctx.Done():
				return false
			default:
			}
		case <-r.stopCh:
			return false
		case <-ctx.Done():
			return false
		}
	}
}

func (r *sbReplica) healthy() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.alive && r.seeded
}

// buildHook, when non-nil, runs inside Snapshot's unlocked build window.
// Test-only injection point; nil in production.
var buildHook func(r *sbReplica)

// Snapshot returns the current state when the subscription is healthy.
// Rebuilding from pre-parsed immutable row records runs unlocked so concurrent
// apply() calls are never stalled by indexing.
func (r *sbReplica) Snapshot() (*State, bool) {
	r.mu.Lock()
	if !r.alive || !r.seeded {
		r.mu.Unlock()
		return nil, false
	}
	if r.built != nil {
		st := r.built
		if r.fipEnabled {
			rawLFRows := len(r.lfRawUUIDs)
			if st.RawLFRows != rawLFRows && (rawLFRows == 0 || st.RawLFRows == 0) {
				cp := *st
				cp.RawLFRows = rawLFRows
				r.built = &cp
				st = r.built
			}
		}
		r.mu.Unlock()
		return st, true
	}
	dps := make([]*parsedDP, 0, len(r.parsedDPs))
	for _, dp := range r.parsedDPs {
		dps = append(dps, dp)
	}
	ports := make([]*parsedPort, 0, len(r.parsedPorts))
	for _, p := range r.parsedPorts {
		ports = append(ports, p)
	}
	chassis := maps.Clone(r.parsedChassis)
	encaps := maps.Clone(r.parsedEncaps)
	var lfs []parsedLF
	if r.fipEnabled && len(r.parsedLFs) > 0 {
		lfs = make([]parsedLF, 0, len(r.parsedLFs))
		for _, lf := range r.parsedLFs {
			lfs = append(lfs, lf)
		}
	}
	rawLFRows := len(r.lfRawUUIDs)
	epoch := r.epoch
	gen := r.gen
	r.mu.Unlock()

	if buildHook != nil {
		buildHook(r)
	}
	st, err := buildStateFromParsed(dps, ports, chassis, encaps, lfs, r.cms)
	if err != nil {
		return nil, false
	}
	if r.fipEnabled {
		st.RawLFRows = rawLFRows
	}
	r.mu.Lock()
	if !r.alive || !r.seeded || r.epoch != epoch {
		r.mu.Unlock()
		return nil, false
	}
	if r.gen == gen {
		r.built = st
	}
	r.mu.Unlock()
	return st, true
}

type lfUpdate struct {
	del     bool
	next    ovsdbclient.Row
	raw     ovsdbclient.Row
	partial bool
	diff    bool

	dp      *parsedDP
	port    *parsedPort
	chassis chassisEntry
	encapIP string
	lf      parsedLF
}

func (r *sbReplica) setParsedFromUpdateLocked(table, uuid string, u lfUpdate) {
	switch table {
	case "Datapath_Binding":
		if r.parsedDPs == nil {
			r.parsedDPs = map[string]*parsedDP{}
		}
		r.parsedDPs[uuid] = u.dp
	case "Port_Binding":
		if r.parsedPorts == nil {
			r.parsedPorts = map[string]*parsedPort{}
		}
		r.parsedPorts[uuid] = u.port
	case "Chassis":
		if r.parsedChassis == nil {
			r.parsedChassis = map[string]chassisEntry{}
		}
		r.parsedChassis[uuid] = u.chassis
	case "Encap":
		if r.parsedEncaps == nil {
			r.parsedEncaps = map[string]string{}
		}
		r.parsedEncaps[uuid] = u.encapIP
	case lfTable:
		if r.parsedLFs == nil {
			r.parsedLFs = map[string]parsedLF{}
		}
		r.parsedLFs[uuid] = u.lf
	}
}

func (r *sbReplica) delParsedLocked(table, uuid string) {
	switch table {
	case "Datapath_Binding":
		delete(r.parsedDPs, uuid)
	case "Port_Binding":
		delete(r.parsedPorts, uuid)
	case "Chassis":
		delete(r.parsedChassis, uuid)
	case "Encap":
		delete(r.parsedEncaps, uuid)
	case lfTable:
		delete(r.parsedLFs, uuid)
	}
}

func (r *sbReplica) parseAndStoreLocked(table, uuid string, next ovsdbclient.Row, preParsedLF *parsedLF) {
	switch table {
	case "Datapath_Binding":
		if r.parsedDPs == nil {
			r.parsedDPs = map[string]*parsedDP{}
		}
		r.parsedDPs[uuid] = parseDatapathRow(next)
	case "Port_Binding":
		if r.parsedPorts == nil {
			r.parsedPorts = map[string]*parsedPort{}
		}
		r.parsedPorts[uuid] = parsePortRow(next)
	case "Chassis":
		if r.parsedChassis == nil {
			r.parsedChassis = map[string]chassisEntry{}
		}
		_, entry := parseChassisRow(next)
		r.parsedChassis[uuid] = entry
	case "Encap":
		if r.parsedEncaps == nil {
			r.parsedEncaps = map[string]string{}
		}
		_, ip := parseEncapRow(next)
		r.parsedEncaps[uuid] = ip
	case lfTable:
		if r.parsedLFs == nil {
			r.parsedLFs = map[string]parsedLF{}
		}
		if preParsedLF != nil {
			r.parsedLFs[uuid] = *preParsedLF
		} else {
			r.parsedLFs[uuid] = parseLFRow(next)
		}
	}
}

func extractFullRow(row ovsdbclient.Row) (map[string]any, bool) {
	for _, k := range []string{"new", "initial", "insert"} {
		if m, ok := row[k].(map[string]any); ok {
			return m, true
		}
	}
	return nil, false
}

func (r *sbReplica) apply(changes ovsdbclient.MonitorChanges, initial bool) {
	r.applyCond(changes, initial, "")
}

func (r *sbReplica) applyCond(changes ovsdbclient.MonitorChanges, initial bool, txnID string) {
	r.mu.Lock()
	seeded := r.seeded
	canResume := !seeded && !initial && r.lastTxnID != "" && r.rows != nil && txnID != ""
	r.mu.Unlock()
	if !seeded && !initial && !canResume {
		return
	}

	// Phase 1 — unlocked normalization and row parsing.
	updates := make(map[string]map[string]lfUpdate, len(changes))
	var lfRawAdd, lfRawDel []string
	for table, rows := range changes {
		if table == lfTable && !r.fipEnabled {
			continue
		}
		var ups map[string]lfUpdate
		if table == lfTable && initial {
			ups = map[string]lfUpdate{}
		} else {
			ups = make(map[string]lfUpdate, len(rows))
		}
		for uuid, row := range rows {
			switch {
			case len(row) == 0:
				if table == lfTable && !initial {
					lfRawDel = append(lfRawDel, uuid)
				}
				if initial && table == lfTable {
					continue
				}
				ups[uuid] = lfUpdate{del: true}
			default:
				if fullImg, ok := extractFullRow(row); ok {
					if table == lfTable {
						lfRawAdd = append(lfRawAdd, uuid)
					}
					next := make(ovsdbclient.Row, len(fullImg)+1)
					for col, v := range fullImg {
						next[col] = v
					}
					if next["_uuid"] == nil {
						next["_uuid"] = []any{"uuid", uuid}
					}
					u := lfUpdate{next: next}
					switch table {
					case "Datapath_Binding":
						u.dp = parseDatapathRow(next)
					case "Port_Binding":
						u.port = parsePortRow(next)
					case "Chassis":
						_, u.chassis = parseChassisRow(next)
					case "Encap":
						_, u.encapIP = parseEncapRow(next)
					case lfTable:
						lf := parseLFRow(next)
						if !lf.isCandidate() {
							if initial {
								continue
							}
							ups[uuid] = lfUpdate{del: true}
							continue
						}
						u.lf = lf
					}
					ups[uuid] = u
				} else if mv, ok := row["modify"].(map[string]any); ok {
					if table == lfTable {
						lfRawAdd = append(lfRawAdd, uuid)
					}
					ups[uuid] = lfUpdate{raw: mv, partial: true, diff: true}
				} else if _, hasDel := row["delete"]; hasDel {
					if table == lfTable && !initial {
						lfRawDel = append(lfRawDel, uuid)
					}
					if initial && table == lfTable {
						continue
					}
					ups[uuid] = lfUpdate{del: true}
				} else if _, ok := row["old"]; ok {
					if table == lfTable && !initial {
						lfRawDel = append(lfRawDel, uuid)
					}
					if initial && table == lfTable {
						continue
					}
					ups[uuid] = lfUpdate{del: true}
				} else {
					if table == lfTable {
						lfRawAdd = append(lfRawAdd, uuid)
					}
					ups[uuid] = lfUpdate{raw: row, partial: true}
				}
			}
		}
		if len(ups) > 0 {
			updates[table] = ups
		}
	}

	// Phase 2 — short locked merge of prepared updates and parsed caches.
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.alive {
		return
	}
	wasSeeded := r.seeded
	changed := initial
	if initial {
		r.initParsedLocked()
		r.lfRawUUIDs = make(map[string]struct{}, len(lfRawAdd))
		for _, u := range lfRawAdd {
			r.lfRawUUIDs[u] = struct{}{}
		}
		r.seeded = true
		r.seededAt = time.Now()
		r.lastTxnID = txnID
		r.epoch++
	} else if !r.seeded && r.lastTxnID != "" && r.rows != nil && txnID != "" {
		r.seeded = true
		r.seededAt = time.Now()
		changed = true
	}
	if !r.seeded {
		return
	}
	if !initial && txnID != "" {
		r.lastTxnID = txnID
	}
	if !initial && (len(lfRawAdd) > 0 || len(lfRawDel) > 0) {
		prevZero := len(r.lfRawUUIDs) == 0
		if len(lfRawAdd) > 0 && r.lfRawUUIDs == nil {
			r.lfRawUUIDs = make(map[string]struct{}, len(lfRawAdd))
		}
		for _, u := range lfRawAdd {
			r.lfRawUUIDs[u] = struct{}{}
		}
		for _, u := range lfRawDel {
			delete(r.lfRawUUIDs, u)
		}
		if (len(r.lfRawUUIDs) == 0) != prevZero {
			changed = true
		}
	}
	for table, ups := range updates {
		if r.rows[table] == nil {
			onlyDels := true
			for _, u := range ups {
				if !u.del {
					onlyDels = false
					break
				}
			}
			if onlyDels {
				continue
			}
			r.rows[table] = map[string]ovsdbclient.Row{}
		}
		for uuid, u := range ups {
			if u.del {
				if _, ok := r.rows[table][uuid]; ok {
					delete(r.rows[table], uuid)
					r.delParsedLocked(table, uuid)
					changed = true
				}
				continue
			}
			if !u.partial {
				if cur, ok := r.rows[table][uuid]; ok && reflect.DeepEqual(cur, u.next) {
					continue
				}
				r.rows[table][uuid] = u.next
				r.setParsedFromUpdateLocked(table, uuid, u)
				changed = true
				continue
			}
			row := u.raw
			var next ovsdbclient.Row
			cur, exists := r.rows[table][uuid]
			if !exists {
				next = make(ovsdbclient.Row, len(row)+1)
				for col, v := range row {
					if u.diff {
						next[col] = applyUpdate2ColumnDiff(table, col, nil, v)
					} else {
						next[col] = v
					}
				}
			} else {
				next = make(ovsdbclient.Row, len(cur)+len(row)+1)
				for col, v := range cur {
					next[col] = v
				}
				for col, v := range row {
					if u.diff {
						next[col] = applyUpdate2ColumnDiff(table, col, cur[col], v)
						continue
					}
					if pair, ok := v.(map[string]any); ok && len(pair) == 2 {
						nv, hasNew := pair["new"]
						_, hasOld := pair["old"]
						if hasNew && hasOld {
							next[col] = nv
							continue
						}
					}
					next[col] = v
				}
			}
			if next["_uuid"] == nil {
				next["_uuid"] = []any{"uuid", uuid}
			}
			var parsedLFVal *parsedLF
			if table == lfTable {
				lf := parseLFRow(next)
				if !lf.isCandidate() {
					if exists {
						delete(r.rows[table], uuid)
						r.delParsedLocked(table, uuid)
						changed = true
					}
					continue
				}
				parsedLFVal = &lf
			}
			if exists && reflect.DeepEqual(cur, next) {
				continue
			}
			r.rows[table][uuid] = next
			r.parseAndStoreLocked(table, uuid, next, parsedLFVal)
			changed = true
		}
	}
	if changed {
		r.built = nil
		r.gen++
	}
	if !wasSeeded && r.seeded && r.seededCh != nil {
		close(r.seededCh)
	}
}

func (r *sbReplica) setAlive() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.setAliveLocked()
}

func (r *sbReplica) setAliveLocked() {
	r.alive = true
	if r.seeded {
		r.seeded = false
		r.seededCh = make(chan struct{})
	}
	if r.lastTxnID == "" || r.rows == nil {
		r.initParsedLocked()
		r.lfRawUUIDs = nil
	}
	r.built = nil
	r.epoch++
	r.gen++
}

func applyUpdate2ColumnDiff(table, col string, curVal, diffVal any) any {
	switch {
	case table == "Datapath_Binding" && col == "external_ids",
		table == "Port_Binding" && (col == "external_ids" || col == "options"):
		return applyOVSDBMapDiff(curVal, diffVal)
	case table == "Port_Binding" && col == "chassis",
		table == lfTable && col == "logical_datapath",
		table == "Chassis" && col == "encaps":
		return applyOVSDBUUIDSetDiff(curVal, diffVal)
	case table == "Port_Binding" && col == "mac":
		return applyOVSDBStringSetDiff(curVal, diffVal)
	default:
		return diffVal
	}
}

func decodeOVSDBStringMap(v any) map[string]string {
	out := map[string]string{}
	arr, ok := v.([]any)
	if !ok || len(arr) != 2 || arr[0] != "map" {
		return out
	}
	pairs, ok := arr[1].([]any)
	if !ok {
		return out
	}
	for _, p := range pairs {
		if kv, ok := p.([]any); ok && len(kv) == 2 {
			k, kok := kv[0].(string)
			val, vok := kv[1].(string)
			if kok && vok {
				out[k] = val
			}
		}
	}
	return out
}

func applyOVSDBMapDiff(curVal, diffVal any) any {
	m := decodeOVSDBStringMap(curVal)
	diff := decodeOVSDBStringMap(diffVal)
	for k, dv := range diff {
		if oldV, exists := m[k]; exists && oldV == dv {
			delete(m, k)
		} else {
			m[k] = dv
		}
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	pairs := make([]any, 0, len(keys))
	for _, k := range keys {
		pairs = append(pairs, []any{k, m[k]})
	}
	return []any{"map", pairs}
}

func applyOVSDBUUIDSetDiff(curVal, diffVal any) any {
	set := map[string]struct{}{}
	for _, u := range ovsdbclient.AsUUIDSet(curVal) {
		set[u] = struct{}{}
	}
	for _, u := range ovsdbclient.AsUUIDSet(diffVal) {
		if _, exists := set[u]; exists {
			delete(set, u)
		} else {
			set[u] = struct{}{}
		}
	}
	elems := make([]string, 0, len(set))
	for u := range set {
		elems = append(elems, u)
	}
	sort.Strings(elems)
	switch len(elems) {
	case 0:
		return []any{"set", []any{}}
	case 1:
		return []any{"uuid", elems[0]}
	default:
		out := make([]any, 0, len(elems))
		for _, u := range elems {
			out = append(out, []any{"uuid", u})
		}
		return []any{"set", out}
	}
}

func decodeOVSDBRawStringSet(v any) []string {
	if s, ok := v.(string); ok {
		return []string{s}
	}
	arr, ok := v.([]any)
	if !ok || len(arr) != 2 || arr[0] != "set" {
		return nil
	}
	elems, ok := arr[1].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(elems))
	for _, e := range elems {
		if s, ok := e.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func applyOVSDBStringSetDiff(curVal, diffVal any) any {
	set := map[string]struct{}{}
	for _, s := range decodeOVSDBRawStringSet(curVal) {
		set[s] = struct{}{}
	}
	for _, s := range decodeOVSDBRawStringSet(diffVal) {
		if _, exists := set[s]; exists {
			delete(set, s)
		} else {
			set[s] = struct{}{}
		}
	}
	elems := make([]string, 0, len(set))
	for s := range set {
		elems = append(elems, s)
	}
	sort.Strings(elems)
	switch len(elems) {
	case 0:
		return []any{"set", []any{}}
	case 1:
		return elems[0]
	default:
		out := make([]any, 0, len(elems))
		for _, s := range elems {
			out = append(out, s)
		}
		return []any{"set", out}
	}
}

// run subscribes and resubscribes until Close or loader shutdown.
func (r *sbReplica) run(logger *slog.Logger) {
	defer close(r.done)
	if logger == nil {
		logger = r.logger
	}
	fails := 0
	epFails := 0
	firstAttempt := true
	skipWait := false
	for {
		if firstAttempt && r.immediateFirst {
			firstAttempt = false
		} else if skipWait {
			skipWait = false
		} else {
			firstAttempt = false
			select {
			case <-r.stopCh:
				return
			case <-time.After(fullJitter(ladderWindow(fails, r.ladderScale))):
			}
		}
		reqs := sbMonitorRequests(r.fipEnabled, r.omitVIFs, r.needPortMAC)
		r.mu.Lock()
		select {
		case <-r.stopCh:
			r.mu.Unlock()
			return
		default:
		}
		r.setAliveLocked()
		r.epChanged = false
		since := r.lastTxnID
		cli := r.cli
		ep := r.ep
		r.mu.Unlock()
		err := cli.MonitorCond("OVN_Southbound", reqs, since, r.applyCond)
		r.mu.Lock()
		r.alive = false
		seeded := r.seeded
		seededAt := r.seededAt
		if r.seeded {
			r.seeded = false
			r.seededCh = make(chan struct{})
		}
		var oldCli *ovsdbclient.Client
		switched := false
		switchedByConfig := r.epChanged || r.ep != ep
		r.epChanged = false
		nextEp := ""
		if switchedByConfig {
			nextEp = r.ep
		}
		nEndpoints := len(r.endpoints)
		if !seeded {
			r.clearRowsLocked()
			r.lastTxnID = ""
			if !switchedByConfig && nEndpoints > 1 {
				r.epIdx = (r.epIdx + 1) % nEndpoints
				r.ep = r.endpoints[r.epIdx]
				oldCli = r.cli
				r.cli = ovsdbclient.NewClientWithOptions(r.ep, r.clientOpts())
				switched = true
				nextEp = r.ep
			}
		}
		r.built = nil
		r.gen++
		r.mu.Unlock()
		if oldCli != nil {
			oldCli.Close()
		}
		stableMin := r.ladderScale
		if stableMin > 30*time.Second {
			stableMin = 30 * time.Second
		}
		if switchedByConfig {
			fails = 0
			epFails = 0
			skipWait = true
		} else if seeded && !seededAt.IsZero() && time.Since(seededAt) >= stableMin {
			fails = 0
			epFails = 0
		} else if switched {
			epFails++
			if epFails < nEndpoints {
				skipWait = true
			} else {
				epFails = 0
				fails++
			}
		} else {
			fails++
		}
		if logger != nil {
			select {
			case <-r.stopCh:
			default:
				if switchedByConfig {
					logger.Warn("ovn sb monitor switching endpoint", "from", ep, "to", nextEp, "err", err)
				} else if switched {
					logger.Warn("ovn sb monitor failing over", "from", ep, "to", nextEp, "err", err)
				} else {
					logger.Warn("ovn sb monitor disconnected, reconnecting", "endpoint", ep, "err", err)
				}
			}
		}
	}
}

// Close stops the replica and its connection. Safe to call multiple times.
func (r *sbReplica) Close() {
	r.stopOnce.Do(func() {
		close(r.stopCh)
	})
	r.mu.Lock()
	cli := r.cli
	r.alive = false
	if r.seeded {
		r.seeded = false
		r.seededCh = make(chan struct{})
	}
	r.clearRowsLocked()
	r.lastTxnID = ""
	r.built = nil
	r.epoch++
	r.gen++
	r.mu.Unlock()
	if cli != nil {
		cli.Close()
	}
}
