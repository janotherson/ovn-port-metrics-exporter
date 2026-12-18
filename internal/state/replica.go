// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
	"log"
	"math/rand/v2"
	"reflect"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/ovsdbclient"
)

// sbReplica keeps a live copy of the SB tables via an RFC 7047 monitor
// subscription on a persistent connection. Full SB loads (large Port_Binding
// tables across multi-chassis clusters) then happen only on startup and
// after connection loss instead of on every cache miss.
//
// Snapshot semantics match Loader's TTL cache: the returned *State is
// immutable and shared between concurrent scrapes (callers Clone() before
// merging the OVS part). The snapshot is cached and rebuilt only when an
// update notification arrives, so healthy scrapes pay zero.
type sbReplica struct {
	// fipEnabled gates the Logical_Flow monitor subscription: without the
	// per-FIP mode the full LF copy would cost replica memory and dump
	// bandwidth for a family nobody reads. Static config (set once at
	// construction from the loader, which takes it from --traffic.fip).
	fipEnabled  bool
	omitVIFs    bool
	needPortMAC bool
	cms         CMS
	// immediateFirst skips the initial full-jitter ladder delay on the very
	// first subscribe attempt (used when select fallback is disabled so cold
	// start succeeds on the first scrape instead of waiting up to 60s).
	immediateFirst bool

	mu        sync.Mutex
	endpoints []string // candidate SB endpoints in failover order
	epIdx     int      // index into endpoints of the active ep
	ep        string
	epChanged bool
	cli       *ovsdbclient.Client
	rows      map[string]map[string]ovsdbclient.Row // table -> uuid -> row
	// lfRawUUIDs tracks UUIDs of all Logical_Flow rows received from SB before
	// Phase 1 client-side filtering drops non-FIP/default rows. Feeds State.RawLFRows.
	lfRawUUIDs map[string]struct{}
	built      *State // invalidated on any change
	gen        uint64 // bumped on every state mutation/reset
	alive      bool
	// seeded is false until the initial monitor dump (or monitor_cond_since
	// found=true delta) arrived: serving a snapshot before that would report
	// an empty or stale SB to scrapes.
	seeded    bool
	seededAt  time.Time
	seededCh  chan struct{} // closed while seeded==true; replaced when seeded clears
	lastTxnID string        // latest OVSDB txn UUID from monitor_cond_since / update3

	// Resubscribe schedule parameters (adaptive, full-jitter); fields rather
	// than consts so tests can shrink the delays and stay fast.
	ladderScale time.Duration

	stopOnce sync.Once
	stopCh   chan struct{}
	// done is closed when run exits, so tests can assert the goroutine
	// terminated (e.g. Close during a backoff sleep).
	done chan struct{}
}

// Resubscribe schedule — adaptive, no operator tuning. Official OVN sizing
// puts ~50 clients behind one SB relay; a relay restart drops every monitor
// at once, and each re-subscribe makes the relay re-compose a full initial
// dump (~35MB of JSON on prod-scale SB, seconds of CPU each, serialized
// server-side). Unmanaged, the fleet resubscribes in lockstep: N concurrent
// composes blow the relay's CPU, clients time out mid-compose, reconnect and
// restart the dump — a cyclic connect/reset storm the relay cannot exit on
// its own (observed in the field).
//
// The wait before each (re)subscribe is full-jitter over a non-linear
// ladder of consecutive failed subscribes (attempts that delivered no
// initial dump; a delivered dump resets the count):
//
//	window(n) = min(n(n+1)/2, 30) minutes — 1, 3, 6, 10, 15, 21, 28, 30…
//
// i.e. the step grows by a minute each time and the ladder reaches its
// 30-minute ceiling on the 8th consecutive failure. Data freshness never
// stalls scrapes: while the monitor is down, the Loader serves the last cached
// snapshot (or falls back to select queries when SelectFallback is enabled).
const ladderCapMinutes = 30

// ladderWindow is the wait window before a subscribe attempt made with
// `fails` failed attempts (delivering no dump) since the last successful
// one: the triangular ladder in minutes, capped.
func ladderWindow(fails int, scale time.Duration) time.Duration {
	n := fails + 1
	minutes := n * (n + 1) / 2
	if minutes > ladderCapMinutes {
		minutes = ladderCapMinutes
	}
	return time.Duration(minutes) * scale
}

// fullJitter returns a random duration in [0, d) ("full jitter"): a fleet
// of exporters retrying together spreads over the whole window instead of
// retrying in lockstep.
func fullJitter(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	return time.Duration(rand.Int64N(int64(d)))
}

// defaultLadderScale is the newSBReplica ladder time unit (a var so tests
// can shrink the fleet-wide defaults; production value is one minute).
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
	if cms == nil {
		cms = cmsNone{}
	}
	eps := slices.Clone(endpoints)
	ep := ""
	if len(eps) > 0 {
		ep = eps[0]
	}
	return &sbReplica{
		endpoints:      eps,
		ep:             ep,
		cli:            ovsdbclient.NewClient(ep),
		fipEnabled:     fipEnabled,
		omitVIFs:       omitVIFs,
		needPortMAC:    needPortMAC,
		cms:            cms,
		immediateFirst: immediateFirst,
		rows:           map[string]map[string]ovsdbclient.Row{},
		seededCh:       make(chan struct{}),
		ladderScale:    defaultLadderScale,
		stopCh:         make(chan struct{}),
		done:           make(chan struct{}),
	}
}

// Endpoint returns the SB endpoint this replica currently follows.
func (r *sbReplica) Endpoint() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.ep
}

// setEndpoints updates the replica's HA failover candidate list. If the
// currently active endpoint is still advertised, the subscription stays on it;
// otherwise the active client is closed so run() switches immediately.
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
	r.cli = ovsdbclient.NewClient(r.ep)
	r.alive = false
	r.epChanged = true
	if r.seeded {
		r.seeded = false
		r.seededCh = make(chan struct{})
	}
	r.rows = nil
	r.lfRawUUIDs = nil
	r.lastTxnID = ""
	r.built = nil
	r.gen++
	r.mu.Unlock()
	if oldCli != nil {
		oldCli.Close()
	}
}

// WaitSeeded blocks until the replica is alive and seeded, stopped, or ctx is
// done. Continues waiting across transient post-seed disconnects until either
// a healthy snapshot is available or ctx/stopCh terminates the wait.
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
			// Transient disconnect cleared r.seeded before we woke: yield
			// briefly via stop/ctx and wait for the next seededCh cycle.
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

// healthy reports whether the replica currently serves snapshots: the
// connection is alive and the initial monitor dump has arrived.
func (r *sbReplica) healthy() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.alive && r.seeded
}

// Snapshot returns the current state when the subscription is healthy.
// Rebuilding from raw rows runs unlocked so concurrent apply() calls are never
// stalled by a full buildSBState; stored row maps in r.rows are never mutated
// after insertion (updates install a fresh map copy).
// buildHook, when non-nil, runs inside Snapshot's unlocked build window
// (between the row copy and buildSBState). Test-only injection point: it
// lets a test race a replica reset into the build deterministically. nil in
// production.
var buildHook func(r *sbReplica)

func (r *sbReplica) Snapshot() (*State, bool) {
	r.mu.Lock()
	if !r.alive || !r.seeded {
		r.mu.Unlock()
		return nil, false
	}
	if r.built != nil {
		st := r.built
		r.mu.Unlock()
		return st, true
	}
	res := make(map[string][]ovsdbclient.Row, len(r.rows))
	for table, rows := range r.rows {
		if table == lfTable && !r.fipEnabled {
			continue
		}
		out := make([]ovsdbclient.Row, 0, len(rows))
		for _, row := range rows {
			out = append(out, row)
		}
		res[table] = out
	}
	rawLFRows := len(r.lfRawUUIDs)
	gen := r.gen
	r.mu.Unlock()

	if buildHook != nil {
		buildHook(r)
	}
	st, err := buildSBStateWithCMS(res, r.cms)
	if err != nil {
		return nil, false
	}
	if r.fipEnabled {
		st.RawLFRows = rawLFRows
	}
	r.mu.Lock()
	if r.alive && r.seeded && r.gen == gen {
		r.built = st
		r.mu.Unlock()
		return st, true
	}
	r.mu.Unlock()
	// The gen check failed (replica reset/closed mid-build): the state was
	// built from rows the replica no longer serves. Publishing it would
	// label the OLD endpoint's data with the current one — report it
	// unavailable so the scrape falls back instead.
	return nil, false
}

// apply merges one monitor batch (nil row = delete) and invalidates the
// cached snapshot when the retained state changes. The initial dump
// (initial=true) is authoritative: it replaces the accumulated rows and marks
// the replica seeded. Incremental batches arriving before the initial dump are
// dropped: applying a delta to an unseeded copy would look complete while
// missing every row the delta does not touch. (Batch loss itself cannot happen
// silently: the ovsdbclient reader tears the connection down on subscriber
// overflow, and the resubscribe re-sends the full dump as the initial batch.)
//
// Monitor batches differ from select results in ways that are normalized
// here, because buildSBState consumes select-format rows:
//
//   - rows are keyed by UUID and do not carry a "_uuid" column — it is
//     injected from the map key;
//   - real ovsdb-server (RFC 7047 v1, ovsdb/monitor.c row-update
//     composition) wraps every row: initial/insert/modify carry
//     {"new": <row>} ("new" is the full new image for a modify), delete
//     carries {"old": <row>}; the wrapper is unwrapped before storage, so
//     "old"/"new" never leak in as column names. update2-style bare rows
//     (no old/new wrapper) pass through unchanged;
//   - a row deleted by an update2-style batch arrives as an empty object —
//     it removes the stored row;
//   - non-FIP Logical_Flow rows are filtered out before storage so unrelated
//     logical-flow churn neither consumes replica memory nor invalidates built.
//
// The work is split so the lock is never held across heavy per-row CPU:
// phase 1 (unlocked) normalizes every incoming row — unwraps the RFC 7047
// {"new": ...} wrappers, injects _uuid, and runs the FIP candidate regexes,
// which on the initial dump means tens of thousands of Logical_Flow rows;
// phase 2 (locked) only merges the prepared updates into r.rows. Without the
// split, a multi-second apply inside the initial dump would stall every
// concurrent Snapshot()/healthy() call and burn the shared scrape budget
// exactly when the fleet reconnects after a relay restart. Only the rare
// update2-style partial row needs the current stored image for merging, so
// it is deferred to phase 2 verbatim.
type lfUpdate struct {
	// del removes the row if present (a real delete, an {"old": ...}
	// delete-only update, or a normalized non-candidate Logical_Flow row).
	del bool
	// next is the normalized full-image row to store.
	next ovsdbclient.Row
	// raw is the untouched update2-style bare row; it is merged against
	// the stored image under the lock in phase 2.
	raw ovsdbclient.Row
	// partial marks raw as needing merge-with-stored semantics.
	partial bool
	// diff marks raw as an update2/update3 "modify" (<row-update2>) where
	// set/map/optional columns carry OVSDB datum diffs rather than full
	// replacement values.
	diff bool
}

// extractFullRow unwraps an RFC 7047 v1 ("new") or update2/update3
// ("initial"/"insert") full-row image from a monitor batch entry.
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

	// Phase 1 — unlocked normalization (see the apply doc comment).
	updates := make(map[string]map[string]lfUpdate, len(changes))
	var lfRawAdd, lfRawDel []string
	for table, rows := range changes {
		if table == lfTable && !r.fipEnabled {
			continue
		}
		var ups map[string]lfUpdate
		if table == lfTable && initial {
			// On an initial dump only candidate Logical_Flow rows are kept;
			// avoid pre-allocating ~100k+ entries for dropped non-FIP rows.
			ups = map[string]lfUpdate{}
		} else {
			ups = make(map[string]lfUpdate, len(rows))
		}
		for uuid, row := range rows {
			switch {
			case len(row) == 0:
				// Deleted row (empty object in the batch).
				if table == lfTable && !initial {
					lfRawDel = append(lfRawDel, uuid)
				}
				if initial && table == lfTable {
					continue
				}
				ups[uuid] = lfUpdate{del: true}
			default:
				// RFC 7047 v1 <row-update> wraps initial/insert/modify in
				// {"new": <row>} and delete in {"old": <row>}; update2/update3
				// wrap rows in {"initial": <row>}, {"insert": <row>},
				// {"modify": <row>}, or {"delete": null}. Unwrap cleanly so
				// wrapper keys never leak in as column names.
				if fullImg, ok := extractFullRow(row); ok {
					if table == lfTable {
						lfRawAdd = append(lfRawAdd, uuid)
					}
					next := make(ovsdbclient.Row, len(fullImg)+1)
					for col, v := range fullImg {
						next[col] = v
					}
					if next["_uuid"] == nil {
						// Monitor batches key rows by UUID and omit the _uuid
						// column; select-format rows carry it. Inject it so
						// buildSBState sees one row shape.
						next["_uuid"] = []any{"uuid", uuid}
					}
					if table == lfTable && !isFIPCandidateLFRow(next) {
						if initial {
							// r.rows is replaced from scratch on initial=true;
							// skip inserting ~100k+ tombstones.
							continue
						}
						// Incremental delta: remove it if stored, skip otherwise.
						ups[uuid] = lfUpdate{del: true}
						continue
					}
					ups[uuid] = lfUpdate{next: next}
				} else if mv, ok := row["modify"].(map[string]any); ok {
					if table == lfTable {
						lfRawAdd = append(lfRawAdd, uuid)
					}
					// update2/update3 partial modify: apply OVSDB column diff against stored row in Phase 2.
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
					// Delete-only update: the row no longer exists.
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
					// Bare row (no wrapper): needs the stored image to know whether
					// it is a full image or a partial modify — resolved under lock in phase 2.
					ups[uuid] = lfUpdate{raw: row, partial: true}
				}
			}
		}
		if len(ups) > 0 {
			updates[table] = ups
		}
	}

	// Phase 2 — short locked merge of the prepared updates.
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.alive {
		// Replica disconnected or closed while Phase 1 ran unlocked; an initial
		// batch arriving past teardown must not resurrect r.rows/r.seeded.
		return
	}
	wasSeeded := r.seeded
	changed := initial
	if initial {
		r.rows = map[string]map[string]ovsdbclient.Row{}
		r.lfRawUUIDs = make(map[string]struct{}, len(lfRawAdd))
		for _, u := range lfRawAdd {
			r.lfRawUUIDs[u] = struct{}{}
		}
		r.seeded = true
		r.seededAt = time.Now()
		// Replace any prior txn ID: a fallback to monitor_cond/monitor delivers
		// initial=true with txnID="" and must clear any stale resume cursor.
		r.lastTxnID = txnID
	} else if !r.seeded && r.lastTxnID != "" && r.rows != nil && txnID != "" {
		// Resumed via monitor_cond_since (found=true): apply delta onto
		// retained rows without a full initial dump.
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
			// Delete-only batches for a table with nothing stored are
			// no-ops: skip the map allocation entirely.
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
					changed = true
				}
				continue
			}
			if !u.partial {
				// Identical re-delivery (a modify notification carrying the
				// same image, common on polling-style changelogs) must not
				// churn gen/invalidated snapshot: short-circuit on equality.
				// Safe trivially: both sides are plain JSON-decoded maps.
				if cur, ok := r.rows[table][uuid]; ok && reflect.DeepEqual(cur, u.next) {
					continue
				}
				r.rows[table][uuid] = u.next
				changed = true
				continue
			}
			// update2/update3 modify diff or legacy bare row: clone the stored
			// row so concurrent unlocked Snapshot()/buildSBState readers never
			// observe in-place writes.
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
			if table == lfTable && !isFIPCandidateLFRow(next) {
				if exists {
					delete(r.rows[table], uuid)
					changed = true
				}
				continue
			}
			if exists && reflect.DeepEqual(cur, next) {
				continue
			}
			r.rows[table][uuid] = next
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
		r.rows = map[string]map[string]ovsdbclient.Row{}
		r.lfRawUUIDs = nil
	}
	r.built = nil
	r.gen++
}

// applyUpdate2ColumnDiff applies one column entry from an OVSDB <row-update2>
// "modify" message onto the stored value curVal. Per ovsdb-server(7), set,
// optional (min:0, max:1), and map columns carry ovsdb_datum_diff deltas
// rather than full replacement values.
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

// run subscribes and resubscribes until Close or loader shutdown. Every
// subscription starts with monitor_cond_since (resuming via delta when
// lastTxnID is retained, or full initial dump otherwise), falling back to
// monitor_cond — and to v1 monitor only when no table requires server-side
// where filtering (NoV1Fallback).
//
// The wait before each (re)subscribe is full-jitter over the ladder window
// (see ladderWindow). When immediateFirst is set (monitor-only cold start),
// the very first attempt connects immediately; failover across multiple
// endpoints in r.endpoints also rotates immediately once per cycle before
// stepping up the ladder.
func (r *sbReplica) run(logger *log.Logger) {
	defer close(r.done)
	// fails counts subscribe cycles that delivered no initial dump since
	// the last delivered one; it indexes the ladder window.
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
			// Failed before seeding: discard any partial state and force a
			// fresh initial dump on the next attempt.
			r.rows = nil
			r.lfRawUUIDs = nil
			r.lastTxnID = ""
			// Multi-endpoint HA: rotate to the next advertised endpoint if
			// setEndpoints didn't already replace the active endpoint.
			if !switchedByConfig && nEndpoints > 1 {
				r.epIdx = (r.epIdx + 1) % nEndpoints
				r.ep = r.endpoints[r.epIdx]
				oldCli = r.cli
				r.cli = ovsdbclient.NewClient(r.ep)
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
			// Explicit endpoint replacement via setEndpoints(): dial the new
			// endpoint immediately instead of sleeping in ladder backoff.
			fails = 0
			epFails = 0
			skipWait = true
		} else if seeded && !seededAt.IsZero() && time.Since(seededAt) >= stableMin {
			// The initial dump arrived and held steady past the short-flap
			// floor: reset the ladder so the next loss waits the smallest
			// window.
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
			// No seed (or immediate post-seed disconnect loop): walk one
			// step up the ladder.
			fails++
		}
		if logger != nil {
			// A Close()-driven Monitor return is a normal shutdown, not a
			// fallback event — the scrape path is going away with us.
			select {
			case <-r.stopCh:
			default:
				if switchedByConfig {
					logger.Printf("[warn] ovn sb monitor on %s: %v (switching to %s)", ep, err, nextEp)
				} else if switched {
					logger.Printf("[warn] ovn sb monitor on %s: %v (failing over to %s)", ep, err, nextEp)
				} else {
					logger.Printf("[warn] ovn sb monitor on %s: %v (reconnecting)", ep, err)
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
	// Clear seeded too: an in-flight apply past this point must not
	// resurrect rows on a closed replica (apply's !seeded guard re-arms).
	if r.seeded {
		r.seeded = false
		r.seededCh = make(chan struct{})
	}
	r.rows = nil
	r.lfRawUUIDs = nil
	r.lastTxnID = ""
	r.built = nil
	r.gen++
	r.mu.Unlock()
	if cli != nil {
		cli.Close()
	}
}
