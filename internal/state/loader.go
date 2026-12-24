// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/ovsdbclient"
)

// randUint64 is the random source for endpoint ranks, indirected so tests
// can stub it and pin the shuffled order deterministically.
var randUint64 = rand.Uint64

type tlsFileStamp struct {
	path    string
	modNano int64
	size    int64
}

type tlsPathTuple struct {
	ca   tlsFileStamp
	cert tlsFileStamp
	key  tlsFileStamp
}

func statTLSFile(path string) (tlsFileStamp, bool) {
	if path == "" {
		return tlsFileStamp{}, true
	}
	info, err := os.Stat(path)
	if err != nil {
		return tlsFileStamp{}, false
	}
	return tlsFileStamp{
		path:    path,
		modNano: info.ModTime().UnixNano(),
		size:    info.Size(),
	}, true
}

func statTLSTuple(ca, cert, key string) (tlsPathTuple, bool) {
	caS, ok1 := statTLSFile(ca)
	certS, ok2 := statTLSFile(cert)
	keyS, ok3 := statTLSFile(key)
	if !ok1 || !ok2 || !ok3 {
		return tlsPathTuple{}, false
	}
	return tlsPathTuple{ca: caS, cert: certS, key: keyS}, true
}

// Loader produces State snapshots with TTL caching of the OVN SB/NB part.
// A cached *State is reused verbatim across scrapes within the TTL, so the
// OVSDB round-trips happen at cache-refresh rate instead of scrape rate.
// Endpoint lists enable HA failover: the last good endpoint is tried first,
// the remaining ones by their per-process random rank (or in the advertised
// order with EndpointOrderAdvertised). The OVS part is loaded via a
// Loader-owned persistent unix socket client (closed in Close).
type Loader struct {
	// SBTTL is the SB cache TTL; 0 disables caching.
	SBTTL time.Duration
	// Logger (optional) receives failover, skipped-row, and stale-fallback logs.
	Logger *slog.Logger
	// TLSConfig (optional) configures TLS/mTLS for ssl: OVSDB endpoints.
	// Prefer SetTLSConfig for concurrent/runtime updates.
	TLSConfig *tls.Config
	// MonitorEnabled opts in to a persistent SB monitor subscription
	// (monitor_cond_since incremental updates instead of full loads on cache
	// miss).
	MonitorEnabled bool
	// FIPEnabled gates the per-FIP Logical_Flow surface.
	FIPEnabled bool
	// OmitVIFs filters Port_Binding server-side with ["type", "!=", ""] when
	// VM ports, FIP, and OpenFlow port-stats are all disabled.
	OmitVIFs bool
	// NeedPortMAC requests the SB Port_Binding "mac" column even when
	// FIPEnabled is false.
	NeedPortMAC bool
	// CMS selects the CMS metadata adapter profile (defaults to native OVN
	// "none" when nil).
	CMS CMS
	// SelectFallback controls whether LoadSBContext falls back to full OVSDB
	// select queries when MonitorEnabled is true and the monitor replica is
	// not yet seeded or is reconnecting.
	SelectFallback bool
	// EndpointOrder selects the candidate order for multi-endpoint HA:
	// "random" (default) or EndpointOrderAdvertised.
	EndpointOrder string

	mu               sync.Mutex
	explicitTLS      bool
	hasDiscoveredTLS bool
	discoveredTLS    tlsPathTuple
	sb               *State
	sbAt             time.Time
	sbEndpoint       string    // endpoint the cached snapshot was loaded from
	nextRetryAt      time.Time // backoff gate after total refresh failure
	refreshFails     int
	skippedWarned    int
	sbHits           int64
	sbMisses         int64

	epRank map[string]uint64
	cool   map[string]time.Time

	replica    *sbReplica
	replicas   map[string]*ovsdbclient.Client // SB endpoint -> persistent client
	ovsClients map[string]*ovsdbclient.Client // OVS unix endpoint -> persistent client
	closed     bool
}

// NewLoaderWithLogger builds a Loader that reports failovers and stale
// fallbacks to logger.
func NewLoaderWithLogger(sbTTL time.Duration, logger *slog.Logger) *Loader {
	return &Loader{SBTTL: sbTTL, Logger: logger, SelectFallback: true}
}

func (l *Loader) effectiveCMS() CMS {
	if l != nil && l.CMS != nil {
		return l.CMS
	}
	return cmsNone{}
}

func (l *Loader) effectiveTLSConfig() *tls.Config {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.TLSConfig == nil {
		return nil
	}
	return l.TLSConfig
}

// SetTLSConfig sets an explicit TLS configuration for ssl: OVSDB endpoints,
// overriding any OVS-discovered SSL paths. It clones cfg when non-nil and
// closes stale SB clients/replica if the active TLS configuration changed.
func (l *Loader) SetTLSConfig(cfg *tls.Config) {
	var cloned *tls.Config
	if cfg != nil {
		cloned = cfg.Clone()
	}
	l.mu.Lock()
	changed := !l.explicitTLS || l.TLSConfig != nil || cloned != nil
	l.explicitTLS = true
	l.TLSConfig = cloned
	var oldReplica *sbReplica
	var oldReplicas map[string]*ovsdbclient.Client
	if changed {
		oldReplica, oldReplicas = l.detachSBClientsLocked()
	}
	l.mu.Unlock()
	closeDetachedSBClients(oldReplica, oldReplicas)
}

// ConfigureDiscoveredTLS configures TLS from SSL paths discovered in the local
// OVS database. It is ignored when an explicit configuration was set via
// SetTLSConfig. Loaded *tls.Config instances are cached by each non-empty
// file's (path, mtime, size) stamp so disk is not re-read on every scrape,
// while in-place certificate rotation reloads the config and closes stale SB
// clients and the replica so subsequent dials use the new material.
func (l *Loader) ConfigureDiscoveredTLS(ca, cert, key string) error {
	l.mu.Lock()
	if l.explicitTLS {
		l.mu.Unlock()
		return nil
	}
	tuple, stamped := statTLSTuple(ca, cert, key)
	if stamped && l.hasDiscoveredTLS && l.discoveredTLS == tuple {
		l.mu.Unlock()
		return nil
	}
	l.mu.Unlock()

	cfg, err := ovsdbclient.LoadTLSConfig(ca, cert, key)
	if err != nil {
		return err
	}
	// If stat failed earlier (e.g. transient), try stamping after a successful load.
	if !stamped {
		tuple, stamped = statTLSTuple(ca, cert, key)
	}

	l.mu.Lock()
	if l.explicitTLS || (stamped && l.hasDiscoveredTLS && l.discoveredTLS == tuple) {
		l.mu.Unlock()
		return nil
	}
	changed := l.TLSConfig != nil || cfg != nil
	if stamped {
		l.discoveredTLS = tuple
		l.hasDiscoveredTLS = true
	} else {
		l.hasDiscoveredTLS = false
		l.discoveredTLS = tlsPathTuple{}
	}
	l.TLSConfig = cfg
	var oldReplica *sbReplica
	var oldReplicas map[string]*ovsdbclient.Client
	if changed {
		oldReplica, oldReplicas = l.detachSBClientsLocked()
	}
	l.mu.Unlock()
	closeDetachedSBClients(oldReplica, oldReplicas)
	return nil
}

func (l *Loader) detachSBClientsLocked() (*sbReplica, map[string]*ovsdbclient.Client) {
	oldReplica := l.replica
	l.replica = nil
	oldReplicas := l.replicas
	l.replicas = nil
	return oldReplica, oldReplicas
}

func closeDetachedSBClients(oldReplica *sbReplica, oldReplicas map[string]*ovsdbclient.Client) {
	if oldReplica != nil {
		oldReplica.Close()
	}
	for _, cli := range oldReplicas {
		cli.Close()
	}
}

// HasSnapshot reports whether at least one SB snapshot has been cached.
func (l *Loader) HasSnapshot() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sb != nil
}

// WarmMonitor starts or updates the background SB monitor replica without
// blocking on a scrape. It is a no-op when MonitorEnabled is false, the
// loader is closed, or endpoints is empty.
func (l *Loader) WarmMonitor(endpoints []string) {
	if !l.MonitorEnabled || len(endpoints) == 0 {
		return
	}
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return
	}
	prevGood := l.sbEndpoint
	l.mu.Unlock()
	candidates := l.orderCandidates(endpoints, prevGood)
	l.ensureReplicaEndpoints(candidates, true)
}

// orderCandidates returns the endpoint list to try: the last good endpoint
// first (if still in the list), then the remaining ones by their
// per-process random rank (the "random" order) or in the advertised order
// (EndpointOrderAdvertised).
func (l *Loader) orderCandidates(endpoints []string, lastGood string) []string {
	l.mu.Lock()
	if l.EndpointOrder != EndpointOrderAdvertised {
		if l.epRank == nil {
			l.epRank = map[string]uint64{}
		}
		for _, ep := range endpoints {
			if _, ranked := l.epRank[ep]; ranked {
				continue
			}
			l.epRank[ep] = randUint64()
		}
	}
	ranks := make(map[string]uint64, len(endpoints))
	for _, ep := range endpoints {
		ranks[ep] = l.epRank[ep]
	}
	l.mu.Unlock()

	rank := func(ep string) uint64 { return ranks[ep] }
	out := make([]string, 0, len(endpoints))
	rest := make([]string, 0, len(endpoints))
	for _, ep := range endpoints {
		if ep == lastGood {
			out = append(out, ep)
			break
		}
	}
	for _, ep := range endpoints {
		if ep != lastGood {
			rest = append(rest, ep)
		}
	}
	sort.SliceStable(rest, func(i, j int) bool { return rank(rest[i]) < rank(rest[j]) })
	return append(out, rest...)
}

const endpointCooldown = 90 * time.Second

func (l *Loader) coolingEndpoints(candidates []string) (active, cooled []string) {
	now := time.Now()
	l.mu.Lock()
	for _, ep := range candidates {
		if until, ok := l.cool[ep]; ok && now.Before(until) {
			cooled = append(cooled, ep)
			continue
		}
		active = append(active, ep)
	}
	l.mu.Unlock()
	return active, cooled
}

func (l *Loader) coolEndpoint(ep string, err error) {
	if ctxCaused(err) {
		return
	}
	var se *stageError
	if errors.As(err, &se) && se.stage != "sb" {
		return
	}
	l.mu.Lock()
	if l.cool == nil {
		l.cool = map[string]time.Time{}
	}
	l.cool[ep] = time.Now().Add(endpointCooldown)
	l.mu.Unlock()
}

// LoadSB returns the SB part, served from cache when fresh.
func (l *Loader) LoadSB(sbEndpoints, nbEndpoints []string) (*State, error) {
	return l.LoadSBContext(context.Background(), sbEndpoints, nbEndpoints)
}

// staleRetryDelay returns a jittered exponential backoff in [d/2, d) for
// consecutive total SB refresh failures, capped at 5 minutes.
func staleRetryDelay(ttl time.Duration, fails int) time.Duration {
	if ttl <= 0 {
		return 0
	}
	shift := fails - 1
	if shift < 0 {
		shift = 0
	}
	if shift > 6 {
		shift = 6
	}
	d := ttl << shift
	const maxDelay = 5 * time.Minute
	if d > maxDelay || d <= 0 {
		d = maxDelay
	}
	half := d / 2
	if half <= 0 {
		return d
	}
	return half + time.Duration(rand.Int64N(int64(d-half)))
}

// LoadSBContext is LoadSB bounded additionally by ctx (the scrape budget /
// the HTTP request context).
func (l *Loader) LoadSBContext(ctx context.Context, sbEndpoints, nbEndpoints []string) (*State, error) {
	l.mu.Lock()
	prevGood := l.sbEndpoint
	prevLoaded := l.sb != nil
	prevEmpty := prevLoaded && len(l.sb.Datapaths) == 0 && len(l.sb.PortByUUID) == 0
	now := time.Now()
	cacheValidEp := l.SBTTL > 0 && l.sb != nil && l.sbEndpoint != "" && slices.Contains(sbEndpoints, l.sbEndpoint)
	if cacheValidEp && now.Sub(l.sbAt) < l.SBTTL {
		l.sbHits++
		sb := l.sb
		l.mu.Unlock()
		return sb, nil
	}
	inBackoff := cacheValidEp && now.Before(l.nextRetryAt)
	staleSB := l.sb
	tlsCfg := l.TLSConfig
	l.mu.Unlock()

	if l.MonitorEnabled && len(nbEndpoints) == 0 {
		if !l.SelectFallback {
			if len(sbEndpoints) == 0 {
				l.mu.Lock()
				l.sbMisses++
				l.mu.Unlock()
				return nil, errors.New("no endpoints configured")
			}
			candidates := l.orderCandidates(sbEndpoints, prevGood)
			r := l.ensureReplicaEndpoints(candidates, true)
			trySnap := func() (*State, bool) {
				if r == nil {
					return nil, false
				}
				ep := r.Endpoint()
				if !slices.Contains(sbEndpoints, ep) {
					return nil, false
				}
				st, ok := r.Snapshot()
				if !ok || (len(st.Datapaths) == 0 && len(st.PortByUUID) == 0 && prevLoaded && !prevEmpty) {
					return nil, false
				}
				l.mu.Lock()
				l.sbHits++
				l.sb, l.sbAt, l.sbEndpoint = st, time.Now(), ep
				l.refreshFails = 0
				l.nextRetryAt = time.Time{}
				if l.Logger != nil && st.SkippedRows > 0 && st.SkippedRows != l.skippedWarned {
					l.Logger.Warn("ovn sb: rows skipped in replica snapshot (undecodable tunnel_key; OVN schema/type drift?)",
						"skipped_rows", st.SkippedRows)
					l.skippedWarned = st.SkippedRows
				}
				l.mu.Unlock()
				l.pruneRetired(sbEndpoints, nbEndpoints)
				return st, true
			}
			if st, ok := trySnap(); ok {
				return st, nil
			}
			if staleSB != nil && prevGood != "" && slices.Contains(sbEndpoints, prevGood) {
				l.mu.Lock()
				l.sbHits++
				l.mu.Unlock()
				return staleSB, nil
			}
			if r != nil && r.WaitSeeded(ctx) {
				if st, ok := trySnap(); ok {
					return st, nil
				}
			}
			l.mu.Lock()
			l.sbMisses++
			l.mu.Unlock()
			ep := ""
			if r != nil {
				ep = r.Endpoint()
			}
			if err := ctx.Err(); err != nil {
				return nil, fmt.Errorf("ovn sb: monitor replica on %s not yet seeded: %w", ep, err)
			}
			return nil, fmt.Errorf("ovn sb: monitor replica on %s not yet seeded (select fallback disabled)", ep)
		}
		if r := l.currentReplica(); r != nil && slices.Contains(sbEndpoints, r.Endpoint()) {
			if st, ok := r.Snapshot(); ok && (len(st.Datapaths) > 0 || len(st.PortByUUID) > 0 || !prevLoaded || prevEmpty) {
				l.mu.Lock()
				l.sbHits++
				l.sb, l.sbAt, l.sbEndpoint = st, time.Now(), r.Endpoint()
				l.refreshFails = 0
				l.nextRetryAt = time.Time{}
				if l.Logger != nil && st.SkippedRows > 0 && st.SkippedRows != l.skippedWarned {
					l.Logger.Warn("ovn sb: rows skipped in replica snapshot (undecodable tunnel_key; OVN schema/type drift?)",
						"skipped_rows", st.SkippedRows)
					l.skippedWarned = st.SkippedRows
				}
				l.mu.Unlock()
				return st, nil
			}
		}
	}

	if inBackoff && staleSB != nil {
		l.mu.Lock()
		sb := staleSB
		if l.sb != nil && l.sbEndpoint != "" && slices.Contains(sbEndpoints, l.sbEndpoint) {
			sb = l.sb
		}
		l.sbHits++
		l.mu.Unlock()
		return sb, nil
	}

	candidates := l.orderCandidates(sbEndpoints, prevGood)
	nbCandidates := l.orderCandidates(nbEndpoints, "")
	active, cooled := l.coolingEndpoints(candidates)
	ordered := append(append(make([]string, 0, len(candidates)), active...), cooled...)
	idx := 0
	win, st, err := tryEndpoints(ctx, ordered, func(ep string) (*State, error) {
		attemptCtx := ctx
		var cancel context.CancelFunc
		var slice time.Duration
		if dl, ok := ctx.Deadline(); ok {
			rem := time.Until(dl)
			left := len(ordered) - idx
			if left > 1 && rem > 0 {
				slice = rem / time.Duration(left)
				if slice < 200*time.Millisecond && rem >= 200*time.Millisecond {
					slice = 200 * time.Millisecond
				}
				attemptCtx, cancel = context.WithTimeout(ctx, slice)
			}
		}
		idx++
		st, err := loadSBWithOpts(attemptCtx, l.sbClient(ep), []string{ep}, nbCandidates, tlsCfg, l.FIPEnabled, l.OmitVIFs, l.NeedPortMAC, l.effectiveCMS())
		if cancel != nil {
			cancel()
		}
		if err != nil && ctxCaused(err) && ctx.Err() == nil {
			var se *stageError
			if !errors.As(err, &se) || se.stage == "sb" {
				return nil, &stageError{stage: "sb", err: fmt.Errorf("endpoint timeout after %s: %v", slice, err)}
			}
		}
		return st, err
	}, l.coolEndpoint)
	if err == nil {
		l.mu.Lock()
		l.sb, l.sbAt, l.sbEndpoint = st, time.Now(), win
		l.sbMisses++
		l.refreshFails = 0
		l.nextRetryAt = time.Time{}
		delete(l.cool, win)
		l.mu.Unlock()
		if l.Logger != nil && st.SkippedRows > 0 {
			l.Logger.Warn("ovn sb: rows skipped in snapshot build (undecodable tunnel_key; OVN schema/type drift?)",
				"skipped_rows", st.SkippedRows)
		}
		if l.MonitorEnabled && len(nbEndpoints) == 0 {
			l.ensureReplica(win)
		}
		l.pruneRetired(sbEndpoints, nbEndpoints)
		if l.Logger != nil {
			switch {
			case prevGood == "" && win != candidates[0]:
				l.Logger.Warn("ovn sb: skipped unavailable endpoints",
					"endpoint", win, "candidates", strings.Join(candidates, ","))
			case prevGood != "" && prevGood != win:
				l.Logger.Warn("ovn sb: endpoint unavailable, failed over",
					"from", prevGood, "to", win)
			}
		}
		return st, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.sb != nil && slices.Contains(sbEndpoints, l.sbEndpoint) {
		l.sbHits++
		if l.SBTTL > 0 {
			l.refreshFails++
			l.nextRetryAt = time.Now().Add(staleRetryDelay(l.SBTTL, l.refreshFails))
		}
		if l.Logger != nil {
			l.Logger.Warn("ovn sb: refresh failed, serving cached snapshot",
				"err", err, "endpoint", l.sbEndpoint)
		}
		return l.sb, nil
	}
	l.sbMisses++
	return nil, err
}

// sbClient returns a persistent client for the SB endpoint (created lazily).
func (l *Loader) sbClient(ep string) *ovsdbclient.Client {
	l.mu.Lock()
	defer l.mu.Unlock()
	opts := ovsdbclient.ClientOptions{
		TLSConfig: l.TLSConfig,
		Logger:    l.Logger,
	}
	if l.closed {
		cli := ovsdbclient.NewClientWithOptions(ep, opts)
		cli.Close()
		return cli
	}
	if l.replicas == nil {
		l.replicas = map[string]*ovsdbclient.Client{}
	}
	cli := l.replicas[ep]
	if cli == nil {
		cli = ovsdbclient.NewClientWithOptions(ep, opts)
		l.replicas[ep] = cli
	}
	return cli
}

// ovsClient returns a persistent client for the local OVS DB socket (created lazily).
func (l *Loader) ovsClient(ep string) *ovsdbclient.Client {
	l.mu.Lock()
	defer l.mu.Unlock()
	opts := ovsdbclient.ClientOptions{
		Logger: l.Logger,
	}
	if l.closed {
		cli := ovsdbclient.NewClientWithOptions(ep, opts)
		cli.Close()
		return cli
	}
	if l.ovsClients == nil {
		l.ovsClients = map[string]*ovsdbclient.Client{}
	}
	cli := l.ovsClients[ep]
	if cli == nil {
		cli = ovsdbclient.NewClientWithOptions(ep, opts)
		l.ovsClients[ep] = cli
	}
	return cli
}

func (l *Loader) pruneRetired(sbEndpoints, nbEndpoints []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	var pruned []string
	for ep, cli := range l.replicas {
		if slices.Contains(sbEndpoints, ep) {
			continue
		}
		cli.Close()
		delete(l.replicas, ep)
		pruned = append(pruned, ep)
	}
	for ep := range l.cool {
		if !slices.Contains(sbEndpoints, ep) {
			delete(l.cool, ep)
		}
	}
	for ep := range l.epRank {
		if !slices.Contains(sbEndpoints, ep) && !slices.Contains(nbEndpoints, ep) {
			delete(l.epRank, ep)
		}
	}
	if len(pruned) > 0 && l.Logger != nil {
		sort.Strings(pruned)
		l.Logger.Info("ovn sb: closed retired endpoint clients (no longer in ovn-remote)",
			"endpoints", strings.Join(pruned, ","))
	}
}

func (l *Loader) currentReplica() *sbReplica {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.replica != nil && !l.closed {
		return l.replica
	}
	return nil
}

func (l *Loader) ensureReplicaEndpoints(endpoints []string, immediateFirst bool) *sbReplica {
	if !l.MonitorEnabled || len(endpoints) == 0 {
		return nil
	}
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil
	}
	if l.replica != nil {
		r := l.replica
		l.mu.Unlock()
		r.setEndpoints(endpoints)
		return r
	}
	r := newSBReplicaWithOptions(endpoints, l.FIPEnabled, l.OmitVIFs, l.NeedPortMAC, immediateFirst, l.effectiveCMS(), l.TLSConfig, l.Logger)
	l.replica = r
	logger := l.Logger
	l.mu.Unlock()
	go r.run(logger)
	return r
}

func (l *Loader) ensureReplica(win string) {
	if !l.MonitorEnabled || len(win) == 0 {
		return
	}
	l.mu.Lock()
	if l.replica != nil {
		if l.replica.Endpoint() == win {
			l.mu.Unlock()
			return
		}
		l.replica.Close()
		l.replica = nil
	}
	if l.closed {
		l.mu.Unlock()
		return
	}
	r := newSBReplicaWithOptions([]string{win}, l.FIPEnabled, l.OmitVIFs, l.NeedPortMAC, false, l.effectiveCMS(), l.TLSConfig, l.Logger)
	l.replica = r
	logger := l.Logger
	l.mu.Unlock()
	go r.run(logger)
}

// Close stops background replica goroutines and closes all Loader-owned OVSDB clients.
func (l *Loader) Close() {
	l.mu.Lock()
	l.closed = true
	oldReplica, oldReplicas := l.detachSBClientsLocked()
	oldOVS := l.ovsClients
	l.ovsClients = nil
	l.mu.Unlock()
	closeDetachedSBClients(oldReplica, oldReplicas)
	for _, cli := range oldOVS {
		cli.Close()
	}
}

// SBHits returns the cumulative number of SB cache hits.
func (l *Loader) SBHits() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sbHits
}

// SBMisses returns the cumulative number of SB cache misses (refreshes).
func (l *Loader) SBMisses() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sbMisses
}

// SBAge returns the age of the loaded SB snapshot. Zero when no snapshot was
// ever loaded.
func (l *Loader) SBAge() time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.sbAt.IsZero() {
		return 0
	}
	return time.Since(l.sbAt)
}

// SBEndpoint returns the endpoint the current SB snapshot was loaded from.
func (l *Loader) SBEndpoint() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.sbEndpoint
}

// SetSBEndpointForTest seeds the last-good endpoint without a live SB.
func (l *Loader) SetSBEndpointForTest(ep string) {
	l.mu.Lock()
	l.sbEndpoint = ep
	l.mu.Unlock()
}

// ReplicaHealthy reports whether the SB monitor replica is currently usable.
func (l *Loader) ReplicaHealthy() bool {
	r := l.currentReplica()
	if r == nil {
		return false
	}
	return r.healthy()
}

// CacheFresh reports whether LoadSBContext has a valid in-memory SB snapshot or
// stale-serve backoff window for sbEndpoints that can be returned without
// network I/O.
func (l *Loader) CacheFresh(sbEndpoints, nbEndpoints []string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.sb == nil || l.sbEndpoint == "" || !slices.Contains(sbEndpoints, l.sbEndpoint) {
		return false
	}
	if l.MonitorEnabled && !l.SelectFallback && len(nbEndpoints) == 0 {
		return true
	}
	if l.SBTTL <= 0 {
		return false
	}
	now := time.Now()
	return now.Sub(l.sbAt) < l.SBTTL || now.Before(l.nextRetryAt)
}
