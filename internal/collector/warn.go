// SPDX-License-Identifier: Apache-2.0

package collector

import (
	"sort"
	"strings"
	"sync"
)

const sourceWarnPrefix = "source:"

// warnTracker deduplicates episode-scoped warning logs and emits recovery
// callbacks when active conditions clear.
type warnTracker struct {
	mu     sync.Mutex
	active map[string]bool
}

// WarnOnce invokes fn only on the transition into the warned state for key.
func (w *warnTracker) WarnOnce(key string, fn func()) {
	w.mu.Lock()
	if w.active == nil {
		w.active = map[string]bool{}
	}
	already := w.active[key]
	if !already {
		w.active[key] = true
	}
	w.mu.Unlock()
	if !already && fn != nil {
		fn()
	}
}

// Clear clears key and invokes onRecover if key was previously active.
func (w *warnTracker) Clear(key string, onRecover func()) {
	w.mu.Lock()
	was := w.active[key]
	if was {
		delete(w.active, key)
	}
	w.mu.Unlock()
	if was && onRecover != nil {
		onRecover()
	}
}

// ClearAny clears every key in keys and invokes onRecover once if at least one
// of them was previously active.
func (w *warnTracker) ClearAny(keys []string, onRecover func()) {
	w.mu.Lock()
	was := false
	for _, key := range keys {
		if w.active[key] {
			delete(w.active, key)
			was = true
		}
	}
	w.mu.Unlock()
	if was && onRecover != nil {
		onRecover()
	}
}

// SyncSources updates the active scrape-source failure set against errs and
// invokes onFail/onRecover only on failure/recovery transitions.
func (w *warnTracker) SyncSources(errs map[string]error, onFail func(source string, err error), onRecover func(source string)) {
	sources := make([]string, 0, len(errs))
	for s := range errs {
		sources = append(sources, s)
	}
	sort.Strings(sources)

	type failEvent struct {
		source string
		err    error
	}
	var fails []failEvent
	var recovered []string

	w.mu.Lock()
	if w.active == nil {
		w.active = map[string]bool{}
	}
	for _, s := range sources {
		key := sourceWarnPrefix + s
		if !w.active[key] {
			w.active[key] = true
			fails = append(fails, failEvent{source: s, err: errs[s]})
		}
	}
	for k := range w.active {
		if strings.HasPrefix(k, sourceWarnPrefix) {
			s := strings.TrimPrefix(k, sourceWarnPrefix)
			if _, still := errs[s]; !still {
				recovered = append(recovered, s)
				delete(w.active, k)
			}
		}
	}
	w.mu.Unlock()

	sort.Strings(recovered)
	if onFail != nil {
		for _, ev := range fails {
			onFail(ev.source, ev.err)
		}
	}
	if onRecover != nil {
		for _, s := range recovered {
			onRecover(s)
		}
	}
}
