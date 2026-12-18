// SPDX-License-Identifier: Apache-2.0

package collector

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/config"
)

// TestScrapeCtxHolderFIFO pins the pairing semantics of the request-context
// shim: pops hand out pushes in FIFO order (identified by a parent value,
// which survives the WithoutCancel decoupling), pop transfers cancel
// ownership to the caller, an exhausted holder pops nil (direct Collect
// callers without HTTP), a canceled entry at the head is discarded instead
// of poisoning a live scrape, and remove drops only a never-popped push.
func TestScrapeCtxHolderFIFO(t *testing.T) {
	type ctxKey struct{}
	var h scrapeCtxHolder
	if ctx, cancel := h.pop(); ctx != nil || cancel != nil {
		t.Fatalf("empty pop = %v, want nil", ctx)
	}

	ctxA := context.WithValue(context.Background(), ctxKey{}, "a")
	ctxB := context.WithValue(context.Background(), ctxKey{}, "b")

	h.push(ctxA)
	h.push(ctxB)
	ctx1, cancel1 := h.pop()
	if ctx1 == nil || cancel1 == nil {
		t.Fatal("pop returned nil for a pending push")
	}
	if v, _ := ctx1.Value(ctxKey{}).(string); v != "a" {
		t.Fatalf("first pop carried parent %q, want \"a\" (FIFO order broken)", v)
	}
	// Ownership transferred: canceling via the popped handle works, and the
	// pusher's context identity is decoupled (WithoutCancel).
	cancel1()
	if ctx1.Err() == nil {
		t.Fatal("popped cancel did not take effect")
	}
	_ = ctxA // the pusher canceling its own ctx must NOT affect the popped one:
	// pinned by TestScrapeBudgetDecoupledFromRequestContext below.

	ctx2, cancel2 := h.pop()
	if ctx2 == nil {
		t.Fatal("second pop returned nil")
	}
	defer cancel2()
	if v, _ := ctx2.Value(ctxKey{}).(string); v != "b" {
		t.Fatalf("second pop carried parent %q, want \"b\"", v)
	}

	// remove cancels and drops a queued (never-popped) entry before pop.
	h.push(ctxB)
	h.remove(ctxB) // the handler aborted before its Collect
	if ctx3, _ := h.pop(); ctx3 != nil {
		t.Fatalf("removed context still pending: %v", ctx3)
	}

	// remove is a no-op for an already-popped context (ownership transferred).
	h.push(ctxA)
	ctx4, cancel4 := h.pop()
	defer cancel4()
	h.remove(ctxA)
	if ctx4.Err() != nil {
		t.Fatal("remove canceled an already-popped (owned) context")
	}
	if ctx5, _ := h.pop(); ctx5 != nil {
		t.Fatalf("popped context re-appeared after remove: %v", ctx5)
	}

	// A non-comparable Context value must not panic on remove.
	type nonComparableCtx struct {
		context.Context
		tags []string
	}
	nc := nonComparableCtx{Context: context.Background(), tags: []string{"x"}}
	h.push(nc)
	h.remove(nc)
	if _, cancelNC := h.pop(); cancelNC != nil {
		cancelNC()
	}

	// A dead entry at the head is discarded, not handed to a live scrape.
	deadParent, deadParentCancel := context.WithCancel(context.Background())
	defer deadParentCancel()
	dead, deadStop := context.WithCancel(context.WithoutCancel(deadParent))
	h.mu.Lock()
	h.pending = append(h.pending, scrapeCtxEntry{key: deadParent, ctx: dead, cancel: deadStop})
	h.mu.Unlock()
	deadStop() // the queued entry's scrape was aborted while queued
	h.push(ctxA)
	ctx6, cancel6 := h.pop()
	defer cancel6()
	if v, _ := ctx6.Value(ctxKey{}).(string); v != "a" {
		t.Fatal("pop handed out a dead context instead of skipping it")
	}
	if dead.Err() == nil {
		t.Fatal("discarded dead entry was not canceled")
	}
}

// TestScrapeBudgetDecoupledFromRequestContext pins the handler-lifetime
// decoupling: a canceled request context (client aborted, handler returned)
// must NOT abort a scrape that runs under the pushed context — the
// FIFO-swap case where a healthy scrape would otherwise inherit a dead
// parent and emit a false partial result. The scrape still completes with
// its real (transport) errors, the pushed context is consumed exactly once,
// and DropScrapeContext after the pop is a no-op.
func TestScrapeBudgetDecoupledFromRequestContext(t *testing.T) {
	cfg := &config.Config{
		Bridge:             "br-test",
		OvsRundir:          filepath.Join(t.TempDir(), "missing"),
		RouterPortsEnabled: true,
		OvnSB:              "unix:/nonexistent-ore-test.sock",
		ScrapeBudget:       time.Minute,
	}
	e := New(cfg, log.New(os.Stderr, "test ", 0))

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the pushing handler returned / the client went away
	e.PushScrapeContext(ctx)
	defer e.DropScrapeContext(ctx)

	res := e.scrape()
	if err := res.errs["sb"]; err == nil || strings.Contains(err.Error(), "scrape budget exceeded") {
		t.Fatalf("sb error = %v: canceled parent leaked into the scrape (decoupling broken), want a transport error", err)
	}
	// The pushed context was consumed by this scrape, not left for the next.
	if _, still := e.scrapeCtxs.pop(); still != nil {
		t.Fatal("scrape did not pop the pushed request context")
	}
	// The scrape completed its bookkeeping: the traffic section is degraded
	// (SB is genuinely unreachable here), not budget-poisoned.
	if res.routerOK {
		t.Fatal("traffic section must be degraded when the SB load failed")
	}
}

// TestScrapeBudgetSkipsLateSBPhase pins the <2s guard: when the budget is
// effectively spent, a new SB select is not even started (a fresh select
// cannot complete in the remaining time and would only burn budget the
// still-running OF dumps need); the phase records the error like any other
// source failure.
func TestScrapeBudgetSkipsLateSBPhase(t *testing.T) {
	cfg := &config.Config{
		Bridge:             "br-test",
		OvsRundir:          filepath.Join(t.TempDir(), "missing"),
		RouterPortsEnabled: true,
		OvnSB:              "unix:/nonexistent-ore-test.sock",
		ScrapeBudget:       time.Minute,
	}
	e := New(cfg, log.New(os.Stderr, "test ", 0))

	// Simulate a spent budget deterministically: a 1ns budget is dead
	// before any phase starts, so the guard trips on ctx.Err() with no
	// dependence on wall-clock timing inside the test. (The pushed request
	// context is decoupled from the handler lifetime and can no longer
	// carry a pre-spent budget — see TestScrapeBudgetDecoupledFromRequestContext.)
	cfg.ScrapeBudget = time.Nanosecond

	res := e.scrape()
	err := res.errs["sb"]
	if err == nil || !strings.Contains(err.Error(), "not starting a new SB load") {
		t.Fatalf("sb error = %v, want the <2s-guard skip error", err)
	}
}
