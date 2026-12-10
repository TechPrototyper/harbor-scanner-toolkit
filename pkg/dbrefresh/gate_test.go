package dbrefresh

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// eventually polls cond; the gate's waiting states are only visible
// through Stats, and a test must not sleep a fixed time for them.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for: %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func mustRLock(t *testing.T, g *Gate) func() {
	t.Helper()
	rel, err := g.RLock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return rel
}

type lockResult struct {
	release func()
	err     error
}

// lockAsync starts Lock (or RLock) and reports its outcome on a channel.
func lockAsync(ctx context.Context, f func(context.Context) (func(), error)) <-chan lockResult {
	ch := make(chan lockResult, 1)
	go func() {
		rel, err := f(ctx)
		ch <- lockResult{rel, err}
	}()
	return ch
}

func notYet(t *testing.T, ch <-chan lockResult, what string) {
	t.Helper()
	select {
	case r := <-ch:
		t.Fatalf("%s must still be waiting, got err=%v", what, r.err)
	case <-time.After(30 * time.Millisecond):
	}
}

func TestScansShareTheGate(t *testing.T) {
	g := NewGate()
	r1, r2, r3 := mustRLock(t, g), mustRLock(t, g), mustRLock(t, g)
	if s := g.Stats(); s.Readers != 3 {
		t.Fatalf("readers = %d", s.Readers)
	}
	r1()
	r2()
	r3()
	if s := g.Stats(); s.Readers != 0 {
		t.Fatalf("readers = %d after release", s.Readers)
	}
}

func TestRefreshWaitsForRunningScans(t *testing.T) {
	g := NewGate()
	scan := mustRLock(t, g)
	w := lockAsync(context.Background(), g.Lock)
	eventually(t, "the refresh to wait", func() bool { return g.Stats().WritersWaiting == 1 })
	notYet(t, w, "the refresh")
	scan()
	r := <-w
	if r.err != nil {
		t.Fatal(r.err)
	}
	if s := g.Stats(); !s.Writing || s.WritersWaiting != 0 {
		t.Fatalf("stats = %+v", s)
	}
	r.release()
}

func TestScansWaitForTheRefresh(t *testing.T) {
	g := NewGate()
	rel, err := g.Lock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	s := lockAsync(context.Background(), g.RLock)
	notYet(t, s, "the scan")
	rel()
	r := <-s
	if r.err != nil {
		t.Fatal(r.err)
	}
	r.release()
}

// The writer-starvation guard: once a refresh is waiting, scans that
// arrive later queue behind it instead of slipping in, or a steady stream
// of overlapping scans would keep the refresh out for ever.
func TestAWaitingRefreshHoldsBackNewScans(t *testing.T) {
	g := NewGate()
	running := mustRLock(t, g)
	w := lockAsync(context.Background(), g.Lock)
	eventually(t, "the refresh to wait", func() bool { return g.Stats().WritersWaiting == 1 })

	late := lockAsync(context.Background(), g.RLock)
	notYet(t, late, "a scan that arrives while a refresh waits")

	running() // the last scan inside finishes: the refresh goes first
	rw := <-w
	if rw.err != nil {
		t.Fatal(rw.err)
	}
	notYet(t, late, "the late scan while the refresh runs")
	rw.release()
	rl := <-late
	if rl.err != nil {
		t.Fatal(rl.err)
	}
	rl.release()
}

// A hung scan must not block the refresh for ever, and the refresh giving
// up must not leave the gate shut for the scans behind it.
func TestRefreshWaitIsBoundedAndGivingUpReopensTheGate(t *testing.T) {
	g := NewGate()
	hung := mustRLock(t, g)
	defer hung()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	w := lockAsync(ctx, g.Lock)
	eventually(t, "the refresh to wait", func() bool { return g.Stats().WritersWaiting == 1 })
	late := lockAsync(context.Background(), g.RLock)
	notYet(t, late, "a scan behind the waiting refresh")

	if r := <-w; !errors.Is(r.err, context.DeadlineExceeded) {
		t.Fatalf("want DeadlineExceeded, got %v", r.err)
	}
	if r := <-late; r.err != nil { // admitted now that the refresh is gone
		t.Fatalf("the scan must be admitted once the refresh gave up: %v", r.err)
	} else {
		r.release()
	}
	if s := g.Stats(); s.WritersWaiting != 0 || s.Writing || s.Readers != 1 {
		t.Fatalf("stats = %+v, want only the hung scan inside", s)
	}
}

// A scan waits with its own context: it must be able to give up (its job
// timed out, the adapter shuts down) while a refresh runs, and giving up
// must not disturb the refresh.
func TestAScanWaitingForTheRefreshHonoursItsContext(t *testing.T) {
	g := NewGate()
	rel, _ := g.Lock(context.Background())

	ctx, cancel := context.WithCancel(context.Background())
	s := lockAsync(ctx, g.RLock)
	notYet(t, s, "the scan")
	cancel()
	if r := <-s; !errors.Is(r.err, context.Canceled) {
		t.Fatalf("want Canceled, got %v", r.err)
	}
	if st := g.Stats(); !st.Writing || st.Readers != 0 {
		t.Fatalf("stats = %+v: the refresh must be unaffected", st)
	}
	rel()

	// and the gate works afterwards
	r := mustRLock(t, g)
	r()
}

func TestADoneContextNeverEntersTheGate(t *testing.T) {
	g := NewGate()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := g.RLock(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("RLock on a done context: %v", err)
	}
	if _, err := g.Lock(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Lock on a done context: %v", err)
	}
	if s := g.Stats(); s != (Stats{}) {
		t.Fatalf("stats = %+v", s)
	}
}

func TestReleaseIsIdempotent(t *testing.T) {
	g := NewGate()
	a, b := mustRLock(t, g), mustRLock(t, g)
	a()
	a() // must not release b's hold
	if s := g.Stats(); s.Readers != 1 {
		t.Fatalf("readers = %d, want 1", s.Readers)
	}
	b()
	w, _ := g.Lock(context.Background())
	w()
	w()
	if s := g.Stats(); s != (Stats{}) {
		t.Fatalf("stats = %+v", s)
	}
}

// Many scans and refreshes at once, under the race detector: the gate
// must keep its promise that a refresh never overlaps a scan.
func TestExclusionHoldsUnderContention(t *testing.T) {
	g := NewGate()
	var mu sync.Mutex
	scans, refreshes, violations := 0, 0, 0
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				rel, err := g.RLock(context.Background())
				if err != nil {
					t.Error(err)
					return
				}
				mu.Lock()
				scans++
				if refreshes != 0 {
					violations++
				}
				mu.Unlock()
				time.Sleep(50 * time.Microsecond)
				mu.Lock()
				scans--
				mu.Unlock()
				rel()
			}
		}()
	}
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				rel, err := g.Lock(context.Background())
				if err != nil {
					t.Error(err)
					return
				}
				mu.Lock()
				refreshes++
				if scans != 0 || refreshes != 1 {
					violations++
				}
				mu.Unlock()
				time.Sleep(50 * time.Microsecond)
				mu.Lock()
				refreshes--
				mu.Unlock()
				rel()
			}
		}()
	}
	wg.Wait()
	if violations != 0 {
		t.Fatalf("%d overlaps between a refresh and a scan (or two refreshes)", violations)
	}
	if s := g.Stats(); s != (Stats{}) {
		t.Fatalf("stats = %+v", s)
	}
}
