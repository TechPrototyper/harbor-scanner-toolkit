package dbrefresh

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/engine"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/harbor"
)

// fakeClock turns the interval into a handshake: Run asks for a wait
// (After), the test sees its length on waits and releases it by sending on
// fire. Nothing in these tests sleeps for an interval.
type fakeClock struct {
	mu    sync.Mutex
	now   time.Time
	waits chan time.Duration
	fire  chan time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC),
		waits: make(chan time.Duration, 16), fire: make(chan time.Time)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) After(d time.Duration) <-chan time.Time {
	c.waits <- d
	return c.fire
}

// nextWait waits for Run to ask for its next sleep and returns its length.
func (c *fakeClock) nextWait(t *testing.T) time.Duration {
	t.Helper()
	select {
	case d := <-c.waits:
		return d
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not ask for its next wait")
		return 0
	}
}

func (c *fakeClock) tick() { c.fire <- c.Now() }

// noWait asserts that Run has not asked for another wait (it is busy).
func (c *fakeClock) noWait(t *testing.T) {
	t.Helper()
	select {
	case d := <-c.waits:
		t.Fatalf("unexpected wait of %v", d)
	case <-time.After(30 * time.Millisecond):
	}
}

// fakeEngine is a driver with a refresh capability under test control.
type fakeEngine struct {
	name    string
	mu      sync.Mutex
	db      string
	next    string // the date after a successful refresh
	err     error  // what RefreshDB returns
	block   bool   // RefreshDB waits for its context
	panics  bool
	calls   int
	gate    *Gate
	inGate  []Stats // gate state seen by each RefreshDB call
	started chan struct{}
}

func (f *fakeEngine) Info(context.Context) (engine.Info, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return engine.Info{Name: f.name, DB: f.db}, nil
}

func (f *fakeEngine) Scan(context.Context, engine.Target) ([]harbor.VulnerabilityItem, error) {
	return nil, nil
}

func (f *fakeEngine) RefreshDB(ctx context.Context) error {
	f.mu.Lock()
	f.calls++
	if f.gate != nil {
		f.inGate = append(f.inGate, f.gate.Stats())
	}
	err, block, panics, next := f.err, f.block, f.panics, f.next
	started := f.started
	f.mu.Unlock()
	if started != nil {
		select {
		case started <- struct{}{}:
		default:
		}
	}
	if panics {
		panic("driver exploded")
	}
	if block {
		<-ctx.Done()
		return ctx.Err()
	}
	if err != nil {
		return err
	}
	if next != "" {
		f.mu.Lock()
		f.db = next
		f.mu.Unlock()
	}
	return nil
}

func (f *fakeEngine) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *fakeEngine) setErr(err error) {
	f.mu.Lock()
	f.err = err
	f.mu.Unlock()
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

// records returns the log lines as maps.
func (s *syncBuf) records(t *testing.T) []map[string]any {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(s.b.String()), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		out = append(out, m)
	}
	return out
}

func (s *syncBuf) find(t *testing.T, level, msgPart string) []map[string]any {
	var out []map[string]any
	for _, r := range s.records(t) {
		if r["level"] == level && strings.Contains(fmt.Sprint(r["msg"]), msgPart) {
			out = append(out, r)
		}
	}
	return out
}

type rig struct {
	clock     *fakeClock
	gate      *Gate
	logs      *syncBuf
	engines   []*fakeEngine
	refreshed []string
	mu        sync.Mutex
	sched     *Scheduler
}

func newRig(t *testing.T, mod func(*Options), engines ...*fakeEngine) *rig {
	t.Helper()
	r := &rig{clock: newFakeClock(), gate: NewGate(), logs: &syncBuf{}, engines: engines}
	var named []engine.Named
	for _, e := range engines {
		e.gate = r.gate
		named = append(named, engine.Named{Name: e.name, Driver: e})
	}
	opts := Options{
		Engines: named, Gate: r.gate, Interval: 6 * time.Hour,
		RefreshTimeout: time.Minute, GateWait: time.Minute,
		OnRefreshed: func(name string) {
			r.mu.Lock()
			r.refreshed = append(r.refreshed, name)
			r.mu.Unlock()
		},
		Logger: slog.New(slog.NewJSONHandler(r.logs, nil)), Clock: r.clock,
	}
	if mod != nil {
		mod(&opts)
	}
	r.sched = New(opts)
	return r
}

func (r *rig) refreshedNames() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.refreshed...)
}

// run starts the scheduler and returns a stop func that waits for Run to
// end.
func (r *rig) run(t *testing.T) (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.sched.Run(ctx); close(done) }()
	return func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("Run did not return after its context ended")
		}
	}
}

func TestFirstRoundIsOneIntervalAfterStartNotAtStart(t *testing.T) {
	g := &fakeEngine{name: "grype", db: "2026-12-11T06:00:00Z", next: "2026-12-11T12:00:00Z"}
	tr := &fakeEngine{name: "trivy", db: "2026-12-11T05:00:00Z", next: "2026-12-11T11:00:00Z"}
	r := newRig(t, nil, g, tr)
	stop := r.run(t)
	defer stop()

	if d := r.clock.nextWait(t); d != 6*time.Hour {
		t.Fatalf("first wait = %v, want the interval", d)
	}
	if g.callCount()+tr.callCount() != 0 {
		t.Fatal("nothing may be refreshed before the first interval has passed: the init containers just did")
	}

	r.clock.tick()
	if d := r.clock.nextWait(t); d != 6*time.Hour { // round done, next scheduled
		t.Fatalf("wait after a good round = %v, want the interval", d)
	}
	if g.callCount() != 1 || tr.callCount() != 1 {
		t.Fatalf("calls = %d/%d, want 1/1", g.callCount(), tr.callCount())
	}
	if got := r.refreshedNames(); !reflect.DeepEqual(got, []string{"grype", "trivy"}) {
		t.Fatalf("OnRefreshed = %v, want both engines in order", got)
	}
	// every refresh ran with the gate held as writer
	for _, e := range r.engines {
		if len(e.inGate) != 1 || !e.inGate[0].Writing {
			t.Errorf("%s refreshed outside the gate: %+v", e.name, e.inGate)
		}
	}
	if s := r.gate.Stats(); s != (Stats{}) {
		t.Errorf("the gate must be open again, stats = %+v", s)
	}
}

func TestOneLogLinePerRefreshWithEngineDurationAndOldToNewDate(t *testing.T) {
	g := &fakeEngine{name: "grype", db: "2026-12-11T06:00:00Z", next: "2026-12-11T12:00:00Z"}
	r := newRig(t, nil, g)
	stop := r.run(t)
	defer stop()
	r.clock.nextWait(t)
	r.clock.tick()
	r.clock.nextWait(t)

	lines := r.logs.find(t, "INFO", "database refreshed")
	if len(lines) != 1 {
		t.Fatalf("want exactly one info line per refresh, got %d", len(lines))
	}
	l := lines[0]
	if l["engine"] != "grype" || l["db_before"] != "2026-12-11T06:00:00Z" || l["db_after"] != "2026-12-11T12:00:00Z" ||
		l["changed"] != true || l["db_change"] != "2026-12-11T06:00:00Z -> 2026-12-11T12:00:00Z" {
		t.Errorf("log line = %v", l)
	}
	if _, ok := l["duration"]; !ok {
		t.Error("log line must carry the duration")
	}
}

func TestZeroOrNegativeIntervalDisablesTheScheduler(t *testing.T) {
	for _, interval := range []time.Duration{0, -time.Hour} {
		g := &fakeEngine{name: "grype"}
		r := newRig(t, func(o *Options) { o.Interval = interval }, g)
		done := make(chan struct{})
		go func() { r.sched.Run(context.Background()); close(done) }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("interval %v: Run must return at once", interval)
		}
		r.clock.noWait(t)
		if g.callCount() != 0 {
			t.Fatalf("interval %v: refreshed although disabled", interval)
		}
		if len(r.logs.find(t, "INFO", "refresh is off")) != 1 {
			t.Errorf("interval %v: the log must say that the refresh is off", interval)
		}
	}
}

// One engine failing must not stop the other, must not be silent, must not
// invalidate anything for itself, and gets one early retry.
func TestAFailingEngineDoesNotStopTheOthersAndIsRetriedOnce(t *testing.T) {
	g := &fakeEngine{name: "grype", db: "d0", next: "d1", err: errors.New("run grype: exit 1: stderr: failed to fetch listing:\n  connection refused")}
	tr := &fakeEngine{name: "trivy", db: "t0", next: "t1"}
	r := newRig(t, func(o *Options) { o.RetryDelay = 20 * time.Minute }, g, tr)
	stop := r.run(t)
	defer stop()

	r.clock.nextWait(t)
	r.clock.tick()
	if d := r.clock.nextWait(t); d != 20*time.Minute {
		t.Fatalf("after a failure the next wait is the early retry, got %v", d)
	}
	if tr.callCount() != 1 {
		t.Fatal("trivy must be refreshed although grype failed")
	}
	if got := r.refreshedNames(); !reflect.DeepEqual(got, []string{"trivy"}) {
		t.Fatalf("OnRefreshed = %v: only the engine that succeeded", got)
	}
	warn := r.logs.find(t, "WARN", "database refresh failed, keeping the current database")
	if len(warn) != 1 || warn[0]["engine"] != "grype" || !strings.Contains(fmt.Sprint(warn[0]["error"]), "failed to fetch listing: | connection refused") {
		t.Fatalf("the failure must be logged at warn with the engine's stderr: %v", warn)
	}

	// the early retry covers only the engine that failed
	g.setErr(nil)
	r.clock.tick()
	if d := r.clock.nextWait(t); d != 6*time.Hour {
		t.Fatalf("after a successful retry the wait is the interval again, got %v", d)
	}
	if g.callCount() != 2 || tr.callCount() != 1 {
		t.Fatalf("calls grype=%d trivy=%d, want 2 and 1 (retry is for the failed engine only)", g.callCount(), tr.callCount())
	}
	if got := r.refreshedNames(); !reflect.DeepEqual(got, []string{"trivy", "grype"}) {
		t.Fatalf("OnRefreshed = %v", got)
	}
}

func TestASecondFailureFallsBackToTheRegularIntervalWithAllEngines(t *testing.T) {
	g := &fakeEngine{name: "grype", err: errors.New("down")}
	tr := &fakeEngine{name: "trivy"}
	r := newRig(t, func(o *Options) { o.RetryDelay = time.Minute }, g, tr)
	stop := r.run(t)
	defer stop()

	r.clock.nextWait(t)
	r.clock.tick()
	if d := r.clock.nextWait(t); d != time.Minute {
		t.Fatalf("retry wait = %v", d)
	}
	r.clock.tick() // the retry fails as well
	if d := r.clock.nextWait(t); d != 6*time.Hour {
		t.Fatalf("after a failed retry the wait is the interval (no retry storm), got %v", d)
	}
	r.clock.tick() // regular round: everything again
	r.clock.nextWait(t)
	if g.callCount() != 3 || tr.callCount() != 2 {
		t.Fatalf("calls grype=%d trivy=%d, want 3 and 2", g.callCount(), tr.callCount())
	}
}

func TestDefaultRetryDelayIsAQuarterOfTheIntervalCappedAtHalfAnHour(t *testing.T) {
	for interval, want := range map[time.Duration]time.Duration{
		2 * time.Minute: 30 * time.Second,
		2 * time.Hour:   30 * time.Minute,
		12 * time.Hour:  30 * time.Minute,
	} {
		g := &fakeEngine{name: "grype", err: errors.New("down")}
		r := newRig(t, func(o *Options) { o.Interval = interval }, g)
		stop := r.run(t)
		r.clock.nextWait(t)
		r.clock.tick()
		if got := r.clock.nextWait(t); got != want {
			t.Errorf("interval %v: retry delay = %v, want %v", interval, got, want)
		}
		stop()
	}
}

func TestRefreshWaitsForRunningScansAndHoldsNewOnesBack(t *testing.T) {
	g := &fakeEngine{name: "grype", db: "d0", next: "d1", started: make(chan struct{}, 1)}
	r := newRig(t, nil, g)
	scan, err := r.gate.RLock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	stop := r.run(t)
	defer stop()

	r.clock.nextWait(t)
	r.clock.tick()
	eventually(t, "the round to wait for the scan", func() bool { return r.gate.Stats().WritersWaiting == 1 })
	if g.callCount() != 0 {
		t.Fatal("refresh started while a scan was running")
	}
	late := lockAsync(context.Background(), r.gate.RLock)
	notYet(t, late, "a scan that starts while the refresh is due")

	scan()
	<-g.started
	if st := g.inGate; len(st) != 1 || st[0].Readers != 0 || !st[0].Writing {
		t.Fatalf("gate during refresh = %+v", st)
	}
	r.clock.nextWait(t) // round over
	rl := <-late
	if rl.err != nil {
		t.Fatal(rl.err)
	}
	rl.release()
}

// A scan that hangs must not hold the databases back for ever, and the
// refresh giving up must hand the gate back to the scans.
func TestRoundIsSkippedWithAWarningWhenRunningScansDoNotFinish(t *testing.T) {
	g := &fakeEngine{name: "grype"}
	r := newRig(t, func(o *Options) { o.GateWait = 40 * time.Millisecond; o.RetryDelay = time.Minute }, g)
	hung, err := r.gate.RLock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer hung()
	stop := r.run(t)
	defer stop()

	r.clock.nextWait(t)
	r.clock.tick()
	if d := r.clock.nextWait(t); d != time.Minute {
		t.Fatalf("a skipped round is retried early, wait = %v", d)
	}
	if g.callCount() != 0 {
		t.Fatal("refreshed with a scan running")
	}
	if w := r.logs.find(t, "WARN", "database refresh skipped"); len(w) != 1 {
		t.Fatalf("the skipped round must be a warning, got %d", len(w))
	}
	if s := r.gate.Stats(); s.WritersWaiting != 0 || s.Writing {
		t.Fatalf("the gate must be released after the skip: %+v", s)
	}
	rel, err := r.gate.RLock(context.Background())
	if err != nil {
		t.Fatalf("scans must be admitted again: %v", err)
	}
	rel()
}

func TestRefreshTimeoutBoundsAHungEngineAndTheNextOneStillRuns(t *testing.T) {
	g := &fakeEngine{name: "grype", block: true}
	tr := &fakeEngine{name: "trivy", db: "t0", next: "t1"}
	r := newRig(t, func(o *Options) { o.RefreshTimeout = 30 * time.Millisecond }, g, tr)
	stop := r.run(t)
	defer stop()
	r.clock.nextWait(t)
	r.clock.tick()
	r.clock.nextWait(t)
	if tr.callCount() != 1 {
		t.Fatal("trivy must be refreshed after grype timed out")
	}
	w := r.logs.find(t, "WARN", "database refresh failed")
	if len(w) != 1 || !strings.Contains(fmt.Sprint(w[0]["error"]), "deadline exceeded") {
		t.Fatalf("the timeout must be reported: %v", w)
	}
}

func TestAPanickingDriverNeitherCrashesTheAdapterNorStopsTheRound(t *testing.T) {
	g := &fakeEngine{name: "grype", panics: true}
	tr := &fakeEngine{name: "trivy", db: "t0", next: "t1"}
	r := newRig(t, nil, g, tr)
	stop := r.run(t)
	defer stop()
	r.clock.nextWait(t)
	r.clock.tick()
	r.clock.nextWait(t)
	if tr.callCount() != 1 {
		t.Fatal("trivy must still be refreshed")
	}
	w := r.logs.find(t, "WARN", "database refresh failed")
	if len(w) != 1 || !strings.Contains(fmt.Sprint(w[0]["error"]), "driver exploded") {
		t.Fatalf("the panic must be logged as a failure: %v", w)
	}
	if s := r.gate.Stats(); s != (Stats{}) {
		t.Fatalf("the gate must be released after a panic: %+v", s)
	}
}

func TestEnginesWithoutTheCapabilityAreLeftAlone(t *testing.T) {
	r := newRig(t, nil)
	r.sched = New(Options{
		Engines:  []engine.Named{{Name: "x", Driver: noRefresh{}}},
		Interval: time.Hour, Clock: r.clock, Logger: slog.New(slog.NewJSONHandler(r.logs, nil)),
	})
	done := make(chan struct{})
	go func() { r.sched.Run(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("with nothing to refresh Run must return")
	}
	if got := r.sched.Round(context.Background(), nil); got != nil {
		t.Fatalf("Round over no refreshable engine = %v", got)
	}
}

type noRefresh struct{}

func (noRefresh) Info(context.Context) (engine.Info, error) { return engine.Info{}, nil }
func (noRefresh) Scan(context.Context, engine.Target) ([]harbor.VulnerabilityItem, error) {
	return nil, nil
}

func TestRunStopsWhenItsContextEnds(t *testing.T) {
	g := &fakeEngine{name: "grype"}
	r := newRig(t, nil, g)
	stop := r.run(t)
	r.clock.nextWait(t)
	stop() // returns only if Run noticed the cancellation while waiting
	if g.callCount() != 0 {
		t.Fatal("no refresh after the context ended")
	}
}

func TestRoundCanBeLimitedToSomeEngines(t *testing.T) {
	g := &fakeEngine{name: "grype"}
	tr := &fakeEngine{name: "trivy"}
	r := newRig(t, nil, g, tr)
	if failed := r.sched.Round(context.Background(), []string{"trivy"}); failed != nil {
		t.Fatal(failed)
	}
	if g.callCount() != 0 || tr.callCount() != 1 {
		t.Fatalf("calls grype=%d trivy=%d", g.callCount(), tr.callCount())
	}
}
