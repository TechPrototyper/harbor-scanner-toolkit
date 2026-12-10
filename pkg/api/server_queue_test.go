package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/dbrefresh"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/engine"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/grype"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/harbor"
	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/job"
)

// holdEngine is a driver whose scans block until the test lets them go.
type holdEngine struct {
	started chan struct{} // one send per scan that began
	release chan struct{} // closed: scans finish
	running atomic.Int32
	peak    atomic.Int32
}

func newHoldEngine() *holdEngine {
	return &holdEngine{started: make(chan struct{}, 64), release: make(chan struct{})}
}

func (h *holdEngine) Info(context.Context) (engine.Info, error) {
	return engine.Info{Name: "grype", Version: "1", DB: "2026-12-11T00:00:00Z"}, nil
}

func (h *holdEngine) Scan(ctx context.Context, _ engine.Target) ([]harbor.VulnerabilityItem, error) {
	n := h.running.Add(1)
	for {
		p := h.peak.Load()
		if n <= p || h.peak.CompareAndSwap(p, n) {
			break
		}
	}
	defer h.running.Add(-1)
	h.started <- struct{}{}
	select {
	case <-h.release:
		return nil, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (h *holdEngine) waitStarted(t *testing.T, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		select {
		case <-h.started:
		case <-time.After(5 * time.Second):
			t.Fatalf("only %d of %d scans started", i, n)
		}
	}
}

func (h *holdEngine) noMoreStarts(t *testing.T) {
	t.Helper()
	select {
	case <-h.started:
		t.Fatal("a scan started that must still be queued")
	case <-time.After(60 * time.Millisecond):
	}
}

func queueServer(t *testing.T, d engine.Driver, tweak func(*Options)) *Server {
	return multiServer(t, []engine.Named{{Name: "grype", Driver: d}}, tweak)
}

func statusOf(t *testing.T, s *Server, id string) job.Status {
	t.Helper()
	j, err := s.store.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	return j.Status
}

func reportCode(s *Server, id string) int {
	return do(s, http.MethodGet, BasePath+"/scan/"+id+"/report", nil, "").Code
}

func errorOf(t *testing.T, s *Server, id string) string {
	t.Helper()
	rr := waitFinished(t, s, id)
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("report = %d %s, want the job to have failed", rr.Code, rr.Body)
	}
	var e harbor.ErrorResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &e)
	return e.Error.Message
}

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

// With a cap of two, the third scan waits: Harbor sees the same 302 it
// sees for any unfinished job, the engine is not started for it, and it
// runs as soon as a slot frees up.
func TestTheScanBeyondTheLimitWaitsAndThenRuns(t *testing.T) {
	h := newHoldEngine()
	s := queueServer(t, h, func(o *Options) { o.MaxConcurrent = 2 })
	a, b, c := postScan(t, s), postScan(t, s), postScan(t, s)

	h.waitStarted(t, 2)
	h.noMoreStarts(t)
	running, pending := 0, 0
	for _, id := range []string{a, b, c} {
		switch statusOf(t, s, id) {
		case job.StatusRunning:
			running++
		case job.StatusPending:
			pending++
		}
		if code := reportCode(s, id); code != http.StatusFound {
			t.Errorf("unfinished job %s answers %d, want 302", id, code)
		}
	}
	if running != 2 || pending != 1 {
		t.Fatalf("running=%d pending=%d, want 2 running and the third Pending", running, pending)
	}

	close(h.release)
	h.waitStarted(t, 1) // the third one gets its slot
	for _, id := range []string{a, b, c} {
		if rr := waitFinished(t, s, id); rr.Code != http.StatusOK {
			t.Fatalf("job %s ended %d: %s", id, rr.Code, rr.Body)
		}
	}
	if p := h.peak.Load(); p != 2 {
		t.Fatalf("peak concurrency = %d, want 2", p)
	}
}

func TestZeroMeansUnlimited(t *testing.T) {
	h := newHoldEngine()
	s := queueServer(t, h, func(o *Options) { o.MaxConcurrent = 0 })
	for i := 0; i < 6; i++ {
		postScan(t, s)
	}
	h.waitStarted(t, 6)
	close(h.release)
}

// "Scan all" queues many scans behind a few slots. Their engine timeout
// must run from the moment they start: if it ran from the moment they were
// queued, the later ones would fail without ever having had a chance.
func TestTheEngineTimeoutStartsWhenTheScanStartsNotWhenItWasQueued(t *testing.T) {
	e := &fakeEngine{name: "grype", delay: 100 * time.Millisecond}
	s := queueServer(t, e, func(o *Options) {
		o.MaxConcurrent = 1
		o.EngineTimeout = 250 * time.Millisecond // each scan takes 100 ms; the last waits 200 ms for its turn
	})
	ids := []string{postScan(t, s), postScan(t, s), postScan(t, s)}
	for _, id := range ids {
		rr := waitFinished(t, s, id)
		if rr.Code != http.StatusOK {
			t.Fatalf("job %s: %d %s (queue time must not count against the engine timeout)", id, rr.Code, rr.Body)
		}
	}
}

func TestAQueuedScanThatWaitsTooLongFailsWithAMessageThatSaysWhy(t *testing.T) {
	h := newHoldEngine()
	s := queueServer(t, h, func(o *Options) { o.MaxConcurrent = 1; o.QueueTimeout = 80 * time.Millisecond })
	first := postScan(t, s)
	h.waitStarted(t, 1)
	second := postScan(t, s)

	msg := errorOf(t, s, second)
	for _, want := range []string{"did not start within 80ms", "SCANNER_QUEUE_TIMEOUT", "a free scan slot", "1 are busy"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message %q lacks %q", msg, want)
		}
	}
	h.noMoreStarts(t) // the engine was never asked for the second scan
	if statusOf(t, s, first) != job.StatusRunning {
		t.Error("the running scan must be unaffected")
	}
	// the slot of the failed one was never taken: a later scan still gets in
	close(h.release)
	if rr := waitFinished(t, s, first); rr.Code != http.StatusOK {
		t.Fatal(rr.Body)
	}
	if rr := waitFinished(t, s, postScan(t, s)); rr.Code != http.StatusOK {
		t.Fatalf("the slot must be free again: %d %s", rr.Code, rr.Body)
	}
}

func TestQueuedScansFailWhenTheAdapterShutsDown(t *testing.T) {
	h := newHoldEngine()
	base, stop := context.WithCancel(context.Background())
	s := queueServer(t, h, func(o *Options) { o.MaxConcurrent = 1; o.BaseContext = base })
	postScan(t, s)
	h.waitStarted(t, 1)
	queued := postScan(t, s)
	stop()
	msg := errorOf(t, s, queued)
	if !strings.Contains(msg, "shutting down") {
		t.Errorf("message = %q", msg)
	}
	close(h.release)
}

// ── the gate ────────────────────────────────────────────────────────

func TestAScanHoldsTheGateWhileItRunsSoARefreshWaitsForIt(t *testing.T) {
	h := newHoldEngine()
	g := dbrefresh.NewGate()
	s := queueServer(t, h, func(o *Options) { o.Gate = g })
	id := postScan(t, s)
	h.waitStarted(t, 1)

	if st := g.Stats(); st.Readers != 1 {
		t.Fatalf("a running scan must be inside the gate: %+v", st)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	if _, err := g.Lock(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("the refresh must wait for the running scan, got %v", err)
	}

	close(h.release)
	waitFinished(t, s, id)
	eventually(t, "the scan to leave the gate", func() bool { return g.Stats().Readers == 0 })
	rel, err := g.Lock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	rel()
}

// A scan that arrives while a refresh runs waits, stays Pending, and goes
// on when the refresh is done.
func TestScansWaitForARunningRefreshAndStayPending(t *testing.T) {
	h := newHoldEngine()
	g := dbrefresh.NewGate()
	s := queueServer(t, h, func(o *Options) { o.Gate = g })
	refresh, err := g.Lock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	id := postScan(t, s)
	h.noMoreStarts(t)
	if st := statusOf(t, s, id); st != job.StatusPending {
		t.Fatalf("status during a refresh = %s, want Pending", st)
	}
	if code := reportCode(s, id); code != http.StatusFound {
		t.Fatalf("report = %d, want 302", code)
	}
	refresh()
	h.waitStarted(t, 1)
	close(h.release)
	if rr := waitFinished(t, s, id); rr.Code != http.StatusOK {
		t.Fatal(rr.Body)
	}
}

func TestAScanWaitingForARefreshHonoursTheQueueTimeout(t *testing.T) {
	h := newHoldEngine()
	g := dbrefresh.NewGate()
	s := queueServer(t, h, func(o *Options) { o.Gate = g; o.QueueTimeout = 60 * time.Millisecond })
	refresh, _ := g.Lock(context.Background())
	defer refresh()
	msg := errorOf(t, s, postScan(t, s))
	if !strings.Contains(msg, "a database refresh to finish") || !strings.Contains(msg, "did not start within 60ms") {
		t.Errorf("message = %q", msg)
	}
	h.noMoreStarts(t)
}

// Slot and gate together: a scan holding a slot while it waits for the
// refresh must give the slot back when it gives up.
func TestAGiveUpReleasesTheSlot(t *testing.T) {
	h := newHoldEngine()
	g := dbrefresh.NewGate()
	s := queueServer(t, h, func(o *Options) { o.Gate = g; o.MaxConcurrent = 1; o.QueueTimeout = 60 * time.Millisecond })
	refresh, _ := g.Lock(context.Background())
	errorOf(t, s, postScan(t, s))
	refresh()
	close(h.release)
	if rr := waitFinished(t, s, postScan(t, s)); rr.Code != http.StatusOK {
		t.Fatalf("slot leaked: %d %s", rr.Code, rr.Body)
	}
}

// The legacy single-runner path takes part as well.
func TestLegacyRunnerPathIsGatedAndLimited(t *testing.T) {
	release := make(chan struct{})
	fr := &fakeRunner{doc: fixtureDoc(t), release: release}
	g := dbrefresh.NewGate()
	s := New(Options{Scanner: harbor.Scanner{Name: "Grype"}, Gate: g, MaxConcurrent: 1}, job.NewMemoryStore(), fr)
	a, b := postScan(t, s), postScan(t, s)
	eventually(t, "the first scan to enter the gate", func() bool { return g.Stats().Readers == 1 })
	// which of the two got the slot is up to the scheduler
	eventually(t, "one legacy scan Running, the other Pending", func() bool {
		sa, sb := statusOf(t, s, a), statusOf(t, s, b)
		return (sa == job.StatusRunning && sb == job.StatusPending) || (sb == job.StatusRunning && sa == job.StatusPending)
	})
	if g.Stats().Readers != 1 {
		t.Fatalf("only one scan may be inside: %+v", g.Stats())
	}
	close(release)
	for _, id := range []string{a, b} {
		if rr := waitFinished(t, s, id); rr.Code != http.StatusOK {
			t.Fatal(rr.Body)
		}
	}
}

// Many scans against the cap and a refresh that keeps coming: the cap is
// never exceeded and a refresh never overlaps a scan.
func TestLimitAndGateHoldUnderLoad(t *testing.T) {
	var inScan, violations atomic.Int32
	var refreshing atomic.Bool
	e := &probeEngine{fn: func() {
		inScan.Add(1)
		if refreshing.Load() {
			violations.Add(1)
		}
		time.Sleep(2 * time.Millisecond)
		inScan.Add(-1)
	}}
	g := dbrefresh.NewGate()
	s := queueServer(t, e, func(o *Options) { o.Gate = g; o.MaxConcurrent = 3 })
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			rel, err := g.Lock(context.Background())
			if err != nil {
				return
			}
			refreshing.Store(true)
			if inScan.Load() != 0 {
				violations.Add(1)
			}
			time.Sleep(time.Millisecond)
			refreshing.Store(false)
			rel()
			time.Sleep(time.Millisecond)
		}
	}()
	var ids []string
	for i := 0; i < 30; i++ {
		ids = append(ids, postScan(t, s))
	}
	for _, id := range ids {
		waitFinishedLong(t, s, id)
	}
	close(stop)
	wg.Wait()
	if violations.Load() != 0 {
		t.Fatalf("%d scans overlapped a refresh", violations.Load())
	}
	if p := e.peak.Load(); p > 3 {
		t.Fatalf("peak concurrency %d exceeds the cap of 3", p)
	}
}

type probeEngine struct {
	fn      func()
	running atomic.Int32
	peak    atomic.Int32
}

func (p *probeEngine) Info(context.Context) (engine.Info, error) {
	return engine.Info{Name: "grype"}, nil
}
func (p *probeEngine) Scan(context.Context, engine.Target) ([]harbor.VulnerabilityItem, error) {
	n := p.running.Add(1)
	for {
		m := p.peak.Load()
		if n <= m || p.peak.CompareAndSwap(m, n) {
			break
		}
	}
	p.fn()
	p.running.Add(-1)
	return nil, nil
}

func waitFinishedLong(t *testing.T, s *Server, id string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if reportCode(s, id) != http.StatusFound {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("job %s never finished", id)
}

// ── /metadata after a refresh ───────────────────────────────────────

func TestInvalidateEngineInfoMakesMetadataFollowARefreshAtOnce(t *testing.T) {
	e := newDBEngine("grype", "2026-12-01T00:00:00Z")
	s := queueServer(t, e, func(o *Options) { o.EngineInfoTTL = time.Hour })
	if got := metadataOf(t, s).Properties[harbor.PropVulnDBUpdatedAt]; got != "2026-12-01T00:00:00Z" {
		t.Fatal(got)
	}
	e.db.Store("2026-12-11T06:00:00Z")
	if got := metadataOf(t, s).Properties[harbor.PropVulnDBUpdatedAt]; got != "2026-12-01T00:00:00Z" {
		t.Fatalf("the cache must hold without an invalidation, got %q", got)
	}
	s.InvalidateEngineInfo()
	if got := metadataOf(t, s).Properties[harbor.PropVulnDBUpdatedAt]; got != "2026-12-11T06:00:00Z" {
		t.Fatalf("after the invalidation /metadata must show the new date, got %q", got)
	}
}

// ── what Grype says reaches the scan error ──────────────────────────

type failingExec struct{ err error }

func (f failingExec) Run(context.Context, string, []string, []string) ([]byte, error) {
	return nil, f.err
}

// Grype refuses a database built more than five days ago. With the
// refresher in place that is the signal that something stopped working,
// so its wording must reach Harbor's error untouched.
func TestGrypesOwnRefusalReachesTheScanError(t *testing.T) {
	r := grype.NewCLIRunner(grype.CLIOptions{})
	r.Exec = failingExec{errors.New("run grype: exit status 1: stderr: 1 error occurred: * the vulnerability database was built 6 days ago (max allowed age is 5 days)")}
	s := queueServer(t, r, nil)
	body, _ := json.Marshal(harbor.ScanRequest{
		Registry: harbor.Registry{URL: "https://harbor.example", Authorization: "Bearer tok"},
		Artifact: harbor.Artifact{Repository: "lib/app", Digest: "sha256:0000", MimeType: harbor.MimeTypeOCIArtifact},
	})
	rr := do(s, http.MethodPost, BasePath+"/scan", body, "")
	var resp harbor.ScanResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil || rr.Code != http.StatusAccepted {
		t.Fatalf("POST /scan = %d %s", rr.Code, rr.Body)
	}
	msg := errorOf(t, s, resp.ID)
	if !strings.Contains(msg, "grype") || !strings.Contains(msg, "built 6 days ago (max allowed age is 5 days)") {
		t.Errorf("scan error = %q", msg)
	}
}

// A server without an explicit gate makes its own, so that the wiring can
// hand it to the refresher.
func TestTheServerOwnsAGateWhenNoneIsGiven(t *testing.T) {
	s := queueServer(t, newHoldEngine(), nil)
	if s.Gate() == nil {
		t.Fatal("Gate() must never be nil")
	}
	g := dbrefresh.NewGate()
	if queueServer(t, newHoldEngine(), func(o *Options) { o.Gate = g }).Gate() != g {
		t.Fatal("a gate that was given must be the one used")
	}
}
