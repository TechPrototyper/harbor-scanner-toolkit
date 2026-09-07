package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/harbor"
)

type fakeDriver struct {
	name  string
	items []harbor.VulnerabilityItem
	err   error
	delay time.Duration
	panic bool
	calls int32
	mu    sync.Mutex
}

func (f *fakeDriver) Info(ctx context.Context) (Info, error) {
	return Info{Name: f.name, Version: "1.0", DB: "2026-09-07"}, nil
}

func (f *fakeDriver) Scan(ctx context.Context, t Target) ([]harbor.VulnerabilityItem, error) {
	f.mu.Lock()
	f.calls++
	f.mu.Unlock()
	if f.panic {
		panic("driver exploded")
	}
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return f.items, f.err
}

func item(id string) harbor.VulnerabilityItem {
	return harbor.VulnerabilityItem{ID: id, Pkg: "p", Version: "1", Severity: harbor.SevHigh}
}

var target = Target{Repository: "lib/app", Digest: "sha256:0000", Registry: "https://h", Auth: "Bearer x"}

func TestInfoInitial(t *testing.T) {
	for name, want := range map[string]string{"grype": "G", "trivy": "T", "": ""} {
		if got := (Info{Name: name}).Initial(); got != want {
			t.Errorf("Info{%q}.Initial() = %q, want %q", name, got, want)
		}
	}
}

func TestRegistryRegisterAndNames(t *testing.T) {
	r := NewRegistry()
	if err := r.Register("grype", &fakeDriver{name: "grype"}); err != nil {
		t.Fatal(err)
	}
	if err := r.Register("trivy", &fakeDriver{name: "trivy"}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(r.Names(), ","); got != "grype,trivy" {
		t.Errorf("Names() = %q, want registration order grype,trivy", got)
	}
	if err := r.Register("grype", &fakeDriver{name: "grype"}); err == nil {
		t.Error("re-registering a name must fail")
	}
	if err := r.Register("", &fakeDriver{}); err == nil {
		t.Error("empty name must fail")
	}
}

func TestRegistryRejectsDuplicateInitial(t *testing.T) {
	r := NewRegistry()
	if err := r.Register("grype", &fakeDriver{name: "grype"}); err != nil {
		t.Fatal(err)
	}
	err := r.Register("grafeas", &fakeDriver{name: "grafeas"})
	if !errors.Is(err, ErrDuplicateInitial) {
		t.Fatalf("want ErrDuplicateInitial, got %v", err)
	}
	if len(r.Names()) != 1 {
		t.Errorf("rejected driver must not be registered: %v", r.Names())
	}
}

func TestRegistrySelect(t *testing.T) {
	r := NewRegistry()
	_ = r.Register("grype", &fakeDriver{name: "grype"})
	_ = r.Register("trivy", &fakeDriver{name: "trivy"})

	sel, err := r.Select([]string{"trivy", "grype"})
	if err != nil {
		t.Fatal(err)
	}
	if len(sel) != 2 || sel[0].Name != "trivy" || sel[1].Name != "grype" {
		t.Fatalf("Select must keep the requested order, got %v", sel)
	}
	if _, err := r.Select([]string{"grype", "nope"}); !errors.Is(err, ErrUnknownEngine) {
		t.Fatalf("want ErrUnknownEngine, got %v", err)
	}
}

func TestRunAllCollectsPerEngine(t *testing.T) {
	g := &fakeDriver{name: "grype", items: []harbor.VulnerabilityItem{item("CVE-1"), item("CVE-2")}}
	tr := &fakeDriver{name: "trivy", items: []harbor.VulnerabilityItem{item("CVE-3")}}
	res := RunAll(context.Background(), []Named{{"grype", g}, {"trivy", tr}}, target, time.Minute)

	if len(res) != 2 {
		t.Fatalf("want one result per driver, got %d", len(res))
	}
	if res[0].Engine != "grype" || res[1].Engine != "trivy" {
		t.Fatalf("results must keep input order: %v %v", res[0].Engine, res[1].Engine)
	}
	if len(res[0].Items) != 2 || len(res[1].Items) != 1 {
		t.Errorf("items lost: %d %d", len(res[0].Items), len(res[1].Items))
	}
	for _, r := range res {
		if !r.OK() {
			t.Errorf("%s: unexpected error %v", r.Engine, r.Err)
		}
		if r.Duration <= 0 {
			t.Errorf("%s: duration must be measured", r.Engine)
		}
	}
	if len(Errors(res)) != 0 {
		t.Error("Errors() must be empty when all succeeded")
	}
}

func TestRunAllIsParallel(t *testing.T) {
	a := &fakeDriver{name: "grype", delay: 300 * time.Millisecond}
	b := &fakeDriver{name: "trivy", delay: 300 * time.Millisecond}
	start := time.Now()
	res := RunAll(context.Background(), []Named{{"grype", a}, {"trivy", b}}, target, time.Minute)
	elapsed := time.Since(start)

	if elapsed > 500*time.Millisecond {
		t.Fatalf("drivers must run in parallel, took %v (sum would be ~600ms)", elapsed)
	}
	for _, r := range res {
		if !r.OK() {
			t.Errorf("%s failed: %v", r.Engine, r.Err)
		}
	}
}

func TestRunAllOneEngineFailsOthersSurvive(t *testing.T) {
	bad := &fakeDriver{name: "trivy", err: errors.New("trivy: db corrupt")}
	good := &fakeDriver{name: "grype", items: []harbor.VulnerabilityItem{item("CVE-1")}}
	res := RunAll(context.Background(), []Named{{"grype", good}, {"trivy", bad}}, target, time.Minute)

	if !res[0].OK() || len(res[0].Items) != 1 {
		t.Errorf("healthy engine must deliver: %+v", res[0])
	}
	if res[1].OK() || !strings.Contains(res[1].Err.Error(), "db corrupt") {
		t.Errorf("failing engine must carry its error: %+v", res[1])
	}
	failed := Errors(res)
	if len(failed) != 1 || failed[0].Engine != "trivy" {
		t.Errorf("Errors() = %+v", failed)
	}
}

func TestRunAllTimeoutIsPerEngine(t *testing.T) {
	slow := &fakeDriver{name: "trivy", delay: 5 * time.Second}
	fast := &fakeDriver{name: "grype", items: []harbor.VulnerabilityItem{item("CVE-1")}}
	start := time.Now()
	res := RunAll(context.Background(), []Named{{"grype", fast}, {"trivy", slow}}, target, 100*time.Millisecond)
	elapsed := time.Since(start)

	if elapsed > time.Second {
		t.Fatalf("timeout not enforced, took %v", elapsed)
	}
	if !res[0].OK() {
		t.Errorf("fast engine must succeed: %v", res[0].Err)
	}
	if res[1].OK() || !errors.Is(res[1].Err, context.DeadlineExceeded) {
		t.Errorf("slow engine must carry DeadlineExceeded, got %v", res[1].Err)
	}
}

func TestRunAllRecoversPanic(t *testing.T) {
	boom := &fakeDriver{name: "trivy", panic: true}
	good := &fakeDriver{name: "grype", items: []harbor.VulnerabilityItem{item("CVE-1")}}
	res := RunAll(context.Background(), []Named{{"grype", good}, {"trivy", boom}}, target, time.Minute)

	if !res[0].OK() {
		t.Errorf("healthy engine must survive a panicking sibling: %v", res[0].Err)
	}
	if res[1].OK() || !strings.Contains(res[1].Err.Error(), "exploded") {
		t.Errorf("panic must become an error, got %v", res[1].Err)
	}
}

func TestRunAllEmptyDrivers(t *testing.T) {
	res := RunAll(context.Background(), nil, target, time.Minute)
	if len(res) != 0 {
		t.Fatalf("no drivers -> no results, got %d", len(res))
	}
}

func TestRunAllConcurrentSafety(t *testing.T) {
	drivers := make([]Named, 0, 8)
	for i := 0; i < 8; i++ {
		d := &fakeDriver{name: fmt.Sprintf("e%d", i), items: []harbor.VulnerabilityItem{item("CVE-1")}, delay: 20 * time.Millisecond}
		drivers = append(drivers, Named{d.name, d})
	}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if res := RunAll(context.Background(), drivers, target, time.Minute); len(res) != 8 {
				t.Errorf("want 8 results, got %d", len(res))
			}
		}()
	}
	wg.Wait()
}

// Review after M1: a panicking driver unwound before Duration was
// assigned, so its Result carried Duration 0 - the one case where the
// operator most wants to know how long it ran before dying.
func TestRunAllMeasuresDurationEvenOnPanic(t *testing.T) {
	boom := &fakeDriver{name: "trivy", delay: 50 * time.Millisecond, panic: true}
	res := RunAll(context.Background(), []Named{{"trivy", boom}}, target, time.Minute)
	if res[0].OK() {
		t.Fatal("panicking driver must fail")
	}
	if res[0].Duration <= 0 {
		t.Errorf("duration must be measured on the panic path, got %v", res[0].Duration)
	}
}

// Review after M1: timeout <= 0 must mean "no per-engine deadline", not
// "already expired" - a zero value in the config would otherwise fail
// every scan with DeadlineExceeded before the engine even starts.
func TestRunAllZeroTimeoutMeansNoDeadline(t *testing.T) {
	d := &fakeDriver{name: "grype", delay: 80 * time.Millisecond, items: []harbor.VulnerabilityItem{item("CVE-1")}}
	res := RunAll(context.Background(), []Named{{"grype", d}}, target, 0)
	if !res[0].OK() {
		t.Fatalf("zero timeout must not cancel the driver, got %v", res[0].Err)
	}
	if len(res[0].Items) != 1 {
		t.Errorf("items lost: %+v", res[0])
	}
}
