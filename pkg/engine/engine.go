// Package engine defines the scanner-engine driver interface and runs
// several engines in parallel for one artifact. Drivers translate their
// engine's native output into Harbor items themselves; everything
// downstream sees a single model.
package engine

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
	"unicode"

	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/harbor"
)

// Target is the artifact to scan, as handed over by Harbor.
type Target struct {
	Repository string
	Digest     string
	Registry   string // registry URL
	Auth       string // Authorization header value; never logged
}

// Info describes an engine and its vulnerability database.
type Info struct {
	Name    string // "grype", "trivy" - lower case, stable
	Version string // engine version
	DB      string // vulnerability DB version or build date
}

// Initial is the provenance initial of an engine: the first rune of its
// name, upper case. Empty name yields an empty string.
func (i Info) Initial() string {
	runes := []rune(i.Name)
	if len(runes) == 0 {
		return ""
	}
	return string(unicode.ToUpper(runes[0]))
}

// Driver is one scanner engine.
type Driver interface {
	Info(ctx context.Context) (Info, error)
	Scan(ctx context.Context, t Target) ([]harbor.VulnerabilityItem, error)
}

// DBRefresher is an optional capability of a Driver: an engine that keeps
// a vulnerability database on disk can bring it up to date on request.
// The caller must keep scans away while it runs (see package dbrefresh):
// engines replace their database files in place, and none of them locks
// them against a concurrent reader.
//
// RefreshDB returns when the database is current or the attempt failed;
// on failure the previous database is still in place. The caller supplies
// the deadline through ctx. A returned error carries the engine's own
// message, stderr included.
type DBRefresher interface {
	RefreshDB(ctx context.Context) error
}

// ErrDuplicateInitial is returned by Register when two engines would
// share a provenance initial (the prefix would become ambiguous).
var ErrDuplicateInitial = errors.New("engine: duplicate provenance initial")

// ErrUnknownEngine is returned by Select for a name that was never
// registered.
var ErrUnknownEngine = errors.New("engine: unknown engine")

// Registry holds the drivers of one adapter process.
type Registry struct {
	mu      sync.Mutex
	order   []string
	drivers map[string]Driver
}

// NewRegistry returns an empty Registry.
func NewRegistry() *Registry {
	return &Registry{drivers: make(map[string]Driver)}
}

// Register adds a driver under name (lower case). It fails with
// ErrDuplicateInitial when another registered engine has the same
// initial, and with a plain error when the name is empty or already
// registered.
func (r *Registry) Register(name string, d Driver) error {
	if name == "" {
		return errors.New("engine: empty name")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.drivers[name]; ok {
		return fmt.Errorf("engine: %s already registered", name)
	}
	for _, other := range r.order {
		if (Info{Name: other}).Initial() == (Info{Name: name}).Initial() {
			return fmt.Errorf("engine: %s: %s: %w", name, other, ErrDuplicateInitial)
		}
	}
	r.drivers[name] = d
	r.order = append(r.order, name)
	return nil
}

// Names returns the registered engine names in registration order.
func (r *Registry) Names() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.order))
	copy(out, r.order)
	return out
}

// Select returns the drivers for names, in the given order, or
// ErrUnknownEngine for the first name that is not registered.
func (r *Registry) Select(names []string) ([]Named, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Named, 0, len(names))
	for _, name := range names {
		d, ok := r.drivers[name]
		if !ok {
			return nil, fmt.Errorf("engine: %s: %w", name, ErrUnknownEngine)
		}
		out = append(out, Named{Name: name, Driver: d})
	}
	return out, nil
}

// Named pairs a driver with the name it was registered under.
type Named struct {
	Name   string
	Driver Driver
}

// Result is the outcome of one engine for one artifact.
type Result struct {
	Engine   string
	Items    []harbor.VulnerabilityItem
	Err      error // nil on success
	Duration time.Duration
}

// OK reports whether the engine finished without error.
func (r Result) OK() bool { return r.Err == nil }

// RunAll scans t with every driver in parallel, each with its own
// timeout, and returns one Result per driver in the order given. A
// driver's failure never cancels the others; a panic in a driver is
// recovered into that driver's Err. Results are returned even when ctx
// is cancelled (the affected drivers carry the context error).
func RunAll(ctx context.Context, drivers []Named, t Target, timeout time.Duration) []Result {
	results := make([]Result, len(drivers))
	var wg sync.WaitGroup
	for i := range drivers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx] = runOne(ctx, drivers[idx], t, timeout)
		}(i)
	}
	wg.Wait()
	return results
}

// runOne scans t with n.Driver under its own timeout derived from ctx,
// recovering a panic into the result's Err. The named return is what
// the recover closure mutates on unwind.
func runOne(ctx context.Context, n Named, t Target, timeout time.Duration) (res Result) {
	res.Engine = n.Name
	start := time.Now()
	engineCtx, cancel := ctx, context.CancelFunc(func() {})
	if timeout > 0 { // a non-positive timeout means "no per-engine deadline"
		engineCtx, cancel = context.WithTimeout(ctx, timeout)
	}
	defer cancel()
	// Duration is recorded on every exit path, including the panic one.
	defer func() {
		res.Duration = time.Since(start)
		if r := recover(); r != nil {
			res.Err = fmt.Errorf("%s: driver panic: %v", n.Name, r)
		}
	}()
	res.Items, res.Err = n.Driver.Scan(engineCtx, t)
	return
}

// Errors returns the failed results, in input order.
func Errors(results []Result) []Result {
	var failed []Result
	for _, r := range results {
		if !r.OK() {
			failed = append(failed, r)
		}
	}
	return failed
}
