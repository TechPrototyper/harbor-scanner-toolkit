package dbrefresh

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/TechPrototyper/harbor-scanner-toolkit/pkg/engine"
)

// Clock is the scheduler's view of time. Tests replace it so that the
// interval is a channel they fire, not a duration they wait for.
type Clock interface {
	Now() time.Time
	After(d time.Duration) <-chan time.Time
}

type systemClock struct{}

func (systemClock) Now() time.Time                         { return time.Now() }
func (systemClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

// Defaults of the zero Options.
const (
	DefaultRefreshTimeout = 10 * time.Minute
	DefaultGateWait       = 15 * time.Minute
	// maxRetryDelay caps the delay of the early retry after a failed round.
	maxRetryDelay = 30 * time.Minute
	// infoTimeout bounds the Info calls that date the database before and
	// after a refresh; they are for the log line only.
	infoTimeout = 30 * time.Second
)

// Options configure a Scheduler.
type Options struct {
	// Engines are the drivers to refresh, in order. Those that do not
	// implement engine.DBRefresher are left alone.
	Engines []engine.Named
	// Gate is what scans enter as readers; the scheduler holds it as the
	// writer for the whole of a round. nil means a private gate, i.e. no
	// exclusion of anything.
	Gate *Gate
	// Interval between rounds. Zero or negative disables the scheduler.
	Interval time.Duration
	// RetryDelay is how long to wait before the one early retry of the
	// engines that failed (or of the whole round, when it could not get
	// the gate). Zero means a quarter of Interval, at most 30 minutes.
	RetryDelay time.Duration
	// RefreshTimeout bounds each engine's refresh; the default is 10 min.
	RefreshTimeout time.Duration
	// GateWait bounds how long a round waits for running scans to finish
	// (and for the gate in general); the default is 15 min. A round that
	// cannot get the gate in that time is skipped: a scan that hangs must
	// not keep the databases from being refreshed, nor the refresh keep the
	// scans out.
	GateWait time.Duration
	// OnRefreshed is called after an engine's database was refreshed
	// successfully, while the gate is still held. The server uses it to
	// drop its cached engine info, so /metadata reports the new database
	// date at once.
	OnRefreshed func(engine string)
	Logger      *slog.Logger // nil means slog.Default()
	Clock       Clock        // nil means the system clock
}

// Scheduler refreshes the engines' databases on an interval.
type Scheduler struct {
	opts Options
	log  *slog.Logger
	gate *Gate
}

// New returns a Scheduler with the defaults applied.
func New(opts Options) *Scheduler {
	if opts.RefreshTimeout <= 0 {
		opts.RefreshTimeout = DefaultRefreshTimeout
	}
	if opts.GateWait <= 0 {
		opts.GateWait = DefaultGateWait
	}
	if opts.RetryDelay <= 0 {
		opts.RetryDelay = opts.Interval / 4
		if opts.RetryDelay > maxRetryDelay {
			opts.RetryDelay = maxRetryDelay
		}
	}
	if opts.Clock == nil {
		opts.Clock = systemClock{}
	}
	log := opts.Logger
	if log == nil {
		log = slog.Default()
	}
	gate := opts.Gate
	if gate == nil {
		gate = NewGate()
	}
	return &Scheduler{opts: opts, log: log.With("component", "db-refresh"), gate: gate}
}

// refreshable is the subset of Engines that can refresh.
func (s *Scheduler) refreshable() []engine.Named {
	var out []engine.Named
	for _, n := range s.opts.Engines {
		if _, ok := n.Driver.(engine.DBRefresher); ok {
			out = append(out, n)
		}
	}
	return out
}

// Run refreshes every engine each Interval until ctx ends. The first
// round is one Interval after Run was called, not at once: the databases
// were just put in place (init containers, or the operator's own step),
// and a refresh at start would only hold the first scans back.
//
// A round that failed in some engine is retried once, early, for exactly
// those engines (RetryDelay, a quarter of the interval by default); if
// that fails too, the engines wait for their regular turn, so an outage
// never turns into a retry storm. Run never returns an error and never
// panics the process: whatever goes wrong is logged and the old databases
// stay in use.
func (s *Scheduler) Run(ctx context.Context) {
	if s.opts.Interval <= 0 {
		s.log.Info("database refresh is off (interval is zero or negative)")
		return
	}
	engines := s.refreshable()
	if len(engines) == 0 {
		s.log.Info("database refresh has nothing to do: no active engine can refresh its database")
		return
	}
	all := names(engines)
	s.log.Info("database refresh scheduled", "interval", s.opts.Interval.String(), "engines", all,
		"refresh_timeout", s.opts.RefreshTimeout.String(), "gate_wait", s.opts.GateWait.String())

	pending, retrying, wait := all, false, s.opts.Interval
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.opts.Clock.After(wait):
		}
		failed := s.Round(ctx, pending)
		if ctx.Err() != nil {
			return
		}
		switch {
		case len(failed) > 0 && !retrying:
			pending, retrying, wait = failed, true, s.opts.RetryDelay
			s.log.Warn("database refresh incomplete; one early retry follows",
				"failed", failed, "retry_in", wait.String())
		case len(failed) > 0:
			pending, retrying, wait = all, false, s.opts.Interval
			s.log.Warn("database refresh failed again; the next attempt is at the regular interval, the current databases stay in use",
				"failed", failed, "next_in", wait.String())
		default:
			pending, retrying, wait = all, false, s.opts.Interval
		}
	}
}

// Round refreshes the named engines (all refreshable ones when names is
// empty) once, in order, while holding the gate, and returns the names of
// those that failed. When the gate cannot be had within GateWait nothing is
// refreshed and every named engine counts as failed.
func (s *Scheduler) Round(ctx context.Context, only []string) (failed []string) {
	var engines []engine.Named
	for _, n := range s.refreshable() {
		if len(only) == 0 || contains(only, n.Name) {
			engines = append(engines, n)
		}
	}
	if len(engines) == 0 {
		return nil
	}
	nm := names(engines)

	st := s.gate.Stats()
	s.log.Info("database refresh due; waiting for running scans to finish, new scans wait for the refresh",
		"engines", nm, "running_scans", st.Readers)
	waitStart := s.opts.Clock.Now()
	gctx, cancel := context.WithTimeout(ctx, s.opts.GateWait)
	release, err := s.gate.Lock(gctx)
	cancel()
	if err != nil {
		if ctx.Err() != nil {
			return nm // shutting down
		}
		s.log.Warn("database refresh skipped: running scans did not finish in time; the current databases stay in use and scans were released again",
			"engines", nm, "waited", s.opts.Clock.Now().Sub(waitStart).String(), "limit", s.opts.GateWait.String(),
			"running_scans", s.gate.Stats().Readers)
		return nm
	}
	defer release()
	roundStart := s.opts.Clock.Now()
	s.log.Info("database refresh started: no scan is running, new scans wait",
		"engines", nm, "waited_for_scans", roundStart.Sub(waitStart).String())

	for _, n := range engines {
		if ctx.Err() != nil {
			failed = append(failed, n.Name)
			continue
		}
		if !s.refreshOne(ctx, n) {
			failed = append(failed, n.Name)
		}
	}
	s.log.Info("database refresh finished: scans resume",
		"engines", nm, "failed", failed, "duration", s.opts.Clock.Now().Sub(roundStart).String())
	return failed
}

// refreshOne refreshes one engine, reports the outcome and returns whether
// it succeeded. It recovers a panic of the driver into a failure.
func (s *Scheduler) refreshOne(ctx context.Context, n engine.Named) (ok bool) {
	log := s.log.With("engine", n.Name)
	start := s.opts.Clock.Now()
	defer func() {
		if r := recover(); r != nil {
			log.Warn("database refresh failed, keeping the current database",
				"duration", s.opts.Clock.Now().Sub(start).String(), "error", fmt.Sprintf("driver panic: %v", r))
			ok = false
		}
	}()
	before := s.dbDate(ctx, n)
	rctx, cancel := context.WithTimeout(ctx, s.opts.RefreshTimeout)
	defer cancel()
	if err := n.Driver.(engine.DBRefresher).RefreshDB(rctx); err != nil {
		log.Warn("database refresh failed, keeping the current database",
			"duration", s.opts.Clock.Now().Sub(start).String(), "error", oneLine(err.Error()),
			"timeout", s.opts.RefreshTimeout.String())
		return false
	}
	after := s.dbDate(ctx, n)
	log.Info("database refreshed",
		"duration", s.opts.Clock.Now().Sub(start).String(), "db_before", before, "db_after", after,
		"changed", before != after, "db_change", before+" -> "+after)
	if s.opts.OnRefreshed != nil {
		s.opts.OnRefreshed(n.Name)
	}
	return true
}

// dbDate is the engine's database date for the log, "unknown" when it
// cannot say.
func (s *Scheduler) dbDate(ctx context.Context, n engine.Named) (date string) {
	defer func() {
		if r := recover(); r != nil {
			date = "unknown"
		}
	}()
	ictx, cancel := context.WithTimeout(ctx, infoTimeout)
	defer cancel()
	info, err := n.Driver.Info(ictx)
	if err != nil || info.DB == "" {
		return "unknown"
	}
	return info.DB
}

func names(engines []engine.Named) []string {
	out := make([]string, len(engines))
	for i, n := range engines {
		out[i] = n.Name
	}
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// oneLine keeps a multi-line stderr in one log attribute.
func oneLine(s string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(s, "\n", " | ")), " ")
}
