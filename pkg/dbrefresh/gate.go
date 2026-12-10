// Package dbrefresh keeps the engines' vulnerability databases current
// while the adapter runs, without a scan ever meeting a database that is
// being replaced.
//
// Two pieces: a Gate that scans and a refresh take turns at, and a
// Scheduler that refreshes every engine on an interval, holding the gate.
//
// Why exclusion at all: no engine locks its database. Grype replaces it
// by deleting the old directory and renaming the new one into place, a
// window in which a scan that starts reports "database does not exist";
// Trivy swaps files under a reader. So a refresh runs only while no scan
// does, and no scan starts while one runs.
package dbrefresh

import (
	"context"
	"sync"
)

// Gate is a read/write gate with a context-aware wait on both sides. Scans
// are the readers: any number at once. A refresh is the writer: alone.
//
// Unlike sync.RWMutex, a wait can be abandoned (a scan whose job timed
// out, a refresh that gave up on a hung scan), and a writer that is
// waiting keeps new readers out. The second matters under load: with a
// steady stream of overlapping scans a gate that always admits readers
// would never let a refresh in, and the databases would age until the
// scans start failing.
//
// The zero value is ready to use. A Gate must not be copied.
type Gate struct {
	mu             sync.Mutex
	readers        int
	writing        bool
	writersWaiting int
	wake           chan struct{} // closed, and replaced, whenever the state changes
}

// NewGate returns an open Gate.
func NewGate() *Gate { return &Gate{} }

// wakeCh returns the channel that is closed at the next state change.
// Callers hold g.mu.
func (g *Gate) wakeCh() chan struct{} {
	if g.wake == nil {
		g.wake = make(chan struct{})
	}
	return g.wake
}

// broadcast wakes everyone waiting. Callers hold g.mu.
func (g *Gate) broadcast() {
	if g.wake != nil {
		close(g.wake)
		g.wake = nil
	}
}

// Stats is a snapshot of the gate, for logging.
type Stats struct {
	Readers        int  // scans inside the gate
	Writing        bool // a refresh holds the gate
	WritersWaiting int  // refreshes waiting for the readers to finish
}

// Stats returns a snapshot.
func (g *Gate) Stats() Stats {
	g.mu.Lock()
	defer g.mu.Unlock()
	return Stats{Readers: g.readers, Writing: g.writing, WritersWaiting: g.writersWaiting}
}

// RLock enters the gate as a reader (a scan). It waits while a refresh
// holds the gate or is waiting for it, and returns ctx's error if ctx ends
// first. The returned release func must be called once the scan is done;
// calling it again does nothing.
func (g *Gate) RLock(ctx context.Context) (release func(), err error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		g.mu.Lock()
		if !g.writing && g.writersWaiting == 0 {
			g.readers++
			g.mu.Unlock()
			return g.once(g.rUnlock), nil
		}
		wake := g.wakeCh()
		g.mu.Unlock()
		select {
		case <-wake:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// Lock enters the gate as the writer (a refresh): it waits for the scans
// inside to finish, and from the moment it starts waiting no new scan gets
// in. If ctx ends first (a scan that hangs, a wait that was bounded) Lock
// returns ctx's error and the gate is as it was, scans admitted again.
func (g *Gate) Lock(ctx context.Context) (release func(), err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	g.mu.Lock()
	g.writersWaiting++
	for {
		if !g.writing && g.readers == 0 {
			g.writersWaiting--
			g.writing = true
			g.mu.Unlock()
			return g.once(g.unlock), nil
		}
		wake := g.wakeCh()
		g.mu.Unlock()
		select {
		case <-wake:
			g.mu.Lock()
		case <-ctx.Done():
			g.mu.Lock()
			g.writersWaiting--
			g.broadcast() // readers held back by this writer may go on
			g.mu.Unlock()
			return nil, ctx.Err()
		}
	}
}

func (g *Gate) rUnlock() {
	g.mu.Lock()
	g.readers--
	g.broadcast()
	g.mu.Unlock()
}

func (g *Gate) unlock() {
	g.mu.Lock()
	g.writing = false
	g.broadcast()
	g.mu.Unlock()
}

// once makes a release func safe to call more than once.
func (g *Gate) once(f func()) func() {
	var o sync.Once
	return func() { o.Do(f) }
}
