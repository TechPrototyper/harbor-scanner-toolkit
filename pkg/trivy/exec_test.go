package trivy

import (
	"context"
	"errors"
	"os/exec"
	"testing"
	"time"
)

// A deadline has to hold for the process, not only for the caller: the
// refresher and the scans rely on it to never wait on a hung engine. The
// shell starts a child that keeps the output pipes open and outlives it;
// Run must still return shortly after the deadline plus the kill grace.
func TestOSExecerEnforcesTheDeadlineOnTheProcess(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = OSExecer{KillGrace: 300 * time.Millisecond}.Run(ctx, sh, []string{"-c", "sleep 30 & sleep 30"}, nil)
	if err == nil {
		t.Fatal("a killed process must be an error")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("Run returned after %v: the deadline was not enforced on the process and its pipes", elapsed)
	}
	if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatalf("test setup: ctx.Err() = %v", ctx.Err())
	}
}
