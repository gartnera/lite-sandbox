package proctree

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// TestReadSubtreeAndSignal: a child this process started is in its tree,
// with its command line, and is signaled; a stale snapshot of it (another
// start time, as when its PID is recycled) is never signaled.
func TestReadSubtreeAndSignal(t *testing.T) {
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Skip("cannot start sleep:", err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	t.Cleanup(func() { _ = cmd.Process.Kill(); <-done })

	tree, err := Read(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	p, ok := tree.Procs[cmd.Process.Pid]
	if !ok {
		t.Fatalf("child %d not in this process's tree", cmd.Process.Pid)
	}
	if p.PPID != os.Getpid() || len(p.Args) < 2 || p.Args[1] != "30" {
		t.Errorf("child read as %+v", p)
	}
	if sub := tree.Subtree(os.Getpid()); len(sub) < 2 || sub[0] != os.Getpid() {
		t.Errorf("Subtree(self) = %v", sub)
	}
	if !Alive(p) {
		t.Error("child should be alive")
	}

	stale := *p
	stale.Start++
	if err := Signal(&stale, syscall.SIGKILL); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("stale snapshot: Signal = %v, want ESRCH", err)
	}
	if Alive(&stale) {
		t.Error("stale snapshot reported alive")
	}

	if err := Signal(p, syscall.SIGTERM); err != nil {
		t.Fatalf("Signal: %v", err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("child did not exit after SIGTERM")
	}
	if Alive(p) {
		t.Error("reaped child reported alive")
	}
}

func TestReadMissingRoot(t *testing.T) {
	if _, err := Read(1 << 30); !errors.Is(err, syscall.ESRCH) {
		t.Errorf("Read(missing) = %v, want ESRCH", err)
	}
}
