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

	// Start returns once exec closes its close-on-exec pipe, a moment before
	// the kernel maps the new command line, so an early read can find it empty.
	var tree *Tree
	var p *Proc
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		var err error
		if tree, err = Read(os.Getpid()); err != nil {
			t.Fatal(err)
		}
		var ok bool
		if p, ok = tree.Procs[cmd.Process.Pid]; !ok {
			t.Fatalf("child %d not in this process's tree", cmd.Process.Pid)
		}
		if len(p.Args) > 0 || time.Now().After(deadline) {
			break
		}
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

// TestBuildSkipsRecycledParent: a process that started before its supposed
// parent was the child of an earlier holder of that PID, which exited while
// the table was read, so it is not in the tree.
func TestBuildSkipsRecycledParent(t *testing.T) {
	all := []*Proc{
		{PID: 10, PPID: 1, Start: 100},
		{PID: 11, PPID: 10, Start: 150}, // a real child
		{PID: 20, PPID: 10, Start: 50},  // the child of a former PID 10
		{PID: 21, PPID: 20, Start: 160}, // below it, not in the tree either
		{PID: 12, PPID: 11, Start: 150}, // same start as its parent: kept
	}
	tree, err := build(all, 10)
	if err != nil {
		t.Fatal(err)
	}
	got := tree.Subtree(10)
	if len(got) != 3 || got[0] != 10 || got[1] != 11 || got[2] != 12 {
		t.Errorf("Subtree(10) = %v, want [10 11 12]", got)
	}
}
