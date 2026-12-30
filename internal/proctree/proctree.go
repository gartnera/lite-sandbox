// Package proctree reads the subtree of the process table below one process
// and signals its members, so the sandbox can let a command stop processes it
// started (a dev server, a test runner) without letting it reach any other
// process on the machine.
//
// Membership is decided by parentage alone: a process belongs to the tree of
// root if following its parent links reaches root. It does not rely on
// process groups or sessions, which any process can leave (setsid, setpgid),
// or on cgroups, which need privileges or a cooperating init. A process that
// is reparented away from root, because its parent exited and the kernel
// handed it to init (a daemon's double fork), leaves the tree; inside a
// Linux PID namespace (the OS sandbox) it is handed to the namespace's init,
// which is itself in the tree, so it stays.
//
// Every signal is sent to the process that was read, not to whatever holds
// its PID by then: the process's start time is read again right before the
// signal and must be unchanged, and on Linux the signal goes through a pidfd
// opened before that check, which cannot follow a recycled PID.
package proctree

import (
	"errors"
	"slices"
	"syscall"
)

// Proc is one process of a Tree.
type Proc struct {
	// PID, PPID, PGID, and SID are as seen from the reading process's own
	// PID namespace.
	PID, PPID, PGID, SID int
	// Start is the process's start time in a platform unit; with PID it
	// identifies the process (a recycled PID has a later start).
	Start uint64
	// Comm is the kernel's short process name (at most 15 bytes on Linux,
	// 16 on macOS).
	Comm string
	// Args is the command line, nil when it could not be read.
	Args []string
	// UID and EUID are the real and effective user IDs.
	UID, EUID int
	// State is the Linux run state (R, S, D, Z, T, ...), or 0.
	State byte
	// NSpid and NSpgid list the process's PID and process group ID in each
	// PID namespace it is in, from the reading process's namespace inward
	// (Linux; nil elsewhere, or on kernels without them). An entry of 0 in
	// NSpgid means the group's leader is outside that namespace.
	NSpid, NSpgid []int
}

// Tree is a snapshot of the processes below one root.
type Tree struct {
	// Root is the root process itself.
	Root *Proc
	// Procs holds every process of the tree by PID, Root included.
	Procs map[int]*Proc
	// Children holds each process's children, by PID, in ascending order.
	Children map[int][]int
}

// ErrUnsupported is returned where the platform has no process table reader.
var ErrUnsupported = errors.New("proctree: unsupported platform")

// Read snapshots the subtree of root: root and every process whose parent
// chain reaches it.
func Read(root int) (*Tree, error) {
	all, err := readAll()
	if err != nil {
		return nil, err
	}
	t, err := build(all, root)
	if err != nil {
		return nil, err
	}
	for _, p := range t.Procs {
		loadDetails(p)
	}
	return t, nil
}

// build makes the tree of root from a process table.
func build(all []*Proc, root int) (*Tree, error) {
	byPID := make(map[int]*Proc, len(all))
	children := make(map[int][]int)
	for _, p := range all {
		byPID[p.PID] = p
		if p.PID != p.PPID {
			children[p.PPID] = append(children[p.PPID], p.PID)
		}
	}
	r, ok := byPID[root]
	if !ok {
		return nil, syscall.ESRCH
	}
	t := &Tree{Root: r, Procs: map[int]*Proc{root: r}, Children: map[int][]int{}}
	queue := []int{root}
	for len(queue) > 0 {
		pid := queue[0]
		queue = queue[1:]
		kids := children[pid]
		slices.Sort(kids)
		for _, c := range kids {
			if _, seen := t.Procs[c]; seen {
				continue
			}
			// The table is read one process at a time, so a parent that
			// exited during the read may have had its PID taken by a
			// process of this tree: a child never starts before its real
			// parent, so one that seems to is not this tree's.
			if byPID[c].Start < byPID[pid].Start {
				continue
			}
			t.Procs[c] = byPID[c]
			t.Children[pid] = append(t.Children[pid], c)
			queue = append(queue, c)
		}
	}
	return t, nil
}

// Subtree returns pid and every process below it in t, in breadth-first
// order. It is empty when pid is not in t.
func (t *Tree) Subtree(pid int) []int {
	if _, ok := t.Procs[pid]; !ok {
		return nil
	}
	out := []int{pid}
	for i := 0; i < len(out); i++ {
		out = append(out, t.Children[out[i]]...)
	}
	return out
}

// Signal sends sig to p if p is still the process that was read: one that
// has exited, even if another process now holds its PID, is reported as
// ESRCH. Signal 0 checks that p exists and may be signaled.
func Signal(p *Proc, sig syscall.Signal) error {
	return signal(p, sig)
}

// sameProcess reports whether PID p.PID still names the process read as p.
func sameProcess(p *Proc) bool {
	now, err := current(p.PID)
	return err == nil && now.Start == p.Start
}

// StartTime returns the start time of process pid, in the units of
// Proc.Start, to tell it later from a process that reuses its PID.
func StartTime(pid int) (uint64, error) {
	p, err := current(pid)
	if err != nil {
		return 0, err
	}
	return p.Start, nil
}

// Alive reports whether p is still running: its PID still names it, and it
// has not exited to a zombie waiting for its parent to reap it.
func Alive(p *Proc) bool {
	now, err := current(p.PID)
	return err == nil && now.Start == p.Start && now.State != 'Z'
}
