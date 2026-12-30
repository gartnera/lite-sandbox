//go:build linux

package proctree

import (
	"bytes"
	"errors"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// procRoot is where the process table is read from.
const procRoot = "/proc"

// readAll reads every process's stat line. A process that exits while the
// table is read is skipped.
func readAll() ([]*Proc, error) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, err
	}
	out := make([]*Proc, 0, len(entries))
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		if p, err := readStat(pid); err == nil {
			out = append(out, p)
		}
	}
	return out, nil
}

// readStat parses /proc/PID/stat (see proc_pid_stat(5)).
func readStat(pid int) (*Proc, error) {
	data, err := os.ReadFile(procRoot + "/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return nil, err
	}
	// comm is in parentheses and may itself hold spaces and parentheses, so
	// it ends at the last ")".
	open := bytes.IndexByte(data, '(')
	closing := bytes.LastIndexByte(data, ')')
	if open < 0 || closing < open {
		return nil, errors.New("proctree: malformed stat")
	}
	fields := strings.Fields(string(data[closing+1:]))
	// fields[0] is field 3 (state); starttime is field 22.
	if len(fields) < 20 {
		return nil, errors.New("proctree: short stat")
	}
	p := &Proc{PID: pid, Comm: string(data[open+1 : closing])}
	if len(fields[0]) > 0 {
		p.State = fields[0][0]
	}
	p.PPID, _ = strconv.Atoi(fields[1])
	p.PGID, _ = strconv.Atoi(fields[2])
	p.SID, _ = strconv.Atoi(fields[3])
	p.Start, _ = strconv.ParseUint(fields[19], 10, 64)
	return p, nil
}

// loadDetails fills in what only /proc/PID/status and cmdline hold. A field
// that cannot be read is left empty.
func loadDetails(p *Proc) {
	dir := procRoot + "/" + strconv.Itoa(p.PID)
	if data, err := os.ReadFile(dir + "/status"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			key, val, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			switch key {
			case "Uid":
				if ids := atois(val); len(ids) >= 2 {
					p.UID, p.EUID = ids[0], ids[1]
				}
			case "NSpid":
				p.NSpid = atois(val)
			case "NSpgid":
				p.NSpgid = atois(val)
			}
		}
	}
	if data, err := os.ReadFile(dir + "/cmdline"); err == nil && len(data) > 0 {
		p.Args = strings.Split(strings.TrimRight(string(data), "\x00"), "\x00")
	}
}

func atois(s string) []int {
	var out []int
	for _, f := range strings.Fields(s) {
		n, err := strconv.Atoi(f)
		if err != nil {
			return nil
		}
		out = append(out, n)
	}
	return out
}

// current reads PID's basic fields (no details) as they are now.
func current(pid int) (*Proc, error) { return readStat(pid) }

// signal opens a pidfd for p.PID first, then checks that the process behind
// it is the one read (by start time): from then on the pidfd names that
// process alone, so the signal cannot land on a successor that took the PID.
// Kernels without pidfd_open (before 5.3) get a plain kill after the same
// check, which leaves only the moment between the two.
func signal(p *Proc, sig syscall.Signal) error {
	fd, err := unix.PidfdOpen(p.PID, 0)
	if err != nil {
		if errors.Is(err, unix.ESRCH) {
			return syscall.ESRCH
		}
		if !sameProcess(p) {
			return syscall.ESRCH
		}
		return syscall.Kill(p.PID, sig)
	}
	defer unix.Close(fd)
	if !sameProcess(p) {
		return syscall.ESRCH
	}
	return unix.PidfdSendSignal(fd, sig, nil, 0)
}

// ExePath returns the path of the executable pid runs, or "".
func ExePath(pid int) string {
	path, err := os.Readlink(procRoot + "/" + strconv.Itoa(pid) + "/exe")
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(path, " (deleted)")
}
