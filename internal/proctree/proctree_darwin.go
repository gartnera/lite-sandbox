//go:build darwin

package proctree

import (
	"bytes"
	"encoding/binary"
	"syscall"

	"golang.org/x/sys/unix"
)

// szomb is a zombie's p_stat (sys/proc.h).
const szomb = 5

// readAll reads the kernel's process table in one sysctl.
func readAll() ([]*Proc, error) {
	kps, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil, err
	}
	out := make([]*Proc, 0, len(kps))
	for i := range kps {
		if p := fromKinfo(&kps[i]); p.PID > 0 {
			out = append(out, p)
		}
	}
	return out, nil
}

func fromKinfo(kp *unix.KinfoProc) *Proc {
	comm := kp.Proc.P_comm[:]
	if i := bytes.IndexByte(comm, 0); i >= 0 {
		comm = comm[:i]
	}
	p := &Proc{
		PID:   int(kp.Proc.P_pid),
		PPID:  int(kp.Eproc.Ppid),
		PGID:  int(kp.Eproc.Pgid),
		Comm:  string(comm),
		UID:   int(kp.Eproc.Pcred.P_ruid),
		EUID:  int(kp.Eproc.Ucred.Uid),
		Start: uint64(kp.Proc.P_starttime.Sec)*1_000_000 + uint64(kp.Proc.P_starttime.Usec),
	}
	if kp.Proc.P_stat == szomb {
		p.State = 'Z'
	}
	return p
}

// loadDetails reads the session ID and the command line (kern.procargs2: argc, the executable
// path, padding, then argc NUL-terminated arguments).
func loadDetails(p *Proc) {
	if sid, err := unix.Getsid(p.PID); err == nil {
		p.SID = sid
	}
	buf, err := unix.SysctlRaw("kern.procargs2", p.PID)
	if err != nil || len(buf) < 4 {
		return
	}
	argc := int(binary.LittleEndian.Uint32(buf))
	rest := buf[4:]
	// Skip the executable path and the NULs after it.
	i := bytes.IndexByte(rest, 0)
	if i < 0 {
		return
	}
	rest = rest[i:]
	for len(rest) > 0 && rest[0] == 0 {
		rest = rest[1:]
	}
	args := make([]string, 0, argc)
	for len(args) < argc && len(rest) > 0 {
		j := bytes.IndexByte(rest, 0)
		if j < 0 {
			args = append(args, string(rest))
			break
		}
		args = append(args, string(rest[:j]))
		rest = rest[j+1:]
	}
	p.Args = args
}

// current reads PID's basic fields (no details) as they are now.
func current(pid int) (*Proc, error) {
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return nil, err
	}
	if kp.Proc.P_pid != int32(pid) {
		return nil, syscall.ESRCH
	}
	return fromKinfo(kp), nil
}

// signal checks that p.PID still names the process read (by start time) and
// signals it. macOS has no pidfd, so a PID recycled in the moment between
// the check and the kill could still be hit; PIDs are handed out in
// increasing order, so that takes a wrap of the whole PID space in between.
func signal(p *Proc, sig syscall.Signal) error {
	if !sameProcess(p) {
		return syscall.ESRCH
	}
	return syscall.Kill(p.PID, sig)
}

// ExePath returns the path of the executable pid runs, or "".
func ExePath(pid int) string {
	buf, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil || len(buf) < 4 {
		return ""
	}
	rest := buf[4:]
	if i := bytes.IndexByte(rest, 0); i >= 0 {
		return string(rest[:i])
	}
	return ""
}
