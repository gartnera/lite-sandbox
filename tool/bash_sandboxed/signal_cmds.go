package bash_sandboxed

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jonathonwebb/getopt"
	"golang.org/x/sys/unix"
	"mvdan.cc/sh/v3/interp"

	"github.com/gartnera/lite-sandbox/internal/proctree"
	"github.com/gartnera/lite-sandbox/os_sandbox"
)

// The sandbox's kill (for process IDs), pkill, and killall run inside the
// lite-sandbox process and signal only the processes the sandbox started:
// those below this process in the process tree (internal/proctree), other
// than the OS sandbox workers' own processes. That holds with or without the
// OS sandbox, and does not depend on process groups, sessions, or cgroups,
// which a command can leave or does not have. A PID names a process as the
// sandbox's own commands see it: under the OS sandbox on Linux, as numbered
// in the shared worker's PID namespace (what ps, pgrep, and $$ in a script
// print there), and otherwise as the host numbers it.
//
// Run by any other name (under a wrapper such as xargs, or by path), these
// programs would be the host's, able to signal anything, so they are not
// wrappable (commandSpec.notWrappable) and only the bare names are allowed.

// processSignalCommands are run in-process by the sandbox (see above). The
// interpreter's kill builtin hands its process-ID operands over too (see
// killRunsHere).
var processSignalCommands = map[string]bool{
	"pkill":   true,
	"killall": true,
}

// hostCommands holds the commands execOnHost is running: PID -> start time
// (proctree.Start). An entry outlives the process by as long as the command's
// output takes to drain (cmd.WaitDelay), so the start time tells it from a
// process that took its PID since.
var hostCommands sync.Map // int -> uint64

// registerHostCommand records pid, a command execOnHost started and has not
// waited for (so not yet reaped), and returns the call that removes it.
func registerHostCommand(pid int) func() {
	start, err := proctree.StartTime(pid)
	if err != nil {
		return func() {} // not signalable: fails closed
	}
	hostCommands.Store(pid, start)
	return func() { hostCommands.Delete(pid) }
}

// killSentinel is the command name the CallHandler gives a kill builtin call
// whose operands include process IDs, so that the ExecHandler, which can still
// run the builtin for its job operands, runs it (runKill). It holds a NUL,
// which no shell word can, and a per-process random suffix besides.
var killSentinel = func() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "\x00kill-" + hex.EncodeToString(b)
}()

// errNotSandboxProcess is the refusal for a process outside the sandbox's.
var errNotSandboxProcess = errors.New("Operation not permitted (not a process started in the sandbox)")

// errSignalAll refuses kill 0 and kill -1, which signal the caller's process
// group and every process.
var errSignalAll = errors.New("Operation not permitted (kill 0 and kill -1 would reach processes outside the sandbox)")

// parseSignalSpec reads a signal as a number or a name, with or without SIG,
// in any case (TERM, sigterm, 15). 0 is the existence check.
func parseSignalSpec(spec string) (syscall.Signal, bool) {
	if n, err := strconv.Atoi(spec); err == nil {
		named := n > 0 && n < 65 && unix.SignalName(syscall.Signal(n)) != ""
		realtime := runtime.GOOS == "linux" && n >= 34 && n <= 64 // SIGRTMIN..SIGRTMAX
		if n == 0 || named || realtime {
			return syscall.Signal(n), true
		}
		return 0, false
	}
	name := strings.ToUpper(spec)
	if !strings.HasPrefix(name, "SIG") {
		name = "SIG" + name
	}
	if sig := unix.SignalNum(name); sig != 0 {
		return sig, true
	}
	return 0, false
}

// signalNameList is every signal's name without SIG, in signal order.
func signalNameList() []string {
	var out []string
	for n := 1; n < 65; n++ {
		if name := unix.SignalName(syscall.Signal(n)); name != "" {
			out = append(out, strings.TrimPrefix(name, "SIG"))
		}
	}
	return out
}

// errnoText is the strerror-style text of err ("No such process").
func errnoText(err error) string {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		msg := errno.Error()
		if msg != "" {
			return strings.ToUpper(msg[:1]) + msg[1:]
		}
	}
	return err.Error()
}

// procView is the process table as the sandbox's commands may act on it.
type procView struct {
	tree *proctree.Tree
	// allowed holds the host PIDs that may be signaled.
	allowed map[int]bool
	// pid and pgid map a host PID to the process's PID and process group
	// as the sandbox's commands see them (absent when not addressable).
	pid, pgid map[int]int
	// shared marks the processes in the shared worker, whose PIDs are read
	// first when one is in both views (see byPID).
	shared map[int]bool
	// nsView: the shared worker numbers its processes in a PID namespace of
	// its own (Linux), which hides every other process from its commands.
	nsView bool
}

// readProcView snapshots the processes below this one and decides which the
// sandbox's commands may signal: those the commands run on the host, and
// what the shared worker runs, with their descendants. Of the shared worker, that is its own chain (bwrap's two
// processes and the worker on Linux, the worker on macOS), so everything the
// worker runs, and anything reparented to the namespace's init, is in. Of
// any other worker (a scoped grant's, another session's), it is everything:
// those run commands with a credential the agent's own commands don't get.
func (s *Sandbox) readProcView() (*procView, error) {
	var t *proctree.Tree
	var workers []int
	err := os_sandbox.WithWorkerPIDs(func(pids []int) error {
		var err error
		workers = pids
		t, err = proctree.Read(os.Getpid())
		return err
	})
	if err != nil {
		return nil, err
	}
	shared := 0
	s.mu.RLock()
	if s.worker != nil {
		shared = s.worker.Pid()
	}
	s.mu.RUnlock()

	v := &procView{tree: t, allowed: map[int]bool{}, pid: map[int]int{}, pgid: map[int]int{}, shared: map[int]bool{}}
	// Under the OS sandbox on Linux the agent's commands see only the
	// worker's PID namespace, whether or not the worker is running yet.
	v.nsView = runtime.GOOS == "linux" && s.osSandboxEnabled()
	handled := map[int]bool{t.Root.PID: true}
	for _, w := range workers {
		sub := t.Subtree(w)
		for _, pid := range sub {
			handled[pid] = true
		}
		if w != shared || len(sub) == 0 {
			continue
		}
		spine, worker := workerSpine(t, w)
		if worker == nil {
			continue // fail closed: the worker's own process was not found
		}
		// The namespace level the worker's processes are numbered at, when
		// it is not this process's own (Linux: bwrap's PID namespace).
		level := len(worker.NSpid)
		inNS := level > len(t.Root.NSpid)
		noNSInfo := runtime.GOOS == "linux" && len(t.Root.NSpid) == 0
		for _, pid := range sub {
			p := t.Procs[pid]
			switch {
			case inNS:
				if len(p.NSpid) < level {
					continue
				}
				v.pid[pid] = p.NSpid[level-1]
				if len(p.NSpgid) >= level && p.NSpgid[level-1] > 0 {
					v.pgid[pid] = p.NSpgid[level-1]
				}
			case noNSInfo:
				// Without NSpid (Linux before 4.1) the numbers the
				// worker's commands see cannot be told: leave its
				// processes to pkill and killall alone.
			default:
				v.pid[pid] = pid
				v.pgid[pid] = p.PGID
			}
			v.shared[pid] = true
			if !spine[pid] {
				v.allowed[pid] = true
			}
		}
	}
	// Outside the workers, only what the sandbox's commands run on the host
	// (execOnHost) and their descendants: not lite-sandbox's own helpers
	// (git config, go env, an approved lite-sandbox config change).
	hostCommands.Range(func(k, start any) bool {
		root := t.Procs[k.(int)]
		if root == nil || root.Start != start.(uint64) {
			return true // gone, or another process has the PID now
		}
		for _, pid := range t.Subtree(root.PID) {
			if !handled[pid] {
				v.allowed[pid] = true
			}
		}
		return true
	})
	for pid, p := range t.Procs {
		// Under a PID namespace the rest are not there for the sandbox's
		// commands, so not found rather than refused (missing).
		if !handled[pid] && (!v.nsView || v.allowed[pid]) {
			v.pid[pid] = pid
			v.pgid[pid] = p.PGID
		}
	}
	return v, nil
}

// workerSpine finds, below the worker's top process w, the worker process
// itself (`lite-sandbox sandbox-worker`, at the least depth it appears) and
// returns it with the chain from w down to it. Commands the agent writes
// could name themselves sandbox-worker too, but only below it.
func workerSpine(t *proctree.Tree, w int) (map[int]bool, *proctree.Proc) {
	level := []int{w}
	for depth := 0; depth < 4 && len(level) > 0; depth++ {
		var found []int
		for _, pid := range level {
			if p := t.Procs[pid]; len(p.Args) >= 2 && p.Args[1] == "sandbox-worker" {
				found = append(found, pid)
			}
		}
		if len(found) > 0 {
			spine := map[int]bool{}
			for _, pid := range found {
				for q := pid; ; q = t.Procs[q].PPID {
					spine[q] = true
					if q == w || t.Procs[q] == nil {
						break
					}
				}
			}
			return spine, t.Procs[found[0]]
		}
		var next []int
		for _, pid := range level {
			next = append(next, t.Children[pid]...)
		}
		level = next
	}
	return nil, nil
}

// signalable returns the processes that may be signaled, by host PID, for
// pkill, killall, and a process group: not zombies, which have exited
// already (one just signaled stays one until its parent reaps it).
func (v *procView) signalable() []*proctree.Proc {
	out := make([]*proctree.Proc, 0, len(v.allowed))
	for pid := range v.allowed {
		if p := v.tree.Procs[pid]; p.State != 'Z' {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b *proctree.Proc) int { return a.PID - b.PID })
	return out
}

// shownPID is the PID the sandbox's commands know p by.
func (v *procView) shownPID(p *proctree.Proc) int {
	return v.shown(p.PID)
}

// shown is the PID the sandbox's commands know host PID pid by: its number
// in the shared worker's namespace, or pid itself.
func (v *procView) shown(pid int) int {
	if n, ok := v.pid[pid]; ok {
		return n
	}
	return pid
}

// byPID finds the process the sandbox's commands call n. One in the shared
// worker comes first: those are the PIDs its ps and pgrep print.
func (v *procView) byPID(n int) (*proctree.Proc, bool) {
	var hostMatch *proctree.Proc
	for host, shown := range v.pid {
		if shown != n {
			continue
		}
		if v.shared[host] {
			return v.tree.Procs[host], true
		}
		hostMatch = v.tree.Procs[host]
	}
	return hostMatch, hostMatch != nil
}

// group returns the signalable members of process group g, as the sandbox's
// commands number it (the shared worker's first, as in byPID).
func (v *procView) group(g int) []*proctree.Proc {
	var shared, host []*proctree.Proc
	for _, p := range v.signalable() {
		if pg, ok := v.pgid[p.PID]; ok && pg == g {
			if v.shared[p.PID] {
				shared = append(shared, p)
			} else {
				host = append(host, p)
			}
		}
	}
	if len(shared) > 0 {
		return shared
	}
	return host
}

// killOperand signals what one numeric kill operand names: a process (n > 0)
// or the members of a process group (n < -1).
func (v *procView) killOperand(n int, sig syscall.Signal) error {
	switch {
	case n == 0 || n == -1:
		return errSignalAll
	case n > 0:
		p, ok := v.byPID(n)
		if !ok {
			return v.missing(n)
		}
		if !v.allowed[p.PID] {
			return errNotSandboxProcess
		}
		return proctree.Signal(p, sig)
	default:
		members := v.group(-n)
		if len(members) == 0 {
			return v.missing(n)
		}
		var firstErr error
		ok := false
		for _, p := range members {
			if err := proctree.Signal(p, sig); err != nil {
				if firstErr == nil {
					firstErr = err
				}
			} else {
				ok = true
			}
		}
		if ok {
			return nil
		}
		return firstErr
	}
}

// missing is the error for a PID (or negated group ID) no signalable process
// has: one that exists elsewhere is not the sandbox's, otherwise there is no
// such process. Under a PID namespace, where the sandbox's commands cannot
// see other processes, it is always "no such process", so kill cannot tell
// them which host PIDs exist.
func (v *procView) missing(n int) error {
	if v.nsView || n != int(int32(n)) {
		return syscall.ESRCH // n != int32(n): kill(2) would read it truncated
	}
	if err := syscall.Kill(n, 0); err == nil || errors.Is(err, syscall.EPERM) {
		return errNotSandboxProcess
	}
	return syscall.ESRCH
}

// killArgs is a kill command line, read the way bash's builtin reads it.
type killArgs struct {
	sig syscall.Signal
	ops []string
}

// errKillDelegate marks a kill command line runKill leaves to the
// interpreter's builtin (kill -l, and lines it reports the error of).
var errKillDelegate = errors.New("left to the builtin")

// parseKillArgs reads kill's arguments (after the name) the way bash's
// builtin does: -s SIG and -n NUM (also attached, -sKILL and -n9), as often
// as given, the last winning; one -SIG; then operands, after an optional
// "--" (a later -NUM is a process group).
func parseKillArgs(args []string) (killArgs, error) {
	ka := killArgs{sig: syscall.SIGTERM}
	sawSignal := false
	setSig := func(spec string) error {
		sig, ok := parseSignalSpec(spec)
		if !ok {
			return fmt.Errorf("%s: invalid signal specification", spec)
		}
		ka.sig, sawSignal = sig, true
		return nil
	}
	i := 0
loop:
	for i < len(args) {
		w := args[i]
		var err error
		switch {
		case w == "-l" || w == "-L":
			return ka, errKillDelegate
		case w == "-s" || w == "-n":
			if i+1 >= len(args) {
				return ka, errKillDelegate
			}
			err, i = setSig(args[i+1]), i+2
		case len(w) > 2 && w[:2] == "-s" && isASCIILetter(w[2]),
			len(w) > 2 && w[:2] == "-n" && w[2] >= '0' && w[2] <= '9':
			err, i = setSig(w[2:]), i+1
		case w == "--":
			i++
			break loop
		case len(w) > 1 && w[0] == '-' && !sawSignal:
			err, i = setSig(w[1:]), i+1
		default:
			break loop
		}
		if err != nil {
			return ka, err
		}
	}
	ka.ops = args[i:]
	return ka, nil
}

func isASCIILetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// builtinJobSignals are the signals the interpreter's kill builtin can send
// a job (it cancels the job with any of them).
var builtinJobSignals = map[syscall.Signal]bool{0: true, 1: true, 2: true, 3: true, 6: true, 9: true, 14: true, 15: true}

// isJobOperand reports whether a kill operand names one of the
// interpreter's jobs: a job spec (%1, %+, %cmd) or what $! expanded to (g1;
// the interpreter's jobs are not processes, so it never reports a real PID).
func isJobOperand(op string) bool {
	if strings.HasPrefix(op, "%") {
		return true
	}
	rest, ok := strings.CutPrefix(op, "g")
	if !ok || rest == "" {
		return false
	}
	_, err := strconv.Atoi(rest)
	return err == nil
}

// pidOperand reads a kill operand that is a process ID (123) or a negated
// process group ID (-123), as bash does: digits, after an optional "-".
func pidOperand(op string) (int, bool) {
	digits := strings.TrimPrefix(op, "-")
	if digits == "" || strings.Trim(digits, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.Atoi(op)
	return n, err == nil
}

// killRunsHere reports whether a kill builtin call (args[0] is kill) is run
// by runKill: any with operands whose options parse, so that every kill
// reads its options as bash does and process IDs reach the sandbox. The rest
// is the builtin's (kill -l, and the usage and signal errors it reports).
func killRunsHere(args []string) bool {
	ka, err := parseKillArgs(args[1:])
	return err == nil && len(ka.ops) > 0
}

// runKill runs a kill with operands (args[0] is killSentinel): it signals
// the process IDs itself, and hands the job operands to the interpreter's
// builtin. As in bash, it succeeds if any operand was
// signaled.
func (s *Sandbox) runKill(ctx context.Context, args []string) error {
	hc := interp.HandlerCtx(ctx)
	ka, err := parseKillArgs(args[1:])
	if err != nil {
		fmt.Fprintf(hc.Stderr, "kill: %v\n", err)
		return interp.ExitStatus(1)
	}
	succeeded := false
	var jobs []string
	var view *procView
	for _, op := range ka.ops {
		if isJobOperand(op) {
			jobs = append(jobs, op)
			continue
		}
		n, ok := pidOperand(op)
		if !ok {
			fmt.Fprintf(hc.Stderr, "kill: %s: arguments must be process or job IDs\n", op)
			continue
		}
		if view == nil {
			var err error
			if view, err = s.readProcView(); err != nil {
				fmt.Fprintf(hc.Stderr, "kill: cannot read the process table: %v\n", err)
				return interp.ExitStatus(1)
			}
		}
		if err := view.killOperand(n, ka.sig); err != nil {
			fmt.Fprintf(hc.Stderr, "kill: (%d) - %s\n", n, errnoText(err))
		} else {
			succeeded = true
		}
	}
	switch {
	case len(jobs) == 0:
	case !builtinJobSignals[ka.sig]:
		for _, op := range jobs {
			fmt.Fprintf(hc.Stderr, "kill: %s: a shell job can only be sent HUP, INT, QUIT, ABRT, KILL, ALRM, or TERM\n", op)
		}
	default:
		// One job at a time: the builtin fails a call if any of its jobs
		// is not found, though it stops the others.
		for _, op := range jobs {
			if hc.Builtin(ctx, []string{"kill", "-n", strconv.Itoa(int(ka.sig)), op}) == nil {
				succeeded = true
			}
		}
	}
	if !succeeded {
		return interp.ExitStatus(1)
	}
	return nil
}

// extractSignalArg removes the first argument of the form -SIG (a signal
// name or number after one dash) from args and returns the signal, as pkill
// and killall read one anywhere on their command line. upperOnly takes only
// an upper-case name, as psmisc's killall does (its options are lower case,
// so -s is an option and -STOP a signal).
func extractSignalArg(args []string, upperOnly bool) ([]string, syscall.Signal, bool) {
	for i, a := range args {
		if a == "--" {
			break
		}
		if len(a) < 2 || a[0] != '-' || a[1] == '-' {
			continue
		}
		if upperOnly && !(a[1] >= 'A' && a[1] <= 'Z' || a[1] >= '0' && a[1] <= '9') {
			continue
		}
		if sig, ok := parseSignalSpec(a[1:]); ok {
			return append(slices.Clone(args[:i]), args[i+1:]...), sig, true
		}
	}
	return args, 0, false
}

// parseIDList reads a comma-separated list of numbers (pkill -P, -g, -s).
func parseIDList(s string) ([]int, error) {
	var out []int
	for _, f := range strings.Split(s, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(f))
		if err != nil || n < 0 {
			return nil, fmt.Errorf("invalid value %q", f)
		}
		out = append(out, n)
	}
	return out, nil
}

// parseUserList reads a comma-separated list of user names or IDs.
func parseUserList(s string) ([]int, error) {
	var out []int
	for _, f := range strings.Split(s, ",") {
		if n, err := strconv.Atoi(f); err == nil {
			out = append(out, n)
			continue
		}
		u, err := user.Lookup(f)
		if err != nil {
			return nil, fmt.Errorf("invalid user name: %s", f)
		}
		n, err := strconv.Atoi(u.Uid)
		if err != nil {
			return nil, fmt.Errorf("invalid user name: %s", f)
		}
		out = append(out, n)
	}
	return out, nil
}

// getoptError formats a getopt failure the way getopt prints one.
func getoptError(name string, res getopt.Result, err error) string {
	opt := res.Name
	if opt == "" && res.Char != 0 {
		opt = string(res.Char)
	}
	switch {
	case errors.Is(err, getopt.ErrUnknownOpt):
		return fmt.Sprintf("%s: invalid option -- '%s'", name, opt)
	case errors.Is(err, getopt.ErrMissingOptArg):
		return fmt.Sprintf("%s: option requires an argument -- '%s'", name, opt)
	default:
		return fmt.Sprintf("%s: %v", name, err)
	}
}

// pkillLong maps procps pkill's long options to their short forms.
var pkillLong = map[string]rune{
	"count": 'c', "echo": 'e', "full": 'f', "pgroup": 'g', "group": 'G',
	"help": 'h', "ignore-case": 'i', "logpidfile": 'L', "newest": 'n',
	"oldest": 'o', "older": 'O', "parent": 'P', "queue": 'q', "runstates": 'r',
	"session": 's', "terminal": 't', "euid": 'u', "uid": 'U', "version": 'V',
	"exact": 'x', "pidfile": 'F', "ignore-ancestors": 'A', "require-handler": 'H',
}

var pkillConfig = getopt.Config{
	Opts: getopt.OptStr("cefg:G:hiLnoO:P:q:r:s:t:u:U:VxF:AH"),
	LongOpts: getopt.LongOptStr("count,echo,full,pgroup:,group:,help,ignore-case,logpidfile," +
		"newest,oldest,older:,parent:,queue:,runstates:,session:,terminal:,euid:,uid:,version," +
		"exact,pidfile:,ignore-ancestors,require-handler,signal:,cgroup:,ns:,nslist:"),
	Func: getopt.FuncGetOptLong,
	Mode: getopt.ModeGNU,
}

// runPkill is pkill, procps-ng's command line, over the processes the
// sandbox started. The pattern is an extended regular expression matched
// against the process name (its full command line with -f), as in procps.
func runPkill(ctx context.Context, s *Sandbox, args []string, _ execEnv) (bool, error) {
	hc := interp.HandlerCtx(ctx)
	fail := func(code int, format string, a ...any) (bool, error) {
		fmt.Fprintf(hc.Stderr, format+"\n", a...)
		return true, interp.ExitStatus(code)
	}
	rest, sig, hasSig := extractSignalArg(args[1:], false)
	if !hasSig {
		sig = syscall.SIGTERM
	}
	st := getopt.NewState(append([]string{"pkill"}, rest...))
	var (
		count, echo, full, icase, newest, oldest, exact bool
		parents, pgroups, sessions, euids, uids         []int
		states                                          string
		criteria                                        bool
	)
	for {
		res, err := st.GetOpt(pkillConfig)
		if errors.Is(err, getopt.ErrDone) {
			break
		}
		if err != nil {
			return fail(2, "%s", getoptError("pkill", res, err))
		}
		c := res.Char
		if res.Name != "" {
			if res.Name == "signal" {
				sg, ok := parseSignalSpec(res.OptArg)
				if !ok {
					return fail(2, "pkill: Unknown signal \"%s\".", res.OptArg)
				}
				sig = sg
				continue
			}
			var ok bool
			if c, ok = pkillLong[res.Name]; !ok {
				return fail(2, "pkill: option --%s is not supported in the sandbox", res.Name)
			}
		}
		var perr error
		switch c {
		case 'c':
			count = true
		case 'e':
			echo = true
		case 'f':
			full = true
		case 'i':
			icase = true
		case 'n':
			newest = true
		case 'o':
			oldest = true
		case 'x':
			exact = true
		case 'A':
			// The sandbox's processes are never pkill's ancestors.
		case 'P':
			parents, perr = parseIDList(res.OptArg)
			criteria = true
		case 'g':
			pgroups, perr = parseIDList(res.OptArg)
			criteria = true
		case 's':
			sessions, perr = parseIDList(res.OptArg)
			criteria = true
		case 'u':
			euids, perr = parseUserList(res.OptArg)
			criteria = true
		case 'U':
			uids, perr = parseUserList(res.OptArg)
			criteria = true
		case 'r':
			states = res.OptArg
			criteria = true
		default:
			return fail(2, "pkill: option -%c is not supported in the sandbox", c)
		}
		if perr != nil {
			return fail(2, "pkill: %v", perr)
		}
		if slices.Contains(pgroups, 0) || slices.Contains(sessions, 0) {
			return fail(2, "pkill: 0 (pkill's own group or session) is not supported in the sandbox")
		}
	}
	patterns := st.Params()
	if len(patterns) > 1 {
		return fail(2, "pkill: only one pattern can be provided")
	}
	if len(patterns) == 0 && !criteria {
		return fail(2, "pkill: no matching criteria specified")
	}
	if newest && oldest {
		return fail(2, "pkill: -n and -o are mutually exclusive")
	}
	var re *regexp.Regexp
	if len(patterns) == 1 {
		expr := patterns[0]
		if exact {
			expr = "^(?:" + expr + ")$"
		}
		if icase {
			expr = "(?i)" + expr
		}
		var err error
		if re, err = regexp.Compile(expr); err != nil {
			return fail(2, "pkill: invalid regular expression: %v", err)
		}
	}

	view, err := s.readProcView()
	if err != nil {
		return fail(3, "pkill: cannot read the process table: %v", err)
	}
	var matched []*proctree.Proc
	for _, p := range view.signalable() {
		name := p.Comm
		if full && len(p.Args) > 0 {
			name = strings.Join(p.Args, " ")
		}
		if re != nil && !re.MatchString(name) {
			continue
		}
		if len(parents) > 0 && !slices.Contains(parents, view.shown(p.PPID)) {
			continue
		}
		if len(pgroups) > 0 && !slices.Contains(pgroups, view.pgid[p.PID]) {
			continue
		}
		if len(sessions) > 0 && !slices.Contains(sessions, view.shown(p.SID)) {
			continue
		}
		if len(euids) > 0 && !slices.Contains(euids, p.EUID) {
			continue
		}
		if len(uids) > 0 && !slices.Contains(uids, p.UID) {
			continue
		}
		if states != "" && (p.State == 0 || !strings.ContainsRune(states, rune(p.State))) {
			continue
		}
		matched = append(matched, p)
	}
	if (newest || oldest) && len(matched) > 1 {
		pick := matched[0]
		for _, p := range matched[1:] {
			if newest && p.Start > pick.Start || oldest && p.Start < pick.Start {
				pick = p
			}
		}
		matched = []*proctree.Proc{pick}
	}
	signaled := 0
	for _, p := range matched {
		if err := proctree.Signal(p, sig); err != nil {
			fmt.Fprintf(hc.Stderr, "pkill: killing pid %d failed: %s\n", view.shownPID(p), errnoText(err))
			continue
		}
		signaled++
		if echo {
			fmt.Fprintf(hc.Stdout, "%s killed (pid %d)\n", p.Comm, view.shownPID(p))
		}
	}
	if count {
		fmt.Fprintf(hc.Stdout, "%d\n", len(matched))
	}
	if signaled == 0 {
		return true, interp.ExitStatus(1)
	}
	return true, nil
}

// killallLong maps psmisc killall's long options to their short forms.
var killallLong = map[string]rune{
	"exact": 'e', "ignore-case": 'I', "process-group": 'g', "younger-than": 'y',
	"older-than": 'o', "interactive": 'i', "list": 'l', "quiet": 'q', "regexp": 'r',
	"signal": 's', "user": 'u', "verbose": 'v', "version": 'V', "wait": 'w', "ns": 'n',
	"context": 'Z',
}

// killallConfig is psmisc killall's command line on Linux; macOS's BSD
// killall reads -s as "show what would be signaled" and -m as a regular
// expression, and has no long options.
func killallConfig() getopt.Config {
	if runtime.GOOS == "darwin" {
		return getopt.Config{Opts: getopt.OptStr("dvsmlIu:t:c:qez"), Func: getopt.FuncGetOpt, Mode: getopt.ModePOSIX}
	}
	return getopt.Config{
		Opts: getopt.OptStr("eIgy:o:ilqrs:u:vwn:VZ:"),
		LongOpts: getopt.LongOptStr("exact,ignore-case,process-group,younger-than:,older-than:," +
			"interactive,list,quiet,regexp,signal:,user:,verbose,version,wait,ns:,context:"),
		Func: getopt.FuncGetOptLong,
		Mode: getopt.ModeGNU,
	}
}

// commLen is the length the kernel truncates a process name to.
func commLen() int {
	if runtime.GOOS == "darwin" {
		return 16
	}
	return 15
}

// runKillall is killall over the processes the sandbox started: psmisc's
// command line on Linux, the BSD one on macOS. A name matches a process's
// name (or, for a name longer than the kernel keeps, the base name of its
// argv[0]); a name with a slash matches the executable's path.
func runKillall(ctx context.Context, s *Sandbox, args []string, _ execEnv) (bool, error) {
	hc := interp.HandlerCtx(ctx)
	fail := func(code int, format string, a ...any) (bool, error) {
		fmt.Fprintf(hc.Stderr, format+"\n", a...)
		return true, interp.ExitStatus(code)
	}
	darwin := runtime.GOOS == "darwin"
	rest, sig, hasSig := extractSignalArg(args[1:], !darwin)
	if !hasSig {
		sig = syscall.SIGTERM
	}
	st := getopt.NewState(append([]string{"killall"}, rest...))
	var (
		exact, icase, quiet, useRegexp, verbose, wait, dryRun bool
		uids                                                  []int
	)
	cfg := killallConfig()
	for {
		res, err := st.GetOpt(cfg)
		if errors.Is(err, getopt.ErrDone) {
			break
		}
		if err != nil {
			return fail(1, "%s", getoptError("killall", res, err))
		}
		c := res.Char
		if res.Name != "" {
			c = killallLong[res.Name]
		}
		switch {
		case c == 'e' && !darwin:
			exact = true
		case c == 'I' && !darwin:
			icase = true
		case c == 'q':
			quiet = true
		case c == 'r' && !darwin, c == 'm' && darwin:
			useRegexp = true
		case c == 'v':
			verbose = true
		case c == 'w' && !darwin:
			wait = true
		case c == 's' && darwin:
			dryRun = true
		case c == 's':
			sg, ok := parseSignalSpec(res.OptArg)
			if !ok {
				return fail(1, "killall: %s: unknown signal; killall -l lists signals.", res.OptArg)
			}
			sig = sg
		case c == 'l':
			fmt.Fprintln(hc.Stdout, strings.Join(signalNameList(), " "))
			return true, nil
		case c == 'u':
			var err error
			if uids, err = parseUserList(res.OptArg); err != nil {
				return fail(1, "killall: %v", err)
			}
		default:
			return fail(1, "killall: option -%c is not supported in the sandbox", c)
		}
	}
	names := st.Params()
	if len(names) == 0 && len(uids) == 0 {
		return fail(1, "killall: no process name specified")
	}
	var res []*regexp.Regexp
	if useRegexp {
		for _, n := range names {
			expr := n
			if icase {
				expr = "(?i)" + expr
			}
			re, err := regexp.Compile(expr)
			if err != nil {
				return fail(1, "killall: Bad regular expression: %s", n)
			}
			res = append(res, re)
		}
	}

	view, err := s.readProcView()
	if err != nil {
		return fail(1, "killall: cannot read the process table: %v", err)
	}
	found := make([]bool, len(names))
	var killed []*proctree.Proc
	anyKilled := false
	for _, p := range view.signalable() {
		if len(uids) > 0 && !slices.Contains(uids, p.EUID) {
			continue
		}
		hit := len(names) == 0
		var which []int
		for i, n := range names {
			var ok bool
			if useRegexp {
				ok = res[i].MatchString(p.Comm)
			} else {
				ok = killallNameMatches(p, n, exact, icase)
			}
			if ok {
				which = append(which, i)
				hit = true
			}
		}
		if !hit {
			continue
		}
		pid := view.shownPID(p)
		// BSD killall prints the kill it is about to do for -v as for -s.
		if dryRun || verbose && darwin {
			fmt.Fprintf(hc.Stdout, "kill -%s %d\n", strings.TrimPrefix(unix.SignalName(sig), "SIG"), pid)
		}
		if dryRun {
			for _, i := range which {
				found[i] = true
			}
			anyKilled = true
			continue
		}
		if err := proctree.Signal(p, sig); err != nil {
			if !quiet {
				fmt.Fprintf(hc.Stderr, "%s(%d): %s\n", p.Comm, pid, errnoText(err))
			}
			continue
		}
		for _, i := range which {
			found[i] = true
		}
		anyKilled = true
		killed = append(killed, p)
		if verbose && !darwin {
			fmt.Fprintf(hc.Stderr, "Killed %s(%d) with signal %d\n", p.Comm, pid, int(sig))
		}
	}
	status := 0
	for i, n := range names {
		if !found[i] {
			status = 1
			if !quiet {
				fmt.Fprintf(hc.Stderr, "%s: no process found\n", n)
			}
		}
	}
	if len(names) == 0 && !anyKilled {
		status = 1
	}
	if wait && len(killed) > 0 {
		if err := waitForExit(ctx, killed); err != nil {
			return true, err
		}
	}
	if status != 0 {
		return true, interp.ExitStatus(status)
	}
	return true, nil
}

// killallNameMatches reports whether killall NAME (not a regular expression)
// names p: its process name, or for a name longer than the kernel keeps of
// one, a process name it starts with and (with exact) an argv[0] whose base
// name is the name; a name with a slash is the path of p's executable.
func killallNameMatches(p *proctree.Proc, name string, exact, icase bool) bool {
	eq := func(a, b string) bool {
		if icase {
			return strings.EqualFold(a, b)
		}
		return a == b
	}
	if strings.Contains(name, "/") {
		exe := proctree.ExePath(p.PID)
		return exe != "" && filepath.Clean(exe) == filepath.Clean(name)
	}
	if eq(p.Comm, name) {
		return true
	}
	if len(name) > len(p.Comm) && len(p.Comm) >= commLen() && eq(p.Comm, name[:len(p.Comm)]) {
		argv0 := ""
		if len(p.Args) > 0 {
			argv0 = filepath.Base(p.Args[0])
		}
		if argv0 != "" {
			return eq(argv0, name)
		}
		return !exact
	}
	return false
}

// waitForExit waits until every process in procs has exited (killall -w),
// or ctx ends.
func waitForExit(ctx context.Context, procs []*proctree.Proc) error {
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		procs = slices.DeleteFunc(procs, func(p *proctree.Proc) bool { return !proctree.Alive(p) })
		if len(procs) == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}
