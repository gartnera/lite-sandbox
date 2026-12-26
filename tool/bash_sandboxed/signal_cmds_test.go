package bash_sandboxed

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gartnera/lite-sandbox/config"
	"github.com/gartnera/lite-sandbox/internal/proctree"
)

func TestParseKillArgs(t *testing.T) {
	tests := []struct {
		args    []string
		sig     syscall.Signal
		ops     []string
		wantErr bool
	}{
		{[]string{"123"}, syscall.SIGTERM, []string{"123"}, false},
		{[]string{"-9", "123"}, syscall.SIGKILL, []string{"123"}, false},
		{[]string{"-KILL", "123"}, syscall.SIGKILL, []string{"123"}, false},
		{[]string{"-SIGUSR1", "123"}, syscall.SIGUSR1, []string{"123"}, false},
		{[]string{"-hup", "123"}, syscall.SIGHUP, []string{"123"}, false},
		{[]string{"-s", "INT", "123"}, syscall.SIGINT, []string{"123"}, false},
		{[]string{"-n", "0", "123"}, 0, []string{"123"}, false},
		{[]string{"--", "-123"}, syscall.SIGTERM, []string{"-123"}, false},
		{[]string{"-9", "--", "-123"}, syscall.SIGKILL, []string{"-123"}, false},
		{[]string{"-9", "-123"}, syscall.SIGKILL, []string{"-123"}, false},
		{[]string{"-s", "9", "-s", "15", "123"}, syscall.SIGTERM, []string{"123"}, false},
		{[]string{"-sKILL", "123"}, syscall.SIGKILL, []string{"123"}, false},
		{[]string{"-n9", "123"}, syscall.SIGKILL, []string{"123"}, false},
		{[]string{"-USR1", "-TERM", "123"}, syscall.SIGUSR1, []string{"-TERM", "123"}, false},
		{[]string{"-NOPE", "123"}, 0, nil, true},
		{[]string{"-l"}, 0, nil, true},
	}
	for _, tc := range tests {
		ka, err := parseKillArgs(tc.args)
		if (err != nil) != tc.wantErr {
			t.Errorf("parseKillArgs(%q) err = %v, wantErr %v", tc.args, err, tc.wantErr)
			continue
		}
		if err != nil {
			continue
		}
		if ka.sig != tc.sig || strings.Join(ka.ops, " ") != strings.Join(tc.ops, " ") {
			t.Errorf("parseKillArgs(%q) = (%v, %q), want (%v, %q)", tc.args, ka.sig, ka.ops, tc.sig, tc.ops)
		}
	}
}

func TestKillRunsHere(t *testing.T) {
	for cmd, want := range map[string]bool{
		"kill 123":       true,
		"kill -9 123":    true,
		"kill -- -123":   true,
		"kill %1":        true,
		"kill -sKILL %1": true,
		"kill -9 -- %1":  true,
		"kill %1 123":    true,
		"kill":           false,
		"kill -9":        false,
		"kill -l":        false,
		"kill -l 15":     false,
		"kill -BOGUS 12": false,
	} {
		if got := killRunsHere(strings.Fields(cmd)); got != want {
			t.Errorf("killRunsHere(%q) = %v, want %v", cmd, got, want)
		}
	}
}

func TestPIDOperand(t *testing.T) {
	for op, want := range map[string]bool{"123": true, "-123": true, "+5": false, "": false, "-": false, "1e3": false, "%1": false} {
		if _, got := pidOperand(op); got != want {
			t.Errorf("pidOperand(%q) = %v, want %v", op, got, want)
		}
	}
}

func TestExtractSignalArg(t *testing.T) {
	tests := []struct {
		args      []string
		upperOnly bool
		rest      string
		sig       syscall.Signal
		ok        bool
	}{
		{[]string{"-9", "srv"}, false, "srv", syscall.SIGKILL, true},
		{[]string{"-f", "-HUP", "srv"}, false, "-f srv", syscall.SIGHUP, true},
		{[]string{"-f", "srv"}, false, "-f srv", 0, false},
		{[]string{"--", "-9"}, false, "-- -9", 0, false},
		{[]string{"-kill", "srv"}, true, "-kill srv", 0, false},
		{[]string{"-KILL", "srv"}, true, "srv", syscall.SIGKILL, true},
		{[]string{"-s", "KILL", "srv"}, true, "-s KILL srv", 0, false},
	}
	for _, tc := range tests {
		rest, sig, ok := extractSignalArg(tc.args, tc.upperOnly)
		if strings.Join(rest, " ") != tc.rest || sig != tc.sig || ok != tc.ok {
			t.Errorf("extractSignalArg(%q, %v) = (%q, %v, %v), want (%q, %v, %v)", tc.args, tc.upperOnly, rest, sig, ok, tc.rest, tc.sig, tc.ok)
		}
	}
}

// signalTestSandbox returns a sandbox that may run programs from the working
// directory, and a working directory holding a sleeping program named name, so a
// test can tell its own process from every other sleep (pkill and killall
// would otherwise match those of tests running in parallel).
func signalTestSandbox(t *testing.T, name string, osSandbox bool) (*Sandbox, string) {
	t.Helper()
	// The test binary itself, which sleeps under this name (TestMain): a
	// copy of sleep can't be renamed where it is a multi-call coreutils
	// binary, which picks the program it runs from its own name.
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{LocalBinaryExecution: &config.LocalBinaryExecutionConfig{Enabled: boolPtr(true)}}
	if osSandbox {
		cfg.OSSandbox = boolPtr(true)
	}
	s := NewSandbox()
	s.updateConfig(cfg, dir)
	t.Cleanup(func() { s.Close() })
	return s, dir
}

func runIn(t *testing.T, s *Sandbox, dir, command string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return s.Execute(ctx, command, dir, []string{dir}, []string{dir})
}

// TestKill_SandboxProcess: kill PID signals a process the sandbox started,
// by the PID pgrep prints, and leaves the job's own kill %N working beside it.
func TestKill_SandboxProcess(t *testing.T) {
	s, dir := signalTestSandbox(t, "lsbx-kill-a", false)
	out, err := runIn(t, s, dir, `./lsbx-kill-a 30 & sleep 0.2
pid=$(pgrep -x lsbx-kill-a)
kill "$pid"; echo "kill=$?"
wait %1; echo "wait=$?"
pgrep -x lsbx-kill-a || echo gone`)
	if err != nil {
		t.Fatalf("err=%v out=%q", err, out)
	}
	for _, want := range []string{"kill=0", "wait=143", "gone"} {
		if !strings.Contains(out, want) {
			t.Errorf("output %q lacks %q", out, want)
		}
	}

	// A job and a PID in one call: the job is the builtin's, the PID runKill's.
	out, err = runIn(t, s, dir, `{ while :; do :; done; } &
./lsbx-kill-a 30 & sleep 0.2
kill -9 %1 "$(pgrep -x lsbx-kill-a)"; echo "kill=$?"
wait %1; echo "job=$?"; wait; pgrep -x lsbx-kill-a || echo gone`)
	if err != nil {
		t.Fatalf("err=%v out=%q", err, out)
	}
	for _, want := range []string{"kill=0", "job=137", "gone"} {
		if !strings.Contains(out, want) {
			t.Errorf("mixed: output %q lacks %q", out, want)
		}
	}

	// As in bash: success if any operand was signaled; a job can't be sent a
	// signal the interpreter's builtin doesn't know.
	out, err = runIn(t, s, dir, `{ while :; do :; done; } &
./lsbx-kill-a 30 & sleep 0.2
kill 2147483000 "$(pgrep -x lsbx-kill-a)"; echo "any=$?"
kill -USR1 %1 2147483000; echo "usr1=$?"
kill -sKILL -- %1; echo "jobkill=$?"; wait`)
	if err != nil {
		t.Fatalf("err=%v out=%q", err, out)
	}
	for _, want := range []string{"(2147483000) - No such process", "any=0", "can only be sent", "usr1=1", "jobkill=0"} {
		if !strings.Contains(out, want) {
			t.Errorf("status: output %q lacks %q", out, want)
		}
	}

	// A function named kill is called, as in bash, unless builtin skips it.
	out, err = runIn(t, s, dir, `kill() { echo "myfunc $*"; }; kill 2147483000; builtin kill 2147483000; echo "builtin=$?"`)
	if err != nil {
		t.Fatalf("err=%v out=%q", err, out)
	}
	for _, want := range []string{"myfunc 2147483000", "No such process", "builtin=1"} {
		if !strings.Contains(out, want) {
			t.Errorf("function: output %q lacks %q", out, want)
		}
	}

}

// orphanProcess starts a sleep that is reparented away from this process
// (its parent shell exits), so the sandbox did not start it.
func orphanProcess(t *testing.T) int {
	t.Helper()
	out, err := exec.Command("sh", "-c", "sleep 60 >/dev/null 2>&1 </dev/null & echo $!").Output()
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	tree, err := proctree.Read(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if _, ours := tree.Procs[pid]; ours {
		t.Skip("orphans are reparented to this process (a subreaper); cannot make a foreign process")
	}
	return pid
}

// TestKill_ForeignProcessRefused: a process the sandbox did not start is
// never signaled, by PID, by group, by pkill, or by killall, and kill 0 and
// kill -1 are refused outright.
func TestKill_ForeignProcessRefused(t *testing.T) {
	s, dir := signalTestSandbox(t, "lsbx-kill-b", false)
	pid := orphanProcess(t)
	for _, cmd := range []string{
		"kill " + strconv.Itoa(pid),
		"kill -9 " + strconv.Itoa(pid),
		"kill -0 1",
		"kill 0",
		"kill -- -1",
	} {
		out, err := runIn(t, s, dir, cmd)
		if err == nil || !strings.Contains(out, "Operation not permitted") {
			t.Errorf("%q: expected Operation not permitted, got err=%v out=%q", cmd, err, out)
		}
	}
	if err := syscall.Kill(pid, 0); err != nil {
		t.Fatalf("foreign process %d was signaled: %v", pid, err)
	}

	// A child lite-sandbox runs for itself (git config, go env) is below it
	// but not a command's: refused too.
	helper := exec.Command("sleep", "60")
	if err := helper.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { helper.Process.Kill(); helper.Wait() })
	hpid := strconv.Itoa(helper.Process.Pid)
	out, err := runIn(t, s, dir, "kill "+hpid)
	if err == nil || !strings.Contains(out, "Operation not permitted") {
		t.Errorf("own helper: expected Operation not permitted, got err=%v out=%q", err, out)
	}

	// A host command's entry counts only for the process that has its start
	// time: one that took the PID since gets nothing from it.
	start, err := proctree.StartTime(helper.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	hostCommands.Store(helper.Process.Pid, start+1)
	out, err = runIn(t, s, dir, "kill -0 "+hpid)
	if err == nil || !strings.Contains(out, "Operation not permitted") {
		t.Errorf("stale host command: expected Operation not permitted, got err=%v out=%q", err, out)
	}
	hostCommands.Store(helper.Process.Pid, start)
	out, err = runIn(t, s, dir, "kill -0 "+hpid)
	hostCommands.Delete(helper.Process.Pid)
	if err != nil {
		t.Errorf("host command: expected kill -0 to succeed, got err=%v out=%q", err, out)
	}

	out, err = runIn(t, s, dir, "pkill -f 'sleep 60'; echo pkill=$?; killall -q sleep; echo killall=$?")
	if err != nil {
		t.Fatalf("err=%v out=%q", err, out)
	}
	if !strings.Contains(out, "pkill=1") || !strings.Contains(out, "killall=1") {
		t.Errorf("expected pkill and killall to find nothing, got %q", out)
	}
	if err := syscall.Kill(pid, 0); err != nil {
		t.Fatalf("foreign process %d was signaled by pkill/killall: %v", pid, err)
	}
	out, err = runIn(t, s, dir, "kill 2147483000")
	if err == nil || !strings.Contains(out, "No such process") {
		t.Errorf("expected No such process, got err=%v out=%q", err, out)
	}
}

// TestPkill_SandboxProcess: pkill matches the sandbox's processes by name or
// command line, with procps's options and exit codes.
func TestPkill_SandboxProcess(t *testing.T) {
	s, dir := signalTestSandbox(t, "lsbx-pkill", false)
	// wait for the first to exit: a process can still be running for a
	// moment after the signal that ends it.
	out, err := runIn(t, s, dir, `./lsbx-pkill 30 & ./lsbx-pkill 31 & b=$!; sleep 0.2
pkill -e -f 'lsbx-pkill 31'; echo "first=$?"; wait $b
pkill -c -KILL -x lsbx-pkill; echo "second=$?"
wait
pkill lsbx-pkill; echo "none=$?"
pkill; echo "usage=$?"
pkill -F pidfile x; echo "unsupported=$?"`)
	if err != nil {
		t.Fatalf("err=%v out=%q", err, out)
	}
	for _, want := range []string{"lsbx-pkill killed (pid ", "first=0", "\n1\nsecond=0", "none=1", "usage=2", "unsupported=2"} {
		if !strings.Contains(out, want) {
			t.Errorf("output %q lacks %q", out, want)
		}
	}
}

// TestKillall_SandboxProcess: killall matches the sandbox's processes by
// name, including a name longer than the kernel keeps of one.
func TestKillall_SandboxProcess(t *testing.T) {
	long := "lsbx-killall-long-name"
	s, dir := signalTestSandbox(t, long, false)
	// psmisc on Linux (-w waits for the process to exit), BSD on macOS (-v
	// prints the kill).
	opts, killed := "-v -w", "Killed lsbx-killall-lo"
	if runtime.GOOS == "darwin" {
		opts, killed = "-v", "kill -TERM "
	}
	out, err := runIn(t, s, dir, `./`+long+` 30 & sleep 0.2
killall `+opts+` `+long+`; echo "killall=$?"
wait
killall `+long+`; echo "none=$?"
killall -l | grep -q KILL && echo listed`)
	if err != nil {
		t.Fatalf("err=%v out=%q", err, out)
	}
	for _, want := range []string{killed, "killall=0", "no process found", "none=1", "listed"} {
		if !strings.Contains(out, want) {
			t.Errorf("output %q lacks %q", out, want)
		}
	}
}

// TestSignalCommands_NotWrappable: under a wrapper the host's pkill or
// killall would run, able to signal anything.
func TestSignalCommands_NotWrappable(t *testing.T) {
	for _, s := range []*Sandbox{newTestSandbox(), newTestSandboxWithOSSandbox()} {
		for _, cmd := range []string{"xargs pkill", "env killall x", "timeout 5 pkill x", "find . -exec killall {} ;", "echo 1 | xargs kill"} {
			f, err := ParseBash(cmd)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.validate(f); err == nil {
				t.Errorf("expected %q to be refused", cmd)
			}
		}
	}
}

// TestOSSandboxKill: under the OS sandbox, PIDs are those the worker's
// commands see (its PID namespace on Linux), processes reparented to the
// namespace's init stay reachable, and the worker's own processes are not.
func TestOSSandboxKill(t *testing.T) {
	requireOSSandbox(t)
	s, dir := signalTestSandbox(t, "lsbx-os-kill", true)

	// Before any command has started the worker, a host PID already reads
	// as no process (Linux: its commands will see only its namespace).
	if runtime.GOOS == "linux" {
		out, err := runIn(t, s, dir, "kill -0 "+strconv.Itoa(os.Getpid()))
		if err == nil || !strings.Contains(out, "No such process") {
			t.Errorf("host PID before the worker: err=%v out=%q", err, out)
		}
		// lite-sandbox's own helper, below it but not the sandbox's: not
		// there either, rather than refused.
		helper := exec.Command("sleep", "60")
		if err := helper.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { helper.Process.Kill(); helper.Wait() })
		out, err = runIn(t, s, dir, "kill -0 "+strconv.Itoa(helper.Process.Pid))
		if err == nil || !strings.Contains(out, "No such process") {
			t.Errorf("helper PID under the namespace: err=%v out=%q", err, out)
		}
	}

	out, err := runIn(t, s, dir, `./lsbx-os-kill 30 & sleep 0.3
pid=$(pgrep -x lsbx-os-kill); echo "pid=$pid"
kill "$pid"; echo "kill=$?"; wait
pgrep -x lsbx-os-kill || echo gone`)
	if err != nil {
		t.Fatalf("err=%v out=%q", err, out)
	}
	for _, want := range []string{"kill=0", "gone"} {
		if !strings.Contains(out, want) {
			t.Errorf("output %q lacks %q", out, want)
		}
	}

	// A host PID, outside the namespace, reads as no process at all.
	out, err = runIn(t, s, dir, "kill -0 "+strconv.Itoa(os.Getpid()))
	if runtime.GOOS == "linux" && (err == nil || !strings.Contains(out, "No such process")) {
		t.Errorf("host PID under the namespace: err=%v out=%q", err, out)
	}

	// Linux only: on macOS the worker's commands stay in its process group
	// (the profile denies signaling other groups), and an orphan goes to
	// launchd, outside the tree.
	if runtime.GOOS == "linux" {
		// A process group, by its negated ID: each command the worker runs leads
		// its own group.
		out, err = runIn(t, s, dir, `./lsbx-os-kill 30 & sleep 0.3
pid=$(pgrep -x lsbx-os-kill)
kill -TERM -- "-$pid"; echo "kill=$?"; wait
pgrep -x lsbx-os-kill || echo gone`)
		if err != nil {
			t.Fatalf("err=%v out=%q", err, out)
		}
		for _, want := range []string{"kill=0", "gone"} {
			if !strings.Contains(out, want) {
				t.Errorf("group: output %q lacks %q", out, want)
			}
		}

		// setsid -f forks: the program's parent exits and it is reparented.
		out, err = runIn(t, s, dir, `setsid -f sleep 31.713 & sleep 0.3
ps -o ppid=,args= -e | grep -q '^ *1 sleep 31.713' && echo reparented
pkill -e -f '^sleep 31.713$'; echo "pkill=$?"; sleep 0.2
pgrep -f '^sleep 31.713$' || echo gone`)
		if err != nil {
			t.Fatalf("err=%v out=%q", err, out)
		}
		for _, want := range []string{"reparented", "killed (pid", "pkill=0", "gone"} {
			if !strings.Contains(out, want) {
				t.Errorf("reparented: output %q lacks %q", out, want)
			}
		}
	}

	// The worker and (on Linux) bwrap's init are the sandbox's machinery.
	// macOS's pgrep can't see the worker from inside its profile: its PID,
	// the same there as on the host, comes from the sandbox.
	script := `pgrep -f sandbox-worker | while read p; do kill -0 "$p"; echo "worker=$?"; done`
	if runtime.GOOS == "darwin" {
		s.mu.RLock()
		w := s.worker
		s.mu.RUnlock()
		if w == nil {
			t.Fatal("no shared worker after running commands in it")
		}
		script = "kill -0 " + strconv.Itoa(w.Pid()) + `; echo "worker=$?"`
	}
	out, err = runIn(t, s, dir, script)
	if err != nil {
		t.Fatalf("err=%v out=%q", err, out)
	}
	if !strings.Contains(out, "worker=1") || strings.Contains(out, "worker=0") {
		t.Errorf("expected the worker to be refused, got %q", out)
	}
}
