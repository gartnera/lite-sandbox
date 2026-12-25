package bash_sandboxed

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"mvdan.cc/sh/v3/interp"
)

// runCallHandlerOnly runs command through the interpreter with the sandbox's
// security handlers installed, but with the final ExecHandler replaced by a
// no-op. This exercises the runtime CallHandler exactly as Execute does,
// without needing an OS-sandbox worker for the useOSSandbox=true case.
func runCallHandlerOnly(t *testing.T, s *Sandbox, useOSSandbox bool, command string) (string, error) {
	t.Helper()
	f, err := ParseBash(command)
	if err != nil {
		t.Fatalf("parse error for %q: %v", command, err)
	}
	dir := t.TempDir()
	var stderr bytes.Buffer
	opts := []interp.RunnerOption{
		interp.Dir(dir),
		interp.StdIO(nil, &stderr, &stderr),
	}
	opts = append(opts, s.buildSecurityHandlers([]string{dir}, []string{dir}, useOSSandbox)...)
	// Later options win, so this replaces the dispatching ExecHandler; a
	// kill the CallHandler handed to runKill still runs.
	opts = append(opts, interp.ExecHandler(func(ctx context.Context, args []string) error {
		if len(args) > 0 && args[0] == killSentinel {
			return s.runKill(ctx, args)
		}
		return nil
	}))
	r, err := interp.New(opts...)
	if err != nil {
		t.Fatalf("interp.New: %v", err)
	}
	err = r.Run(context.Background(), f)
	return stderr.String(), err
}

// TestRuntime_JobControlBuiltins: the interpreter's kill, jobs, disown, and
// umask pass the CallHandler with or without the OS sandbox, and a kill given
// a process ID is handed to runKill (through the ExecHandler), never to the
// builtin. The static-only TestValidate_ProcessControl
// cannot observe either.
func TestRuntime_JobControlBuiltins(t *testing.T) {
	for _, useOSSandbox := range []bool{false, true} {
		stderr, err := runCallHandlerOnly(t, newTestSandbox(), useOSSandbox, "kill -0 1")
		if err != nil && strings.Contains(err.Error(), "is not allowed") {
			t.Fatalf("osSandbox=%v: kill must not be rejected by the whitelist, got: %v", useOSSandbox, err)
		}
		if strings.Contains(stderr, "no such job") {
			t.Errorf("osSandbox=%v: expected kill PID to leave the builtin, got err=%v stderr=%q", useOSSandbox, err, stderr)
		}

		// A dynamic name reaches the builtin only through the CallHandler.
		stderr, err = runCallHandlerOnly(t, newTestSandbox(), useOSSandbox, `k=kill; j=jobs; d=disown; u=umask
{ while :; do :; done; } & $j; $k %1; wait; echo "status=$?"; $d -a; $u 077; $u`)
		if err != nil {
			t.Fatalf("osSandbox=%v: job-control builtins: err=%v stderr=%q", useOSSandbox, err, stderr)
		}
	}
}

// TestRuntime_KillStopsOwnJob: kill %N cancels the shell's own background
// job, and wait reports it as killed by the signal.
func TestRuntime_KillStopsOwnJob(t *testing.T) {
	f, err := ParseBash(`{ while :; do :; done; } & kill -9 %1; wait %1; echo "status=$?"`)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	var out bytes.Buffer
	opts := []interp.RunnerOption{interp.Dir(dir), interp.StdIO(nil, &out, &out)}
	opts = append(opts, newTestSandbox().buildSecurityHandlers([]string{dir}, []string{dir}, false)...)
	r, err := interp.New(opts...)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Run(context.Background(), f); err != nil {
		t.Fatalf("run: %v (output %q)", err, out.String())
	}
	if got := out.String(); got != "status=137\n" {
		t.Errorf("output = %q, want status=137", got)
	}
}
