//go:build quickjs

package bash_sandboxed

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gartnera/lite-sandbox/config"
)

func newJSSandbox(t *testing.T) *Sandbox {
	t.Helper()
	s := NewSandbox()
	s.updateConfig(&config.Config{Profiles: []config.ProfileEntry{{Name: config.QuickJSProfile}}}, "")
	t.Cleanup(func() { s.Close() })
	return s
}

func runJS(t *testing.T, s *Sandbox, dir, command string) (string, error) {
	t.Helper()
	return s.Execute(context.Background(), command, dir, []string{dir}, []string{dir})
}

// shq single-quotes a program for the bash command line.
func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func TestJSDisabledByDefault(t *testing.T) {
	s := NewSandbox()
	defer s.Close()
	dir := t.TempDir()
	out, err := runJS(t, s, dir, `js -e 'console.log(1)'`)
	if err == nil || !strings.Contains(out+err.Error(), "quickjs profile") {
		t.Fatalf("js ran with the profile off: out=%q err=%v", out, err)
	}
}

func TestJSPrograms(t *testing.T) {
	s := newJSSandbox(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "in.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		command string
		want    string // the whole output, unless contains is set
		contain bool
		wantErr bool
	}{
		{name: "console", command: `js -e 'console.log("a", 1, {b: [2]}); console.error("e")'`, want: "a 1 {\n  \"b\": [\n    2\n  ]\n}\ne\n"},
		{name: "argv", command: `js -e 'console.log(argv.join(","))' x 'y z'`, want: "x,y z\n"},
		{name: "async sh", command: "js -e " + shq(`const r = await sh("cat in.txt"); console.log(JSON.stringify(r))`),
			want: `{"stdout":"hello\n","stderr":"","code":0}` + "\n"},
		{name: "sh exit code is a result", command: "js -e " + shq(`const r = await sh("exit 3"); console.log(r.code)`), want: "3\n"},
		{name: "concurrent", command: "js -e " + shq(`
const rs = await Promise.all([1, 2, 3].map(i => sh("echo " + i)));
console.log(rs.map(r => r.stdout.trim()).join(""))`), want: "123\n"},
		{name: "tagged template quotes", command: "js -e " + shq("const x = 'a; echo PWNED'; console.log((await $`echo ${x}`).trim())"), want: "a; echo PWNED\n"},
		{name: "argv form quotes", command: "js -e " + shq(`console.log((await sh(["echo", "$(id)", "it's"])).stdout.trim())`), want: "$(id) it's\n"},
		{name: "template rejects on failure", command: "js -e " + shq("try { await $`false` } catch (e) { console.log(e.name, e.code) }"), want: "ShellError 1\n"},
		{name: "check option", command: "js -e " + shq(`await sh("exit 4", {check: true})`), want: "ShellError: command exited with status 4", contain: true, wantErr: true},
		{name: "sync", command: "js -e " + shq("console.log(sh.sync('echo hi').stdout + $.sync`echo there`)"), want: "hi\nthere\n\n"},
		{name: "stdin option", command: "js -e " + shq(`console.log((await sh("tr a-z A-Z", {stdin: "abc"})).stdout)`), want: "ABC\n"},
		{name: "timers", command: "js -e " + shq(`
const order = [];
setTimeout(() => order.push("b"), 20);
const t = setTimeout(() => order.push("never"), 5);
clearTimeout(t);
setTimeout(() => order.push("a"), 1);
await new Promise(r => setTimeout(r, 50));
console.log(order.join(""))`), want: "ab\n"},
		{name: "exit", command: `js -e 'console.log("x"); exit(5); console.log("y")'`, want: "x\n", wantErr: true},
		{name: "uncaught", command: `js -e 'throw new TypeError("boom")'`, want: "TypeError: boom", contain: true, wantErr: true},
		{name: "typescript", command: "js -e " + shq(`
interface R { code: number }
const r: R = await sh("true");
const n = (x: number): string => String(x + r.code);
console.log(n(41 as number))`), want: "41\n"},
		{name: "stdin program", command: "js <<'EOF'\nconsole.log((await sh('cat in.txt')).stdout.trim())\nEOF", want: "hello\n"},
		{name: "nested js", command: "js -e " + shq(`console.log((await sh("js -e 'console.log(7)'")).stdout.trim())`), want: "7\n"},
		{name: "import is explained", command: `js -e 'import fs from "fs"; fs.readFileSync("x")'`, want: "there are no modules here", contain: true, wantErr: true},
		{name: "help", command: `js --help`, want: "sh(cmd, {stdin, check})", contain: true},
		{name: "no host globals", command: `js -e 'console.log(typeof require, typeof process, typeof std, typeof os, typeof __lite_start)'`,
			want: "undefined undefined undefined undefined undefined\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := runJS(t, s, dir, tt.command)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v; out=%q", err, tt.wantErr, out)
			}
			if tt.contain {
				if !strings.Contains(out, tt.want) {
					t.Fatalf("output %q does not contain %q", out, tt.want)
				}
			} else if out != tt.want {
				t.Fatalf("output = %q, want %q", out, tt.want)
			}
		})
	}
}

func TestJSScriptFile(t *testing.T) {
	s := newJSSandbox(t)
	dir, outside := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.ts"), []byte("#!/usr/bin/env js\nconst x: number = 2\nconsole.log(x * 21)\n"), 0o644)
	os.WriteFile(filepath.Join(outside, "b.js"), []byte("console.log('outside')\n"), 0o644)

	out, err := runJS(t, s, dir, "js a.ts")
	if err != nil || out != "42\n" {
		t.Fatalf("js a.ts: out=%q err=%v", out, err)
	}
	out, err = runJS(t, s, dir, "js "+filepath.Join(outside, "b.js"))
	if err == nil || strings.Contains(out, "outside\n") {
		t.Fatalf("read a script outside the boundary: out=%q err=%v", out, err)
	}
}

// TestJSRefusalEndsTheRun is the boundary test: sh() runs what bash would,
// so a command bash would refuse is refused, and the refusal ends the program
// even when the program catches it.
func TestJSRefusalEndsTheRun(t *testing.T) {
	s := newJSSandbox(t)
	dir, outside := t.TempDir(), t.TempDir()
	target := filepath.Join(outside, "pwned")

	programs := map[string]string{
		"async write outside": `try { await sh("echo x > ` + target + `") } catch (e) {} console.log("continued")`,
		"sync write outside":  `try { sh.sync("echo x > ` + target + `") } catch (e) {} console.log("continued")`,
		"dynamic write":       `const p = "` + outside + `"; try { await sh("touch " + p + "/pwned") } catch {} console.log("continued")`,
		"git dir":             `try { await sh("cat .git/config") } catch {} console.log("continued")`,
		"refused in parallel": `await Promise.allSettled([sh("sleep 1"), sh("echo x > ` + target + `")]); console.log("continued")`,
	}
	for name, prog := range programs {
		t.Run(name, func(t *testing.T) {
			out, err := runJS(t, s, dir, "js -e "+shq(prog))
			if err == nil {
				t.Fatalf("refused command did not fail the run: out=%q", out)
			}
			if strings.Contains(out, "continued") {
				t.Fatalf("program kept running after a refusal: out=%q", out)
			}
			if _, statErr := os.Stat(target); statErr == nil {
				t.Fatalf("refused write happened")
			}
		})
	}
}

func TestJSLimits(t *testing.T) {
	s := newJSSandbox(t)
	dir := t.TempDir()

	t.Run("timeout interrupts a busy loop", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := s.Execute(ctx, `js -e 'while (true) {}'`, dir, []string{dir}, []string{dir})
		if err == nil {
			t.Fatal("busy loop was not stopped")
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Fatalf("stopping took %v", d)
		}
	})
	t.Run("timeout stops a waiting program", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := s.Execute(ctx, "js -e "+shq(`await sh("sleep 30")`), dir, []string{dir}, []string{dir})
		if err == nil {
			t.Fatal("waiting program was not stopped")
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Fatalf("stopping took %v", d)
		}
	})
	t.Run("memory limit", func(t *testing.T) {
		out, err := runJS(t, s, dir, `js -e 'const a = []; while (true) a.push("x".repeat(1 << 20) + a.length)'`)
		if err == nil || !strings.Contains(out, "out of memory") {
			t.Fatalf("memory bomb: out=%q err=%v", out, err)
		}
	})
	t.Run("parallel commands overlap", func(t *testing.T) {
		start := time.Now()
		out, err := runJS(t, s, dir, "js -e "+shq(`await Promise.all([sh("sleep 0.5"), sh("sleep 0.5"), sh("sleep 0.5")]); console.log("ok")`))
		if err != nil || out != "ok\n" {
			t.Fatalf("out=%q err=%v", out, err)
		}
		if d := time.Since(start); d > 1400*time.Millisecond {
			t.Fatalf("three 0.5s commands took %v; they did not run concurrently", d)
		}
	})
}

// TestJSNoCommandStartsAfterRefusal: once a command is refused, queued
// commands do not start. Only those already running alongside it (at most
// the concurrency limit) may finish.
func TestJSNoCommandStartsAfterRefusal(t *testing.T) {
	s := newJSSandbox(t)
	dir, outside := t.TempDir(), t.TempDir()
	prog := `sh("echo x > ` + filepath.Join(outside, "pwned") + `"); for (let i = 0; i < 60; i++) sh("touch q" + i);`
	if _, err := runJS(t, s, dir, "js -e "+shq(prog)); err == nil {
		t.Fatal("refusal did not fail the run")
	}
	matches, _ := filepath.Glob(filepath.Join(dir, "q*"))
	if len(matches) >= jsMaxConcurrentCommands {
		t.Fatalf("%d queued commands ran after the refusal", len(matches))
	}
}

// TestJSTimeoutNotLostToALoopCall: the engine clears a pending interrupt on
// every call into JavaScript, so a deadline that passes just as the loop
// delivers a timer must still stop a callback that spins.
func TestJSTimeoutNotLostToALoopCall(t *testing.T) {
	s := newJSSandbox(t)
	dir := t.TempDir()
	prog := `const d = Number(argv[0]); function tick() { if (Date.now() >= d) { for (;;) {} } setTimeout(tick, 0) } tick();`
	for i := 0; i < 30; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		deadline, _ := ctx.Deadline()
		done := make(chan struct{})
		go func() {
			s.Execute(ctx, "js -e "+shq(prog)+" "+strconv.FormatInt(deadline.UnixMilli(), 10), dir, []string{dir}, []string{dir})
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("run %d was not stopped by its deadline", i)
		}
		cancel()
	}
}
