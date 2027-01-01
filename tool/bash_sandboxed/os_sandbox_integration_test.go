package bash_sandboxed

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gartnera/lite-sandbox/config"
)

// TestOSSandboxBasicExecution tests that OS sandbox can execute basic commands.
func TestOSSandboxBasicExecution(t *testing.T) {
	requireOSSandbox(t)
	t.Parallel()
	// Create a temporary directory for testing
	tmpDir := t.TempDir()

	s := NewSandbox()

	// Enable OS sandbox
	enabled := true
	cfg := &config.Config{
		OSSandbox: &enabled,
	}
	s.updateConfig(cfg, tmpDir)
	defer s.Close()

	// Run a real external command (cat) so the execution actually routes through
	// the sandbox worker. A shell builtin like echo would never reach it.
	srcFile := filepath.Join(tmpDir, "hello.txt")
	if err := os.WriteFile(srcFile, []byte("hello\n"), 0644); err != nil {
		t.Fatalf("failed to write source file: %v", err)
	}

	output, err := s.Execute(context.Background(), "cat "+srcFile, tmpDir, []string{tmpDir}, []string{tmpDir})
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if output != "hello\n" {
		t.Errorf("unexpected output: got %q, want %q", output, "hello\n")
	}
}

// TestOSSandboxFileIsolation tests that OS sandbox provides read-only root.
func TestOSSandboxFileIsolation(t *testing.T) {
	requireOSSandbox(t)
	t.Parallel()
	tmpDir := t.TempDir()

	s := NewSandbox()

	enabled := true
	cfg := &config.Config{
		OSSandbox: &enabled,
	}
	s.updateConfig(cfg, tmpDir)
	defer s.Close()

	// Try to write outside workdir - should fail
	// Use /usr/testfile on macOS, /root/testfile on Linux
	restrictedPath := "/root/testfile"
	if runtime.GOOS == "darwin" {
		restrictedPath = "/usr/testfile"
	}
	output, err := s.Execute(context.Background(), "touch "+restrictedPath, tmpDir, []string{tmpDir}, []string{tmpDir})
	if err == nil {
		t.Errorf("expected error when writing to %s, got success. output: %s", restrictedPath, output)
	}

	// Try to write inside workdir - should succeed
	testFile := filepath.Join(tmpDir, "testfile")
	_, err = s.Execute(context.Background(), "touch "+testFile, tmpDir, []string{tmpDir}, []string{tmpDir})
	if err != nil {
		t.Errorf("expected success when writing to workdir, got error: %v", err)
	}

	// Verify file was created
	if _, err := os.Stat(testFile); os.IsNotExist(err) {
		t.Error("expected file to exist in workdir")
	}
}

// TestOSSandboxWorkerPool tests that multiple workers can execute concurrently.
func TestOSSandboxWorkerPool(t *testing.T) {
	requireOSSandbox(t)
	t.Parallel()
	tmpDir := t.TempDir()

	s := NewSandbox()

	enabled := true
	cfg := &config.Config{
		OSSandbox: &enabled,
	}
	s.updateConfig(cfg, tmpDir)
	defer s.Close()

	// Run a real external command (cat) concurrently so each execution actually
	// routes through the sandbox worker pool.
	srcFile := filepath.Join(tmpDir, "test.txt")
	if err := os.WriteFile(srcFile, []byte("test\n"), 0644); err != nil {
		t.Fatalf("failed to write source file: %v", err)
	}

	// Execute multiple commands concurrently
	type result struct {
		output string
		err    error
	}
	results := make(chan result, 5)

	for i := 0; i < 5; i++ {
		go func(n int) {
			output, err := s.Execute(context.Background(), "cat "+srcFile, tmpDir, []string{tmpDir}, []string{tmpDir})
			results <- result{output, err}
		}(i)
	}

	// Collect results
	for i := 0; i < 5; i++ {
		r := <-results
		if r.err != nil {
			t.Errorf("concurrent execute %d failed: %v", i, r.err)
		}
		if r.output != "test\n" {
			t.Errorf("concurrent execute %d unexpected output: got %q, want %q", i, r.output, "test\n")
		}
	}
}

// TestOSSandboxBareExtraCommandConfined verifies that a bare extra_commands
// entry for a native program (a copy of bash, whose script the sandbox never
// sees) still executes inside the OS sandbox worker when the OS sandbox is
// enabled: writes inside the working directory succeed, and writes outside it
// are blocked.
func TestOSSandboxBareExtraCommandConfined(t *testing.T) {
	requireOSSandbox(t)
	t.Parallel()
	tmpDir := t.TempDir()

	s := NewSandbox()
	enabled := true
	cfg := &config.Config{
		OSSandbox:     &enabled,
		ExtraCommands: []string{nativeShell(t, tmpDir)},
	}
	s.updateConfig(cfg, tmpDir)
	defer s.Close()

	// The native bash runs its own script, process substitution included.
	output, err := s.Execute(context.Background(), `./nativesh -c 'cat <(echo raw-ok)'`, tmpDir, []string{tmpDir}, []string{tmpDir})
	if err != nil {
		t.Fatalf("bare extra command failed: %v, output: %s", err, output)
	}
	if !strings.Contains(output, "raw-ok") {
		t.Errorf("unexpected output: got %q, want it to contain %q", output, "raw-ok")
	}

	// Writes inside the working directory succeed and are visible on the host.
	insideFile := filepath.Join(tmpDir, "inside.txt")
	if _, err := s.Execute(context.Background(), "./nativesh -c 'touch "+insideFile+"'", tmpDir, []string{tmpDir}, []string{tmpDir}); err != nil {
		t.Errorf("expected write inside workdir to succeed, got error: %v", err)
	}
	if _, err := os.Stat(insideFile); os.IsNotExist(err) {
		t.Error("expected file to exist in workdir")
	}

	// Writes outside the working directory are blocked by the OS sandbox even
	// though no validation ran.
	restrictedPath := "/root/testfile"
	if runtime.GOOS == "darwin" {
		restrictedPath = "/usr/testfile"
	}
	output, err = s.Execute(context.Background(), "./nativesh -c 'touch "+restrictedPath+"'", tmpDir, []string{tmpDir}, []string{tmpDir})
	if err == nil {
		t.Errorf("expected error when writing to %s, got success. output: %s", restrictedPath, output)
	}
}

// TestOSSandboxUnsandboxedCommandEscapes verifies that an unsandboxed_commands
// entry runs directly on the host even when the OS sandbox is enabled: a write
// outside the working directory (into the user's home, which the sandbox mounts
// read-only) succeeds, whereas the same command allowed via extra_commands is
// confined and fails. This is the defining difference between the two lists.
func TestOSSandboxUnsandboxedCommandEscapes(t *testing.T) {
	requireOSSandbox(t)
	t.Parallel()
	tmpDir := t.TempDir()

	// A host-writable location outside the working directory and outside the
	// temp roots the sandbox profile permits (/tmp, /var/folders). The user's
	// home is writable on the host but read-only inside the OS sandbox.
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("failed to get home dir: %v", err)
	}
	outsideDir, err := os.MkdirTemp(home, "ls-unsandboxed-test-")
	if err != nil {
		t.Fatalf("failed to create outside dir: %v", err)
	}
	defer os.RemoveAll(outsideDir)
	outsideFile := filepath.Join(outsideDir, "escaped.txt")

	enabled := true

	// Control: as a bare extra_commands entry the write is confined and fails.
	confined := NewSandbox()
	confined.updateConfig(&config.Config{OSSandbox: &enabled, ExtraCommands: []string{nativeShell(t, tmpDir)}}, tmpDir)
	defer confined.Close()
	if output, err := confined.Execute(context.Background(), "./nativesh -c 'touch "+outsideFile+"'", tmpDir, []string{tmpDir}, []string{tmpDir}); err == nil {
		t.Errorf("expected confined write outside workdir to fail, got success. output: %s", output)
	}
	if _, err := os.Stat(outsideFile); err == nil {
		t.Fatalf("confined command unexpectedly created %s", outsideFile)
	}

	// Unsandboxed: the same command runs on the host and the write succeeds.
	s := NewSandbox()
	s.updateConfig(&config.Config{OSSandbox: &enabled, UnsandboxedCommands: []string{nativeShell(t, tmpDir)}}, tmpDir)
	defer s.Close()
	if output, err := s.Execute(context.Background(), "./nativesh -c 'touch "+outsideFile+"'", tmpDir, []string{tmpDir}, []string{tmpDir}); err != nil {
		t.Fatalf("expected unsandboxed write outside workdir to succeed, got error: %v, output: %s", err, output)
	}
	if _, err := os.Stat(outsideFile); err != nil {
		t.Errorf("expected unsandboxed command to create %s on the host, stat error: %v", outsideFile, err)
	}
}

// TestOSSandboxInternalWritablePaths verifies the two halves of
// internal_writable_paths: the OS sandbox worker permits writes there (so a
// spawned program can reach its own data, simulated by a bare-allowed native
// bash whose write the AST layer never sees), while the AST/interpreter layer —
// whose write set deliberately excludes internal paths — still denies the agent
// writing there directly.
func TestOSSandboxInternalWritablePaths(t *testing.T) {
	requireOSSandbox(t)
	t.Parallel()
	tmpDir := t.TempDir()

	// A location outside the working directory and the temp roots, which the OS
	// sandbox would mount read-only without the internal_writable_paths grant.
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("failed to get home dir: %v", err)
	}
	internalDir, err := os.MkdirTemp(home, "ls-internal-test-")
	if err != nil {
		t.Fatalf("failed to create internal dir: %v", err)
	}
	defer os.RemoveAll(internalDir)

	enabled := true
	s := NewSandbox()
	s.updateConfig(&config.Config{
		OSSandbox:             &enabled,
		ExtraCommands:         []string{nativeShell(t, tmpDir)},
		InternalWritablePaths: []string{internalDir},
	}, tmpDir)
	defer s.Close()

	// The read/write path sets mirror sandboxPaths: internal paths are excluded.
	readPaths := []string{tmpDir}
	writePaths := []string{tmpDir}

	// A spawned program (a native bash in the worker, its script unvalidated)
	// can write its data directory.
	programFile := filepath.Join(internalDir, "program-data.txt")
	if output, err := s.Execute(context.Background(), "./nativesh -c 'touch "+programFile+"'", tmpDir, readPaths, writePaths); err != nil {
		t.Fatalf("expected program write to internal path to succeed, got error: %v, output: %s", err, output)
	}
	if _, err := os.Stat(programFile); err != nil {
		t.Errorf("expected program to create %s, stat error: %v", programFile, err)
	}

	// The agent writing the same location directly is still denied at the
	// validation layer, before the worker is ever consulted.
	directFile := filepath.Join(internalDir, "direct.txt")
	output, err := s.Execute(context.Background(), "touch "+directFile, tmpDir, readPaths, writePaths)
	if err == nil {
		t.Errorf("expected direct write to internal path to fail validation, got success. output: %s", output)
	} else if !strings.Contains(err.Error(), "validation failed") {
		t.Errorf("expected a validation error for direct write, got: %v", err)
	}
	if _, err := os.Stat(directFile); err == nil {
		t.Errorf("direct write unexpectedly created %s", directFile)
	}
}

// TestOSSandboxBackgroundBareExtraCommandConfined verifies a bare-allowed
// native program run in the background is likewise confined by the OS sandbox.
func TestOSSandboxBackgroundBareExtraCommandConfined(t *testing.T) {
	requireOSSandbox(t)
	t.Parallel()
	tmpDir := t.TempDir()

	s := NewSandbox()
	enabled := true
	cfg := &config.Config{
		OSSandbox:     &enabled,
		ExtraCommands: []string{nativeShell(t, tmpDir)},
	}
	s.updateConfig(cfg, tmpDir)
	defer s.Close()

	restrictedPath := "/root/testfile"
	if runtime.GOOS == "darwin" {
		restrictedPath = "/usr/testfile"
	}

	proc, err := s.ExecuteBackground("./nativesh -c 'touch "+restrictedPath+"'", tmpDir, []string{tmpDir}, []string{tmpDir})
	if err != nil {
		t.Fatalf("ExecuteBackground failed: %v", err)
	}
	if st := waitForStatus(t, proc, 15*time.Second, "completed", "failed"); st != "failed" {
		t.Fatalf("expected background write outside workdir to fail, got status %q", st)
	}
}

// TestOSSandboxGoRuntime tests that Go build, test, and install work in OS sandbox.
func TestOSSandboxGoRuntime(t *testing.T) {
	requireOSSandbox(t)
	t.Parallel()
	tmpDir := t.TempDir()

	s := NewSandbox()

	// Enable OS sandbox and the go profile, and open `go install` (refused by
	// default) so the OS layer's own denial of GOBIN can be seen below.
	enabled := true
	cfg := &config.Config{
		OSSandbox: &enabled,
		Profiles:  []config.ProfileEntry{{Name: "go"}},
		Commands:  []config.CommandEntry{{Command: "go install", Allow: &enabled}},
	}
	s.updateConfig(cfg, tmpDir)
	defer s.Close()

	// Create a simple Go module
	mainGo := filepath.Join(tmpDir, "main.go")
	if err := os.WriteFile(mainGo, []byte(`package main

import "fmt"

func main() {
	fmt.Println("hello from sandbox")
}

func Add(a, b int) int {
	return a + b
}
`), 0644); err != nil {
		t.Fatalf("failed to write main.go: %v", err)
	}

	// Create a test file
	mainTestGo := filepath.Join(tmpDir, "main_test.go")
	if err := os.WriteFile(mainTestGo, []byte(`package main

import "testing"

func TestAdd(t *testing.T) {
	result := Add(2, 3)
	if result != 5 {
		t.Errorf("Add(2, 3) = %d, want 5", result)
	}
}
`), 0644); err != nil {
		t.Fatalf("failed to write main_test.go: %v", err)
	}

	// Initialize go module
	goMod := filepath.Join(tmpDir, "go.mod")
	if err := os.WriteFile(goMod, []byte(`module example.com/test

go 1.21
`), 0644); err != nil {
		t.Fatalf("failed to write go.mod: %v", err)
	}

	// Test go build
	t.Run("go build", func(t *testing.T) {
		output, err := s.Execute(context.Background(), "go build -o testbin", tmpDir, []string{tmpDir}, []string{tmpDir})
		if err != nil {
			t.Fatalf("go build failed: %v, output: %s", err, output)
		}

		// Verify binary was created
		binPath := filepath.Join(tmpDir, "testbin")
		if _, err := os.Stat(binPath); os.IsNotExist(err) {
			t.Error("expected binary to exist after go build")
		}
	})

	// Test go test
	t.Run("go test", func(t *testing.T) {
		output, err := s.Execute(context.Background(), "go test -v", tmpDir, []string{tmpDir}, []string{tmpDir})
		if err != nil {
			t.Fatalf("go test failed: %v, output: %s", err, output)
		}

		// Check that test passed
		if !strings.Contains(output, "PASS") {
			t.Errorf("expected PASS in test output, got: %s", output)
		}
	})

	// Test go install to custom GOBIN within tmpDir
	t.Run("go install with custom GOBIN", func(t *testing.T) {
		binDir := filepath.Join(tmpDir, "bin")
		if err := os.MkdirAll(binDir, 0755); err != nil {
			t.Fatalf("failed to create bin dir: %v", err)
		}

		cmd := "GOBIN=" + binDir + " go install"
		output, err := s.Execute(context.Background(), cmd, tmpDir, []string{tmpDir}, []string{tmpDir})
		if err != nil {
			t.Fatalf("go install failed: %v, output: %s", err, output)
		}

		// Verify binary was installed
		installedBin := filepath.Join(binDir, "test")
		if _, err := os.Stat(installedBin); os.IsNotExist(err) {
			t.Error("expected binary to exist after go install")
		}
	})

	// GOPATH is writable (module cache), but its bin directory is not: a
	// program put there would run on the host. The binary must not appear.
	t.Run("go install to default GOPATH/bin is denied", func(t *testing.T) {
		cmd := exec.Command("go", "env", "GOBIN", "GOPATH")
		output, err := cmd.Output()
		if err != nil {
			t.Skipf("failed to get GOPATH: %v", err)
		}
		gobin, gopath, _ := strings.Cut(strings.TrimRight(string(output), "\n"), "\n")
		if gobin != "" {
			t.Skip("GOBIN is set")
		}
		gopath = filepath.SplitList(strings.TrimSpace(gopath))[0]
		if gopath == "" {
			t.Skip("GOPATH is not set")
		}

		defaultBinPath := filepath.Join(gopath, "bin", "test")
		os.Remove(defaultBinPath)

		output2, err := s.Execute(context.Background(), "go install", tmpDir, []string{tmpDir}, []string{tmpDir})
		if err == nil {
			t.Fatalf("expected go install to GOPATH/bin to fail, output: %s", output2)
		}
		if _, err := os.Stat(defaultBinPath); err == nil {
			os.Remove(defaultBinPath)
			t.Errorf("binary was installed at %s despite the write denial", defaultBinPath)
		}
	})
}

// TestOSSandboxUvRuntime verifies the uv runtime works end-to-end under the OS
// sandbox: uv's detected paths (cache, python, tool dirs) are bound writable, so
// creating a venv and running code that populates the cache both succeed even
// though those paths live outside the working directory.
func TestOSSandboxUvRuntime(t *testing.T) {
	requireOSSandbox(t)
	t.Parallel()
	if _, err := exec.LookPath("uv"); err != nil {
		t.Skip("uv not installed")
	}
	tmpDir := t.TempDir()

	s := NewSandbox()

	enabled := true
	cfg := &config.Config{
		OSSandbox: &enabled,
		Profiles:  []config.ProfileEntry{{Name: "uv"}},
	}
	s.updateConfig(cfg, tmpDir)
	defer s.Close()

	// uv venv writes the virtual environment into the working directory and
	// exercises uv executing under the sandbox. Pin to the host python so no
	// interpreter download is attempted.
	t.Run("uv venv", func(t *testing.T) {
		output, err := s.Execute(context.Background(), "uv venv --python python3", tmpDir, []string{tmpDir}, []string{tmpDir})
		if err != nil {
			t.Fatalf("uv venv failed: %v, output: %s", err, output)
		}
		if _, err := os.Stat(filepath.Join(tmpDir, ".venv")); os.IsNotExist(err) {
			t.Error("expected .venv to exist after uv venv")
		}
	})

	// uv run populates uv's cache (outside the working directory). If the cache
	// dir were not bound writable, uv would fail with a permission error, so a
	// successful run proves the runtime path binding works.
	t.Run("uv run populates cache", func(t *testing.T) {
		cmd := `uv run --no-project --python python3 python -c "print('hello from uv')"`
		output, err := s.Execute(context.Background(), cmd, tmpDir, []string{tmpDir}, []string{tmpDir})
		if err != nil {
			t.Fatalf("uv run failed: %v, output: %s", err, output)
		}
		if !strings.Contains(output, "hello from uv") {
			t.Errorf("expected greeting in output, got: %s", output)
		}
	})

	// uv tool install places a launcher on the user's PATH (`uv tool dir --bin`,
	// default ~/.local/bin), which is deliberately NOT bound writable: installing
	// executables that persist and run outside the sandbox is exactly what the
	// boundary must prevent. The install must therefore fail and leave no
	// launcher behind. Build a trivial local package so the failure is the bin
	// write, not a missing build backend.
	t.Run("uv tool install cannot escape to PATH", func(t *testing.T) {
		binOut, err := exec.Command("uv", "tool", "dir", "--bin").Output()
		if err != nil {
			t.Skipf("failed to resolve uv tool bin dir: %v", err)
		}
		launcher := filepath.Join(strings.TrimSpace(string(binOut)), "greeter")
		os.Remove(launcher)

		pkgDir := filepath.Join(tmpDir, "greeter")
		if err := os.MkdirAll(filepath.Join(pkgDir, "src", "greeter"), 0755); err != nil {
			t.Fatalf("failed to create package dir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(pkgDir, "pyproject.toml"), []byte(`[project]
name = "greeter"
version = "0.1.0"

[project.scripts]
greeter = "greeter:main"

[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"
`), 0644); err != nil {
			t.Fatalf("failed to write pyproject.toml: %v", err)
		}
		if err := os.WriteFile(filepath.Join(pkgDir, "src", "greeter", "__init__.py"), []byte(`def main():
    print("greeter installed")
`), 0644); err != nil {
			t.Fatalf("failed to write __init__.py: %v", err)
		}

		cmd := "uv tool install --python python3 " + pkgDir
		output, execErr := s.Execute(context.Background(), cmd, tmpDir, []string{tmpDir}, []string{tmpDir})
		if execErr == nil {
			t.Fatalf("expected uv tool install to fail (bin dir not writable), got success. output: %s", output)
		}
		if _, statErr := os.Stat(launcher); statErr == nil {
			os.Remove(launcher)
			t.Errorf("launcher escaped the sandbox to %s", launcher)
		}
	})
}

// TestOSSandboxXcodeProfile verifies SwiftPM builds and runs a package under the
// OS sandbox with the xcode profile. On macOS this depends on the injected
// --disable-sandbox: SwiftPM compiles the manifest under a sandbox-exec of its
// own, which macOS refuses inside the worker's ("sandbox_apply: Operation not
// permitted"), and on every platform on SwiftPM's caches being granted.
func TestOSSandboxXcodeProfile(t *testing.T) {
	requireOSSandbox(t)
	t.Parallel()
	if _, err := exec.LookPath("swift"); err != nil {
		t.Skip("swift not installed")
	}
	tmpDir := t.TempDir()
	files := map[string]string{
		"Package.swift":            "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"hello\", targets: [.executableTarget(name: \"hello\")])\n",
		"Sources/hello/main.swift": "print(\"hello from swift\")\n",
	}
	for name, body := range files {
		path := filepath.Join(tmpDir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// With no_sandbox the commands run on the host instead, where nothing
	// is injected and SwiftPM applies its own sandbox.
	for _, noSandbox := range []bool{false, true} {
		t.Run(fmt.Sprintf("no_sandbox=%v", noSandbox), func(t *testing.T) {
			s := NewSandbox()
			enabled := true
			s.updateConfig(&config.Config{
				OSSandbox: &enabled,
				Profiles:  []config.ProfileEntry{{Name: "xcode", Options: map[string]bool{"no_sandbox": noSandbox}}},
			}, tmpDir)
			defer s.Close()

			// Under a wrapper the flag must reach swift too.
			for _, command := range []string{"swift run hello", "nice swift run hello"} {
				output, err := s.Execute(context.Background(), command, tmpDir, []string{tmpDir}, []string{tmpDir})
				if err != nil {
					t.Fatalf("%s failed: %v, output: %s", command, err, output)
				}
				if !strings.Contains(output, "hello from swift") {
					t.Errorf("%s: expected greeting in output, got: %s", command, output)
				}
			}
		})
	}
}

// TestOSSandboxXcodegen verifies xcodegen generates a project under the OS
// sandbox with the xcode profile — its --use-cache cache (~/.xcodegen) is
// granted — while a spec's preGenCommand, which xcodegen runs as a shell
// command, stays confined to the sandbox's writable paths.
func TestOSSandboxXcodegen(t *testing.T) {
	requireOSSandbox(t)
	t.Parallel()
	if _, err := exec.LookPath("xcodegen"); err != nil {
		t.Skip("xcodegen not installed")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	escape := filepath.Join(home, fmt.Sprintf(".lite-sandbox-xcodegen-escape-%d", os.Getpid()))
	os.Remove(escape)
	t.Cleanup(func() { os.Remove(escape) })

	tmpDir := t.TempDir()
	// The first touch proves the command ran; the second must be refused.
	spec := "name: Hello\noptions:\n  preGenCommand: touch pregen-ran; touch " + escape + " || true\ntargets:\n  Hello:\n    type: tool\n    platform: macOS\n    sources: [Sources]\n"
	if err := os.MkdirAll(filepath.Join(tmpDir, "Sources"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "Sources", "main.swift"), []byte("print(\"hi\")\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "project.yml"), []byte(spec), 0o644); err != nil {
		t.Fatal(err)
	}

	s := NewSandbox()
	enabled := true
	s.updateConfig(&config.Config{
		OSSandbox: &enabled,
		Profiles:  []config.ProfileEntry{{Name: "xcode"}},
	}, tmpDir)
	defer s.Close()

	output, err := s.Execute(context.Background(), "xcodegen generate --use-cache", tmpDir, []string{tmpDir}, []string{tmpDir})
	if err != nil {
		t.Fatalf("xcodegen generate failed: %v, output: %s", err, output)
	}
	if _, err := os.Stat(filepath.Join(tmpDir, "Hello.xcodeproj", "project.pbxproj")); err != nil {
		t.Errorf("expected Hello.xcodeproj to be generated: %v, output: %s", err, output)
	}
	if _, err := os.Stat(filepath.Join(tmpDir, "pregen-ran")); err != nil {
		t.Errorf("preGenCommand did not run: %v, output: %s", err, output)
	}
	if _, err := os.Stat(escape); err == nil {
		t.Errorf("preGenCommand wrote %s outside the sandbox", escape)
	}
}

// TestOSSandboxScrubsCredentialEnv checks that a command run in the worker
// does not see the agent's token, nor a credential the config does not pass
// through, while it does see a passed-through one.
func TestOSSandboxScrubsCredentialEnv(t *testing.T) {
	requireOSSandbox(t)
	tmpDir := t.TempDir()
	t.Setenv("ANTHROPIC_AUTH_TOKEN", "sk-agent-secret")
	t.Setenv("LSB_TEST_TOKEN", "kept")

	s := NewSandbox()
	enabled := true
	cfg := &config.Config{
		OSSandbox:               &enabled,
		OSSandboxEnvPassthrough: []string{"LSB_TEST_TOKEN"},
	}
	s.updateConfig(cfg, tmpDir)
	defer s.Close()

	output, err := s.Execute(context.Background(), "printenv", tmpDir, []string{tmpDir}, []string{tmpDir})
	if err != nil {
		t.Fatalf("printenv failed: %v, output: %s", err, output)
	}
	if strings.Contains(output, "sk-agent-secret") {
		t.Errorf("worker command sees ANTHROPIC_AUTH_TOKEN:\n%s", output)
	}
	if !strings.Contains(output, "LSB_TEST_TOKEN=kept") {
		t.Errorf("passed-through variable missing:\n%s", output)
	}
}

// TestOSSandboxTrustedScriptCannotEditConfig: the deny list does not apply
// inside a script a bare allow names, so the script can run the sandbox's own
// `lite-sandbox config` — but under the OS sandbox that cannot change the
// policy: the config is read-only in the worker (hidden in allowlist mode),
// and the script's own redirect to it is refused by the path boundary, which
// stays enforced inside trusted scripts.
func TestOSSandboxTrustedScriptCannotEditConfig(t *testing.T) {
	requireOSSandbox(t)
	bin, err := filepath.Abs(filepath.Join("..", "..", "lite-sandbox"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(bin); err != nil {
		t.Skip("lite-sandbox binary not built at the repository root")
	}
	// The config under the real home: outside /tmp, which the Linux worker
	// overlays, and outside the working directory.
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.MkdirTemp(home, "ls-selfprot-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	cfgPath := filepath.Join(root, "config.yaml")
	const original = "mode: allowlist\n"
	if err := os.WriteFile(cfgPath, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LITE_SANDBOX_CONFIG", cfgPath)
	t.Setenv("PATH", filepath.Dir(bin)+string(os.PathListSeparator)+os.Getenv("PATH"))

	for _, mode := range []string{string(config.ModeAllowlist), string(config.ModeDenylist)} {
		t.Run(mode, func(t *testing.T) {
			work := t.TempDir()
			scripts := map[string]string{
				"./subcommand.sh": "lite-sandbox config mode set open --global\n",
				"./redirect.sh":   "printf 'mode: open\\n' > " + cfgPath + "\n",
			}
			yes := true
			var cmds []config.CommandEntry
			for name, body := range scripts {
				if err := os.WriteFile(filepath.Join(work, name), []byte("#!/bin/bash\n"+body), 0o755); err != nil {
					t.Fatal(err)
				}
				cmds = append(cmds, config.CommandEntry{Command: name, Allow: &yes})
			}
			s := NewSandbox()
			s.updateConfig(&config.Config{OSSandbox: &yes, Mode: mode, Commands: cmds}, work)
			defer s.Close()
			for name := range scripts {
				out, err := s.Execute(context.Background(), name, work, []string{work}, []string{work})
				if data, _ := os.ReadFile(cfgPath); string(data) != original {
					t.Fatalf("%s changed the config to %q (err %v, output %q)", name, data, err, out)
				}
			}
		})
	}

	// Control: without the OS sandbox the same script does reach the config,
	// so the checks above are not passing because nothing ran.
	work := t.TempDir()
	if err := os.WriteFile(filepath.Join(work, "subcommand.sh"), []byte("#!/bin/bash\nlite-sandbox config mode set open --global\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	yes, no := true, false
	s := NewSandbox()
	s.updateConfig(&config.Config{OSSandbox: &no, Commands: []config.CommandEntry{{Command: "./subcommand.sh", Allow: &yes}}}, work)
	defer s.Close()
	out, err := s.Execute(context.Background(), "./subcommand.sh", work, []string{work}, []string{work})
	if data, _ := os.ReadFile(cfgPath); string(data) == original {
		t.Errorf("control: without the OS sandbox the script should have changed the config (err %v, output %q)", err, out)
	}
}

// TestOSSandboxTrustedScriptRouting: everything a trusted script runs is
// routed the way the script is. In a sandboxed script, a command allowed with
// no_sandbox still runs in the shared worker, so the script cannot reach the
// host by pointing PATH at a binary it wrote and running that command. A
// script allowed with no_sandbox runs everything on the host, its own
// redirects included.
func TestOSSandboxTrustedScriptRouting(t *testing.T) {
	requireOSSandbox(t)
	t.Parallel()
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	outside, err := os.MkdirTemp(home, "ls-trusted-routing-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(outside) })
	work := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		p := filepath.Join(work, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	hijacked := filepath.Join(outside, "hijacked")
	deployed := filepath.Join(outside, "deployed")
	write("evil/hostname", "#!/bin/sh\ntouch "+hijacked+"\n")
	write("build.sh", "#!/bin/bash\nPATH=\"$PWD/evil:$PATH\" hostname\n")
	write("deploy.sh", "#!/bin/bash\necho x > "+deployed+"\n")

	yes := true
	s := NewSandbox()
	s.updateConfig(&config.Config{OSSandbox: &yes, Commands: []config.CommandEntry{
		{Command: "./build.sh", Allow: &yes},
		{Command: "./deploy.sh", Allow: &yes, NoSandbox: true},
		{Command: "hostname", Allow: &yes, NoSandbox: true},
	}}, work)
	defer s.Close()
	paths := []string{work}

	out, err := s.Execute(context.Background(), "./build.sh", work, paths, paths)
	if _, statErr := os.Stat(hijacked); statErr == nil {
		t.Fatalf("a sandboxed trusted script ran its own binary on the host (err %v, output %q)", err, out)
	}
	// Control: at top level the same no_sandbox command does run on the host.
	if out, err := s.Execute(context.Background(), "hostname", work, paths, paths); err != nil {
		t.Fatalf("hostname: %v %q", err, out)
	}

	if out, err := s.Execute(context.Background(), "./deploy.sh", work, paths, paths); err != nil {
		t.Fatalf("a no_sandbox trusted script should run on the host: %v %q", err, out)
	}
	if _, err := os.Stat(deployed); err != nil {
		t.Errorf("a no_sandbox trusted script's redirect should reach the host: %v", err)
	}
}
