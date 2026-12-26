package os_sandbox

import (
	"bufio"
	"context"
	"encoding/gob"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

// gracefulKillTimeout is how long a process is given to exit after a SIGTERM
// before it (and its group) is forcibly SIGKILLed.
const gracefulKillTimeout = 3 * time.Second

// workerLogLevelEnv carries the host's log level to the worker process.
const workerLogLevelEnv = "LITE_SANDBOX_WORKER_LOG_LEVEL"

// hostLogLevel is the lowest level the host's default logger records.
func hostLogLevel(ctx context.Context) slog.Level {
	for _, level := range []slog.Level{slog.LevelDebug, slog.LevelInfo, slog.LevelWarn} {
		if slog.Default().Enabled(ctx, level) {
			return level
		}
	}
	return slog.LevelError
}

// streamChunkSize is the read buffer size used by the stdin/stdout/stderr
// pumps. Each read becomes one gob message, so a larger buffer means fewer
// messages and flushes on high-volume streams. The read buffer is handed
// straight to the encoder: lockedEncoder.send serializes the message fully
// (into the buffered writer, under its lock) before returning, so the buffer is
// free to be reused for the next read.
const streamChunkSize = 64 * 1024

// flowWindow is how many chunks of one execution's stdin, and of its output,
// may be in flight between host and worker before the receiver acknowledges
// one (see execFlow). It bounds what one stalled execution can hold, so that
// neither side's message loop ever waits on it.
const flowWindow = 8

// HostMsgType identifies messages sent from host to worker.
type HostMsgType int

const (
	HostMsgExec      HostMsgType = iota // Start a command (Args, Dir, Env)
	HostMsgStdin                        // Stdin data chunk (Data)
	HostMsgStdinEOF                     // No more stdin
	HostMsgCancel                       // Kill a running command (ID)
	HostMsgOutputAck                    // One stdout/stderr chunk written out; the worker may send another
)

// HostMsg is a message sent from the MCP server to a worker process.
type HostMsg struct {
	ID   uint64
	Type HostMsgType
	Args []string          // For HostMsgExec
	Dir  string            // For HostMsgExec
	Env  map[string]string // For HostMsgExec
	Data []byte            // For HostMsgStdin
	// Deadline, when set, is when the worker kills the command itself
	// (HostMsgExec), whether or not the host's cancel arrives.
	Deadline time.Time
}

// WorkerMsgType identifies messages sent from worker to host.
type WorkerMsgType int

const (
	WorkerMsgReady    WorkerMsgType = iota // Worker ready (startup signal)
	WorkerMsgStdout                        // Stdout data chunk (Data)
	WorkerMsgStderr                        // Stderr data chunk (Data)
	WorkerMsgDone                          // Command finished (ExitCode, Error)
	WorkerMsgStdinAck                      // One stdin chunk written to the command; the host may send another
)

// WorkerMsg is a message sent from a worker process back to the MCP server.
type WorkerMsg struct {
	ID       uint64
	Type     WorkerMsgType
	Data     []byte
	ExitCode int
	Error    string
}

// lockedEncoder wraps a gob.Encoder with a mutex and buffered writer so
// concurrent goroutines can send messages of type T over one stream. Used with
// HostMsg on the host side and WorkerMsg inside the worker.
type lockedEncoder[T any] struct {
	mu  sync.Mutex
	buf *bufio.Writer
	enc *gob.Encoder
}

func newLockedEncoder[T any](w io.Writer) *lockedEncoder[T] {
	buf := bufio.NewWriter(w)
	return &lockedEncoder[T]{buf: buf, enc: gob.NewEncoder(buf)}
}

// send encodes and flushes msg. The lock is held across both, so a message is
// never interleaved with another and msg is fully serialized before send
// returns (callers may reuse any buffer it references afterwards).
func (e *lockedEncoder[T]) send(msg T) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.enc.Encode(msg); err != nil {
		return err
	}
	return e.buf.Flush()
}

// Worker manages a single bwrap sandbox process communicating via gob over stdin/stdout.
// It supports multiplexed concurrent executions via per-execution IDs.
type Worker struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.ReadCloser
	enc    *lockedEncoder[HostMsg]
	dec    *gob.Decoder

	mu   sync.Mutex
	dead bool

	nextID    uint64
	pending   map[uint64]*pendingExec
	pendingMu sync.Mutex
}

// pendingExec is the host side of one execution's flow control (see execFlow).
type pendingExec struct {
	// ch receives the execution's output and done message. The worker sends
	// at most flowWindow output chunks unacknowledged, so with room for those
	// and the done message the dispatcher never waits on a slow reader.
	ch chan WorkerMsg
	// stdinCredits holds the stdin chunks the worker has room for.
	stdinCredits chan struct{}
}

func newPendingExec() *pendingExec {
	p := &pendingExec{
		ch:           make(chan WorkerMsg, flowWindow+1),
		stdinCredits: make(chan struct{}, flowWindow),
	}
	for range flowWindow {
		p.stdinCredits <- struct{}{}
	}
	return p
}

// WorkerOptions configures a sandbox worker's filesystem policy. Both platform
// backends (bwrap mounts on Linux, SBPL rules on macOS) enforce the same
// policy from these fields.
type WorkerOptions struct {
	// WorkDir is the working directory; always writable.
	WorkDir string
	// ExtraBinds are additional writable paths (runtime caches, writable_paths,
	// internal_writable_paths, the worktree parent, the docker proxy socket dir).
	ExtraBinds []string
	// ROBinds are additional read-only paths (internal_readable_paths). Reads
	// inside the sandbox are broadly allowed already, so on Linux these only
	// matter for host paths hidden by the worker's /tmp overlay; on macOS they
	// are a no-op.
	ROBinds []string
	// MaskPaths are made unreachable (e.g. the real Docker daemon socket) so a
	// sandboxed command cannot bypass a broker by reaching the resource directly.
	MaskPaths []string

	// HomeWritable binds the user's home directory writable (denylist mode).
	// Developer tooling writes caches and state all over $HOME; rather than
	// enumerating them, denylist mode accepts broad writes there and relies on
	// DeniedReadPaths/DeniedWritePaths for the paths that matter.
	HomeWritable bool
	// DeniedReadPaths are hidden entirely: a directory becomes an empty,
	// unreadable (mode 000) tmpfs; a file is replaced by an empty mode-000 file.
	// Non-root processes get EACCES, which is a legible, classifiable signal;
	// root sees empty content. On Linux a missing directory entry is created
	// (mode 0700) so it can be masked; a missing file entry is skipped, since
	// bwrap would otherwise create an empty file on the host (see DenyPath).
	// The caller passes the deny list its mode calls for: in every mode the
	// credential masks (the ~/.ssh private keys, and ~/.aws in IMDS broker
	// mode, unless a paths grant lifted them), in denylist mode the full list
	// on top.
	DeniedReadPaths []DenyPath
	// DeniedWritePaths stay readable but are mounted read-only over themselves
	// (bwrap) or denied file-write* (SBPL). Same missing-path handling.
	DeniedWritePaths []DenyPath

	// HideDirs are directories whose contents are hidden except for what the
	// other fields expose inside them: WorkDir, ExtraBinds, ROBinds, and the
	// worker binary. On Linux each becomes an empty tmpfs, the binds are
	// mounted on top, and the tmpfs is then remounted read-only, so a hidden
	// path reads as missing (ENOENT) and nothing new can be created beside the
	// binds; on macOS reads under it are denied (EPERM) except for the binds
	// and the metadata of their ancestors. A directory that a bind (or
	// WorkDir) contains, or that does not exist, is not hidden. Deny-list
	// entries and socket masks that end up hidden are dropped, since there is
	// nothing left to mask. The caller passes $HOME (allowlist mode) and the
	// user's runtime directory, so that the code a command runs — a
	// dependency's install script, a test — cannot read credentials the
	// static checks never see it open.
	HideDirs []string
	// DenyKeychain (macOS) denies lookups of the keychain daemon
	// (com.apple.securityd.xpc), so the data protection keychain cannot be
	// queried. The file-based login keychain is read by the client itself,
	// from ~/Library/Keychains, which the caller hides (HideDirs) or
	// read-denies alongside. Ignored on Linux, where the Secret Service is
	// reached through the session D-Bus in the runtime directory (HideDirs).
	DenyKeychain bool
	// DenyPreferences (macOS) denies lookups of the preferences daemons
	// (PreferencesMachServices). cfprefsd reads and writes the plists in
	// ~/Library/Preferences on its client's behalf, so a command that can
	// reach it writes the host's preferences (`defaults write`) where it
	// cannot write itself, and reads them where they are hidden. The caller
	// sets it unless the worker may write ~/Library/Preferences anyway.
	// Ignored on Linux, which has no such daemon.
	DenyPreferences bool
	// MaskDirs are directories made unreachable as a whole: nothing inside
	// can be read, written, or connected to. They hold the coding agents'
	// control sockets (Claude Code's /tmp/cc-socks): a command must neither
	// drive a session through one nor replace one with its own. A directory
	// that does not exist is left alone on Linux (bubblewrap would create it
	// on the host); sandbox-exec denies it either way.
	MaskDirs []string

	// Env is the worker process's environment, which the commands it runs
	// inherit unless their exec request carries one. nil means the server's
	// own (os.Environ()).
	Env []string
}

// KeychainMachServices are the mach services DenyKeychain denies: the
// keychain daemon behind SecItem (the data protection keychain). Not
// com.apple.SecurityServer or trustd, which certificate verification uses.
var KeychainMachServices = []string{"com.apple.securityd.xpc"}

// PreferencesMachServices are the mach services DenyPreferences denies:
// cfprefsd's per-user agent (the user's own domains, ~/Library/Preferences)
// and its daemon (the system and any-user domains).
var PreferencesMachServices = []string{"com.apple.cfprefsd.agent", "com.apple.cfprefsd.daemon"}

// existingDirs keeps the paths that are existing directories.
func existingDirs(paths []string) []string {
	var out []string
	for _, p := range paths {
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			out = append(out, p)
		}
	}
	return out
}

// DenyPath is one deny-list entry with its expected kind, which decides what
// happens when the path does not exist at worker start: bubblewrap can only
// overlay an existing mount point and creates a missing one on the host, so a
// missing directory is created up front (harmless, then masked) while a
// missing file is left alone — an empty ~/.bash_profile appearing on the host
// would change the user's shell. sandbox-exec needs neither: its deny rules
// apply to paths whether or not they exist.
type DenyPath struct {
	Path string
	Dir  bool
}

// prepareDenyPaths sorts entries into the existing directories and files that
// can be overlaid, creating missing directories, and returns the missing
// files that cannot be protected on this backend.
func prepareDenyPaths(entries []DenyPath) (dirs, files, missing []string) {
	for _, e := range entries {
		fi, err := os.Stat(e.Path)
		switch {
		case err == nil && fi.IsDir():
			dirs = append(dirs, e.Path)
		case err == nil:
			files = append(files, e.Path)
		case e.Dir:
			if err := os.MkdirAll(e.Path, 0o700); err != nil {
				missing = append(missing, e.Path)
				continue
			}
			dirs = append(dirs, e.Path)
		default:
			missing = append(missing, e.Path)
		}
	}
	return dirs, files, missing
}

// MissingDenyFiles reports which file entries in the deny lists do not exist and
// so cannot be masked by the Linux backend until they do. Used by `config mode
// show` to make the gap visible.
func MissingDenyFiles(entries []DenyPath) []string {
	var out []string
	for _, e := range entries {
		if e.Dir {
			continue
		}
		if _, err := os.Stat(e.Path); err != nil {
			out = append(out, e.Path)
		}
	}
	return out
}

// StartWorker starts a new sandbox worker process.
// The worker runs the "lite-sandbox sandbox-worker" subcommand inside a platform-specific sandbox.
// On Linux, this uses bwrap. On macOS, this uses sandbox-exec with SBPL profiles.
// See WorkerOptions for the filesystem policy.
func StartWorker(ctx context.Context, opts WorkerOptions) (*Worker, error) {
	workDir := opts.WorkDir
	extraBinds := opts.ExtraBinds
	roBinds := opts.ROBinds
	maskPaths := opts.MaskPaths

	// Find our own binary path to pass to the sandbox
	self, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("failed to get executable path: %w", err)
	}

	// If running from a test binary, try to find the actual binary
	baseName := filepath.Base(self)
	isTestBinary := baseName != "lite-sandbox" && (filepath.Ext(self) == ".test" || filepath.Ext(baseName) == ".test")
	if isTestBinary {
		// Look for lite-sandbox next to the test's working directory, then two
		// levels up (for tests in tool/bash_sandboxed).
		found := ""
		if cwd, err := os.Getwd(); err == nil {
			for _, candidate := range []string{
				filepath.Join(cwd, "lite-sandbox"),
				filepath.Join(cwd, "../..", "lite-sandbox"),
			} {
				if _, err := os.Stat(candidate); err == nil {
					found = candidate
					break
				}
			}
		}
		if found == "" {
			return nil, fmt.Errorf("lite-sandbox binary not found (required for OS sandbox tests, run 'go build -o lite-sandbox' first)")
		}
		self = found
	}

	// Resolve symlinks in workDir (e.g., /tmp might be a symlink)
	realWorkDir, err := filepath.EvalSymlinks(workDir)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve workDir symlinks: %w", err)
	}

	// Ensure workDir exists
	if err := os.MkdirAll(realWorkDir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create workDir: %w", err)
	}

	slog.InfoContext(ctx, "starting worker", "binary", self, "workDir", realWorkDir, "platform", runtime.GOOS)

	// Platform-specific sandbox command setup
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "linux":
		// Create runtime bind dirs up front and keep the ones that exist; a
		// path we can't create can't be bind-mounted, so drop it.
		var binds []string
		for _, path := range extraBinds {
			if err := os.MkdirAll(path, 0755); err != nil {
				slog.WarnContext(ctx, "failed to create runtime bind path", "path", path, "error", err)
				continue
			}
			binds = append(binds, path)
		}

		// Read-only binds must exist to be mountable, but are not created: a
		// missing internal_readable_paths entry is the user's to fix, not ours
		// to materialize.
		var roMounts []string
		for _, path := range roBinds {
			if _, err := os.Stat(path); err != nil {
				slog.WarnContext(ctx, "skipping missing read-only bind path", "path", path, "error", err)
				continue
			}
			roMounts = append(roMounts, path)
		}

		var homeDir string
		if opts.HomeWritable {
			if home, err := os.UserHomeDir(); err == nil {
				if real, err := filepath.EvalSymlinks(home); err == nil {
					home = real
				}
				if err := os.MkdirAll(home, 0755); err == nil {
					homeDir = home
				}
			}
		}

		// Hidden directories: everything exposed shows through, the worker
		// binary included (bwrap starts it inside the sandbox). What is
		// hidden needs no mask, and a mask there would create its mount
		// point in the hidden tmpfs (and a missing deny-listed directory on
		// the host).
		hp := newHidePlan(opts.HideDirs, append(append([]string{realWorkDir, homeDir}, binds...), roMounts...))
		if hp.hidden(self) {
			roMounts = append(roMounts, self)
			hp.exposed = append(hp.exposed, withResolved(self)...)
		}

		// The deny-list and socket masks are applied last (see buildBwrapArgs)
		// so an overlapping writable bind cannot re-expose them.
		plan := bwrapPlan{
			self:      self,
			workDir:   realWorkDir,
			binds:     binds,
			roBinds:   roMounts,
			homeDir:   homeDir,
			hideDirs:  hp.dirs,
			maskPaths: hp.visiblePaths(maskPaths),
			maskFile:  maskSourceFile(),
		}
		// Deny lists: a directory and a file are masked differently, and only an
		// existing path can be overlaid (see DenyPath for what happens to a
		// missing one).
		readDirs, readFiles, missingRead := prepareDenyPaths(hp.visibleDeny(opts.DeniedReadPaths))
		plan.deniedReadDirs = append(readDirs, existingDirs(hp.visiblePaths(opts.MaskDirs))...)
		plan.deniedReadFiles = readFiles
		writeDirs, writeFiles, missingWrite := prepareDenyPaths(hp.visibleDeny(opts.DeniedWritePaths))
		plan.deniedWritePaths = append(writeDirs, writeFiles...)
		if n := len(missingRead) + len(missingWrite); n > 0 {
			slog.WarnContext(ctx, "deny-list files that do not exist are not masked until created", "read", missingRead, "write", missingWrite)
		}
		args := buildBwrapArgs(plan)
		cmd = exec.CommandContext(ctx, "bwrap", args...)

	case "darwin":
		// Build sandbox-exec command
		// Generate SBPL profile that allows read-only root and writable workDir + extraBinds.
		// roBinds and the worker binary only matter inside hidden directories,
		// where they are the reads allowed back.
		hp := newHidePlan(opts.HideDirs, append(append([]string{realWorkDir, self}, extraBinds...), roBinds...))
		profile := generateSBPLProfile(realWorkDir, extraBinds, maskPaths, sbplDenylist{
			homeWritable:     opts.HomeWritable,
			deniedReadPaths:  denyPathStrings(opts.DeniedReadPaths),
			deniedWritePaths: denyPathStrings(opts.DeniedWritePaths),
			hideDirs:         hp.dirs,
			visible:          hp.exposed,
			denyKeychain:     opts.DenyKeychain,
			denyPreferences:  opts.DenyPreferences,
			maskDirs:         opts.MaskDirs,
		})

		// sandbox-exec -p <profile> <binary> <args>
		cmd = exec.CommandContext(ctx, "sandbox-exec", "-p", profile, self, "sandbox-worker")
		cmd.Dir = realWorkDir

	default:
		return nil, fmt.Errorf("os sandbox not supported on %s", runtime.GOOS)
	}

	cmd.Stderr = os.Stderr // Pass through stderr for worker logs
	// The worker logs at the host's level, so its INFO lines stay out of an
	// interactive shell's terminal unless asked for (--log-level).
	env := opts.Env
	if env == nil {
		env = os.Environ()
	}
	cmd.Env = append(env[:len(env):len(env)], workerLogLevelEnv+"="+hostLogLevel(ctx).String())

	cmd.SysProcAttr = workerProcAttr()

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("failed to create stdin pipe: %w", err)
	}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		stdin.Close()
		return nil, fmt.Errorf("failed to create stdout pipe: %w", err)
	}

	// Started and registered under workerStarts, so a reader holding it
	// (WithWorkerPIDs) never sees the worker's process unregistered.
	workerStarts.Lock()
	err = cmd.Start()
	if err == nil {
		liveWorkers.Store(cmd.Process.Pid, struct{}{})
	}
	workerStarts.Unlock()
	if err != nil {
		stdin.Close()
		stdout.Close()
		return nil, fmt.Errorf("failed to start sandbox: %w", err)
	}

	slog.InfoContext(ctx, "started sandbox worker", "platform", runtime.GOOS, "pid", cmd.Process.Pid)

	bufStdout := bufio.NewReader(stdout)

	w := &Worker{
		cmd:     cmd,
		stdin:   stdin,
		stdout:  stdout,
		enc:     newLockedEncoder[HostMsg](stdin),
		dec:     gob.NewDecoder(bufStdout),
		pending: make(map[uint64]*pendingExec),
	}

	// Wait for ready signal from worker
	var ready WorkerMsg
	if err := w.dec.Decode(&ready); err != nil {
		w.Close()
		return nil, fmt.Errorf("failed to receive ready signal: %w", err)
	}
	if ready.Type != WorkerMsgReady {
		w.Close()
		return nil, fmt.Errorf("expected ready signal, got type %d", ready.Type)
	}

	slog.InfoContext(ctx, "worker ready", "pid", cmd.Process.Pid)

	// Start the dispatcher goroutine to route incoming messages to pending executions.
	go w.runDispatcher()

	return w, nil
}

// workerProcAttr puts the worker in a session of its own, which also makes it
// lead its own process group. The new session has no controlling terminal, so
// nothing in the sandbox can open /dev/tty: a password or host-key prompt
// (ssh, git) fails at once instead of waiting on a terminal no one is watching
// (or being stopped by SIGTTIN for reading it from a background group), and
// nothing can write to the agent's terminal or inject input into it. The
// process group is what makes the macOS seatbelt "(deny signal (target
// others))" rule meaningful — sandbox-spawned processes share it while the
// host MCP process does not — and it lets Close() signal the whole group to
// reap leaked background processes.
func workerProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setsid: true}
}

// bwrapPlan is the input to buildBwrapArgs: everything the mount layout
// depends on, already existence-filtered and symlink-resolved by StartWorker.
type bwrapPlan struct {
	self    string
	workDir string
	// binds are writable, roBinds read-only (both bind-mounted over themselves).
	binds, roBinds []string
	// homeDir, when set, is bound writable before every other bind (denylist
	// mode). Empty in allowlist mode.
	homeDir string
	// hideDirs become empty tmpfs mounts before every bind, and are
	// remounted read-only after all of them (see WorkerOptions.HideDirs).
	hideDirs []string
	// Masks, applied last so no bind can re-expose them.
	maskPaths        []string // --ro-bind /dev/null <socket>
	deniedReadDirs   []string // --perms 000 --tmpfs <dir> (~/.aws in IMDS mode among them)
	deniedReadFiles  []string // --ro-bind <maskFile> <file> (SSH private keys among them)
	deniedWritePaths []string // --ro-bind <p> <p>, before the read masks
	// maskFile is the source bound over masked files: an empty mode-000 file
	// (see maskSourceFile), or /dev/null when one cannot be created.
	maskFile string
}

// buildBwrapArgs assembles the ordered bwrap argument list for the Linux
// sandbox worker.
//
// Order matters: bwrap applies mounts in sequence and the last overlapping
// mount wins. All writable and read-only binds come first, and every mask
// (credentials, deny lists, broker sockets) is emitted AFTER them. If a mask
// were emitted before a bind that overlaps it (e.g. workDir under $HOME, a
// writable_paths entry of "~", or $HOME itself in denylist mode), the later
// bind would override the mask and re-expose the secret.
//
// Layout:
//   - --ro-bind / / : read-only root filesystem
//   - --tmpfs /tmp : writable /tmp (Go and other tools need it for build cache)
//   - --perms 0755 --tmpfs <dir> : hidden directories ($HOME in allowlist mode,
//     the user's runtime dir), emptied before the binds below re-expose the
//     granted paths inside them
//   - --bind <home> <home> : writable home directory (denylist mode only)
//   - --ro-bind <path> <path> : read-only internal_readable_paths (mostly
//     relevant for host paths the /tmp tmpfs would otherwise hide)
//   - --bind <path> <path> : writable runtime/config directories
//   - --bind <workDir> <workDir> : writable working directory (overrides the
//     /tmp tmpfs when workDir is under /tmp, e.g. in tests)
//   - --ro-bind <p> <p> : write-denied paths (readable, not modifiable)
//   - --perms 000 --tmpfs <dir> : read-denied directories (~/.aws in IMDS
//     broker mode among them, in every mode)
//   - --ro-bind <maskFile> <file> : read-denied files (each SSH private key
//     among them, in every mode)
//   - --ro-bind /dev/null <socket> : mask broker sockets (e.g. the real
//     Docker daemon socket)
//   - --remount-ro <dir> : the hidden directories' tmpfs, now that bwrap has
//     created the mount points the binds need in it; a remount does not
//     recurse, so the binds keep their own flags
//   - --dev /dev / --proc /proc : fresh devtmpfs and procfs
//   - --unshare-all --share-net : isolate everything but the network
//   - --die-with-parent : the worker dies with the MCP server
func buildBwrapArgs(p bwrapPlan) []string {
	args := []string{
		"--ro-bind", "/", "/",
		"--tmpfs", "/tmp",
	}
	for _, dir := range p.hideDirs {
		args = append(args, "--perms", "0755", "--tmpfs", dir)
	}
	if p.homeDir != "" {
		args = append(args, "--bind", p.homeDir, p.homeDir)
	}

	// Writable and read-only binds first, so the masks below can override any
	// overlap — an internal_readable_paths entry covering ~/.ssh or ~/.aws must
	// not re-expose the masked secrets.
	for _, path := range p.roBinds {
		args = append(args, "--ro-bind", path, path)
	}
	for _, path := range p.binds {
		args = append(args, "--bind", path, path)
	}
	args = append(args, "--bind", p.workDir, p.workDir)

	// Write-denied paths: read-only over themselves. These precede the read
	// masks so a read-denied file inside a write-denied directory (an SSH key
	// under ~/.ssh) ends up masked, not merely read-only.
	for _, path := range p.deniedWritePaths {
		args = append(args, "--ro-bind", path, path)
	}

	maskFile := p.maskFile
	if maskFile == "" {
		maskFile = "/dev/null"
	}
	// Deny-list and socket masks last: no later mount may override them.
	for _, dir := range p.deniedReadDirs {
		args = append(args, "--perms", "000", "--tmpfs", dir)
	}
	for _, file := range p.deniedReadFiles {
		args = append(args, "--ro-bind", maskFile, file)
	}
	for _, m := range p.maskPaths {
		args = append(args, "--ro-bind", "/dev/null", m)
	}
	for _, dir := range p.hideDirs {
		args = append(args, "--remount-ro", dir)
	}

	args = append(args,
		"--dev", "/dev",
		"--proc", "/proc",
		"--unshare-all",
		"--share-net",
		"--die-with-parent",
		"--chdir", p.workDir,
		"--",
		p.self, "sandbox-worker",
	)
	return args
}

// maskSourceFile returns the path of an empty, mode-000 file to bind over
// masked files. Unlike /dev/null it yields EACCES to a non-root reader, which
// is both a clearer error for the agent's tools and a signal that can be
// attributed to the sandbox. Falls back to /dev/null if it cannot be created.
func maskSourceFile() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		return "/dev/null"
	}
	path := filepath.Join(dir, "lite-sandbox", "mask-empty")
	// Lstat: the cache directory is write-denied in denylist mode, but never
	// follow a symlink here regardless — the mask must be a file we created.
	if fi, err := os.Lstat(path); err == nil && fi.Mode().IsRegular() && fi.Size() == 0 && fi.Mode().Perm() == 0 {
		return path
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return "/dev/null"
	}
	// Recreate so the content is certainly empty, then drop every permission.
	_ = os.Remove(path)
	if err := os.WriteFile(path, nil, 0600); err != nil {
		return "/dev/null"
	}
	if err := os.Chmod(path, 0); err != nil {
		return "/dev/null"
	}
	return path
}

// sbplDenylist carries the deny-list filesystem policy into the SBPL profile
// generator: the home posture and read-denied paths of denylist mode, and the
// every-mode credential masks in deniedReadPaths.
type sbplDenylist struct {
	homeWritable     bool
	deniedReadPaths  []string
	deniedWritePaths []string
	// hideDirs are read-denied but for the visible paths inside them, which
	// are allowed back (see WorkerOptions.HideDirs).
	hideDirs []string
	visible  []string
	// denyKeychain denies the keychain daemon's mach services.
	denyKeychain bool
	// denyPreferences denies the preferences daemons' mach services.
	denyPreferences bool
	// maskDirs are denied reads, writes and connections throughout.
	maskDirs []string
}

// generateSBPLProfile generates a Scheme-based sandbox profile for macOS sandbox-exec.
// The profile allows read-only access to the entire filesystem, but restricts writes
// to specific directories (workDir, extraBinds, and system temp directories).
// The credential masks (SSH private keys, ~/.aws in IMDS broker mode) come
// through dl.deniedReadPaths, in every mode.
func generateSBPLProfile(workDir string, extraBinds []string, maskPaths []string, dl sbplDenylist) string {
	var sb strings.Builder

	sb.WriteString("(version 1)\n")
	sb.WriteString("(allow default)\n")

	// Hidden directories: reads denied, then allowed back for the visible
	// paths inside them, along with the metadata of their ancestors up to
	// the hidden directory (getcwd and realpath stat each component). Last
	// matching rule wins, so the masks and deny lists below still apply
	// inside a visible path.
	for _, d := range dl.hideDirs {
		sb.WriteString(fmt.Sprintf("(deny file-read* (subpath \"%s\"))\n", d))
	}
	seenAncestor := make(map[string]bool)
	for _, v := range dl.visible {
		for _, d := range dl.hideDirs {
			if !within(v, d) {
				continue
			}
			for _, a := range ancestorsWithin(v, d) {
				if !seenAncestor[a] {
					seenAncestor[a] = true
					sb.WriteString(fmt.Sprintf("(allow file-read-metadata (literal \"%s\"))\n", a))
				}
			}
			sb.WriteString(fmt.Sprintf("(allow file-read* (subpath \"%s\"))\n", v))
			break
		}
	}

	// Mask broker sockets (e.g. the real Docker daemon socket): deny both file
	// access and outbound connection so a sandboxed command can only reach the
	// proxy, not the underlying socket directly. The connection deny follows
	// the network allow below, which would otherwise win.
	for _, p := range maskPaths {
		sb.WriteString(fmt.Sprintf("(deny file-read* file-write* (literal \"%s\"))\n", p))
	}

	// Read-denied paths are hidden outright (must come after allow default):
	// the credential masks in every mode, the rest of the deny list in
	// denylist mode. Seatbelt matches on the real path, so emit the
	// symlink-resolved form too.
	for _, p := range dl.deniedReadPaths {
		for _, rp := range withResolved(p) {
			sb.WriteString(fmt.Sprintf("(deny file-read* (%s \"%s\"))\n", sbplScope(rp), rp))
		}
	}

	// Confine writes to the allowed subpaths below. Without this catch-all deny
	// the leading "(allow default)" would permit writes everywhere the OS itself
	// allows (e.g. the user's home directory), contradicting the documented
	// policy that only the working directory, extra binds, and temp dirs are
	// writable. SBPL applies the last matching rule, so this deny is overridden
	// by the specific "(allow file-write* ...)" rules that follow.
	sb.WriteString("(deny file-write* (subpath \"/\"))\n")

	// Allow write access to workDir and its resolved path
	sb.WriteString(fmt.Sprintf("(allow file-write* (subpath \"%s\"))\n", workDir))

	// If workDir is a symlink, also allow the resolved path
	if resolvedWorkDir, err := filepath.EvalSymlinks(workDir); err == nil && resolvedWorkDir != workDir {
		sb.WriteString(fmt.Sprintf("(allow file-write* (subpath \"%s\"))\n", resolvedWorkDir))
	}

	// Allow write access to extra bind paths (e.g., GOPATH, configured
	// writable_paths). As with workDir, Seatbelt enforces on the real path, so
	// emit the symlink-resolved path too — otherwise a write to a symlinked bind
	// (e.g. an fvm-managed SDK dir) is denied even though the rule "looks" right.
	for _, path := range extraBinds {
		sb.WriteString(fmt.Sprintf("(allow file-write* (subpath \"%s\"))\n", path))
		if resolved, err := filepath.EvalSymlinks(path); err == nil && resolved != path {
			sb.WriteString(fmt.Sprintf("(allow file-write* (subpath \"%s\"))\n", resolved))
		}
	}

	// Allow write access to system temp directories
	// /private/tmp is the canonical path, but allow both /tmp and /private/tmp
	sb.WriteString("(allow file-write* (subpath \"/tmp\"))\n")
	sb.WriteString("(allow file-write* (subpath \"/private/tmp\"))\n")
	sb.WriteString("(allow file-write* (subpath \"/private/var/tmp\"))\n")

	// Allow write access to /var/folders (macOS user temp directories)
	// This is where TMPDIR points to on macOS and where Go creates build caches
	sb.WriteString("(allow file-write* (subpath \"/var/folders\"))\n")
	sb.WriteString("(allow file-write* (subpath \"/private/var/folders\"))\n")

	// Allow write access to /dev for standard streams
	sb.WriteString("(allow file-write* (subpath \"/dev\"))\n")

	// Denylist mode: the home directory is writable, then the write-denied
	// paths are carved back out. Last matching rule wins, so the denies must
	// follow the home allow.
	if dl.homeWritable {
		if home, err := os.UserHomeDir(); err == nil {
			for _, h := range withResolved(home) {
				sb.WriteString(fmt.Sprintf("(allow file-write* (subpath \"%s\"))\n", h))
			}
		}
	}
	for _, p := range dl.deniedWritePaths {
		for _, rp := range withResolved(p) {
			sb.WriteString(fmt.Sprintf("(deny file-write* (%s \"%s\"))\n", sbplScope(rp), rp))
		}
	}
	// A hidden path must not be writable either: the host user would read a
	// planted ~/.aws/config or ~/.claude.json later even though nothing inside
	// the sandbox can. Likewise the broker sockets, which may live under $HOME
	// (Docker Desktop, Colima) and were only denied before the home allow.
	for _, p := range dl.deniedReadPaths {
		for _, rp := range withResolved(p) {
			sb.WriteString(fmt.Sprintf("(deny file-write* (%s \"%s\"))\n", sbplScope(rp), rp))
		}
	}
	if dl.homeWritable {
		for _, p := range maskPaths {
			sb.WriteString(fmt.Sprintf("(deny file-write* (literal \"%s\"))\n", p))
		}
	}
	// Masked directories (the agents' socket directories in /tmp), after
	// every write allow above so the temp directories' cannot re-open them.
	// Connections are denied after the network allow below.
	for _, d := range dl.maskDirs {
		for _, rd := range withResolved(d) {
			sb.WriteString(fmt.Sprintf("(deny file-read* file-write* (subpath \"%s\"))\n", rd))
		}
	}

	// Allow process execution
	sb.WriteString("(allow process-exec (subpath \"/\"))\n")
	sb.WriteString("(allow process-fork)\n")

	// Allow network access
	sb.WriteString("(allow network*)\n")
	// ...but not to the masked sockets and directories: last match wins, so
	// the denies must follow the allow.
	for _, p := range maskPaths {
		sb.WriteString(fmt.Sprintf("(deny network-outbound (literal \"%s\"))\n", p))
	}
	for _, d := range dl.maskDirs {
		for _, rd := range withResolved(d) {
			sb.WriteString(fmt.Sprintf("(deny network-outbound (subpath \"%s\"))\n", rd))
		}
	}
	// A read-denied path's sockets too: Seatbelt checks a connection to a
	// unix socket as network-outbound, which the file-read deny above does
	// not cover, so a socket inside a hidden path (the agent-browser
	// daemons' in a grant scoped to agent-browser, gpg-agent's in ~/.gnupg)
	// would otherwise stay reachable. (On Linux the path's mask hides it.)
	for _, p := range dl.deniedReadPaths {
		for _, rp := range withResolved(p) {
			sb.WriteString(fmt.Sprintf("(deny network-outbound (%s \"%s\"))\n", sbplScope(rp), rp))
		}
	}

	// Allow mach lookups (required for macOS services)
	sb.WriteString("(allow mach-lookup)\n")

	// The keychain daemon, after the allow above (last match wins): with
	// ~/Library/Keychains hidden the login keychain cannot be opened, and
	// this keeps SecItem from querying the data protection keychain on the
	// command's behalf.
	if dl.denyKeychain {
		for _, svc := range KeychainMachServices {
			sb.WriteString(fmt.Sprintf("(deny mach-lookup (global-name \"%s\"))\n", svc))
		}
	}
	// The preferences daemons: cfprefsd writes ~/Library/Preferences for its
	// client, outside the write rules above.
	if dl.denyPreferences {
		for _, svc := range PreferencesMachServices {
			sb.WriteString(fmt.Sprintf("(deny mach-lookup (global-name \"%s\"))\n", svc))
		}
	}

	// Restrict signaling so kill/pkill cannot reach host processes. The SBPL
	// signal operation classifies targets as self, pgrp (same process group), or
	// others (everything else). The worker is started in its own process group
	// (workerProcAttr), so denying "others" confines signals to the processes this
	// sandbox spawned while leaving self/pgrp (allowed by "allow default") intact.
	sb.WriteString("(deny signal (target others))\n")

	// Allow sysctl reads (required for many tools)
	sb.WriteString("(allow sysctl-read)\n")

	return sb.String()
}

func denyPathStrings(entries []DenyPath) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Path)
	}
	return out
}

// sbplScope returns the SBPL path filter for p: "subpath" for a directory (or
// a path that does not exist yet), "literal" for a file.
func sbplScope(p string) string {
	if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
		return "literal"
	}
	return "subpath"
}

// withResolved returns p and, when it differs, its symlink-resolved form.
func withResolved(p string) []string {
	if r, err := filepath.EvalSymlinks(p); err == nil && r != p {
		return []string{p, r}
	}
	return []string{p}
}

// Exec runs a command in the worker, streaming stdin/stdout/stderr.
// Multiple Exec calls may run concurrently; each gets a unique ID for multiplexing.
// stdin, stdout, stderr may be nil.
// Returns the command exit code and any protocol error.
func (w *Worker) Exec(ctx context.Context, args []string, dir string, env map[string]string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	w.mu.Lock()
	if w.dead {
		w.mu.Unlock()
		return 1, fmt.Errorf("worker is dead")
	}
	if w.cmd.ProcessState != nil {
		w.dead = true
		w.mu.Unlock()
		return 1, fmt.Errorf("worker process has exited")
	}
	w.mu.Unlock()

	// Generate unique ID and register the execution.
	p := newPendingExec()
	w.pendingMu.Lock()
	id := w.nextID
	w.nextID++
	w.pending[id] = p
	w.pendingMu.Unlock()

	slog.DebugContext(ctx, "sending exec to worker", "args", args, "id", id)

	// Send exec message via locked encoder (safe for concurrent callers). The
	// context's deadline goes along, so the worker enforces it on its own.
	deadline, _ := ctx.Deadline()
	if err := w.enc.send(HostMsg{ID: id, Type: HostMsgExec, Args: args, Dir: dir, Env: env, Deadline: deadline}); err != nil {
		w.pendingMu.Lock()
		delete(w.pending, id)
		w.pendingMu.Unlock()
		w.mu.Lock()
		w.dead = true
		w.mu.Unlock()
		return 1, fmt.Errorf("failed to send exec: %w", err)
	}

	// Pump stdin in a background goroutine. A terminal is never passed to the
	// worker: its commands are detached from the host's terminal entirely (see
	// StartWorker), so they read no input from it — an interactive shell's
	// stdin ends for them at once.
	if isTerminal(stdin) {
		stdin = nil
	}
	cmdDone := make(chan struct{})
	stdinDone := make(chan error, 1)
	go func() {
		stdinDone <- w.pumpStdinForID(id, stdin, p.stdinCredits, cmdDone)
	}()

	// Cancellation is sent from its own goroutine: the loop below can be held
	// up writing to stdout (a pipeline stage that is not reading), and the
	// worker owns the process, so cancellation must round-trip through it.
	stopCancel := context.AfterFunc(ctx, func() {
		_ = w.enc.send(HostMsg{ID: id, Type: HostMsgCancel})
	})

	// Read responses until WorkerMsgDone (channel closed by dispatcher),
	// acknowledging each output chunk once written so the worker sends more.
	// A failed write means the reader is gone (`yes | head -1` once head has
	// exited): the command is cancelled, standing in for the SIGPIPE it would
	// get writing to the pipe itself, rather than running until the timeout.
	var exitCode int
	var execErr error
	broken := false
	for msg := range p.ch {
		switch msg.Type {
		case WorkerMsgStdout, WorkerMsgStderr:
			out := stdout
			if msg.Type == WorkerMsgStderr {
				out = stderr
			}
			if out != nil && len(msg.Data) > 0 && !broken {
				if _, err := out.Write(msg.Data); err != nil {
					broken = true
					_ = w.enc.send(HostMsg{ID: id, Type: HostMsgCancel})
				}
			}
			_ = w.enc.send(HostMsg{ID: id, Type: HostMsgOutputAck})
		case WorkerMsgDone:
			exitCode = msg.ExitCode
			if msg.Error != "" {
				execErr = fmt.Errorf("%s", msg.Error)
			}
		}
	}
	stopCancel()

	// The command is done: stop the pump if it is waiting for a credit, then
	// wait for it.
	close(cmdDone)
	if pumpErr := <-stdinDone; pumpErr != nil && execErr == nil {
		execErr = pumpErr
	}

	return exitCode, execErr
}

// pumpStdinForID reads from r in streamChunkSize chunks and sends them to the
// worker with the given ID, each against a credit from credits, then sends
// HostMsgStdinEOF. If r is nil, only the EOF is sent. It stops early, without
// the EOF, if cmdDone is closed while it waits for a credit.
func (w *Worker) pumpStdinForID(id uint64, r io.Reader, credits <-chan struct{}, cmdDone <-chan struct{}) error {
	if r != nil {
		buf := make([]byte, streamChunkSize)
		for {
			n, err := r.Read(buf)
			if n > 0 {
				select {
				case <-credits:
				case <-cmdDone:
					return nil
				}
				if encErr := w.enc.send(HostMsg{ID: id, Type: HostMsgStdin, Data: buf[:n]}); encErr != nil {
					return fmt.Errorf("failed to send stdin chunk: %w", encErr)
				}
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				return fmt.Errorf("stdin read error: %w", err)
			}
		}
	}
	if err := w.enc.send(HostMsg{ID: id, Type: HostMsgStdinEOF}); err != nil {
		return fmt.Errorf("failed to send stdin EOF: %w", err)
	}
	return nil
}

// runDispatcher continuously reads WorkerMsg from the decoder and routes each message
// to the appropriate pending execution. It must never wait on one execution,
// since every other execution's messages come through it too (see execFlow). On decode error, all pending channels
// receive a synthetic done-with-error message and are closed.
func (w *Worker) runDispatcher() {
	for {
		var msg WorkerMsg
		if err := w.dec.Decode(&msg); err != nil {
			w.mu.Lock()
			w.dead = true
			w.mu.Unlock()

			// Drain all pending channels with a synthetic error.
			w.pendingMu.Lock()
			for _, p := range w.pending {
				p.ch <- WorkerMsg{Type: WorkerMsgDone, ExitCode: 1, Error: "worker connection lost: " + err.Error()}
				close(p.ch)
			}
			w.pending = make(map[uint64]*pendingExec)
			w.pendingMu.Unlock()
			return
		}

		w.pendingMu.Lock()
		p, ok := w.pending[msg.ID]
		if ok && msg.Type == WorkerMsgDone {
			delete(w.pending, msg.ID)
		}
		w.pendingMu.Unlock()
		if !ok {
			continue
		}

		if msg.Type == WorkerMsgStdinAck {
			select {
			case p.stdinCredits <- struct{}{}:
			default:
			}
			continue
		}
		// Never waits: see pendingExec.ch.
		p.ch <- msg
		if msg.Type == WorkerMsgDone {
			close(p.ch)
		}
	}
}

// Close terminates the worker process.
func (w *Worker) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.dead {
		return nil
	}

	w.dead = true

	if w.cmd.Process != nil {
		pid := w.cmd.Process.Pid
		// The worker leads its own process group (workerProcAttr). Signal the
		// whole group so any background processes it spawned (e.g. servers) are
		// torn down too, not just the worker leader. Give them a grace period to
		// exit cleanly on SIGTERM, then SIGKILL whatever is left.
		_ = syscall.Kill(-pid, syscall.SIGTERM)

		done := make(chan struct{})
		go func() {
			w.cmd.Wait() // Reap the process
			close(done)
		}()

		select {
		case <-done:
		case <-time.After(gracefulKillTimeout):
			_ = syscall.Kill(-pid, syscall.SIGKILL)
			_ = w.cmd.Process.Kill()
			<-done
		}
		liveWorkers.Delete(pid)
	}

	w.stdin.Close()
	w.stdout.Close()

	return nil
}

// liveWorkers holds the PID of every worker process this process started
// and has not yet reaped, as the process directly below this one (bwrap's
// outer process on Linux, the sandbox-exec'd worker on macOS).
var liveWorkers sync.Map // int -> struct{}

// Pid returns the PID of the worker's top process: bwrap's outer process on
// Linux, the worker itself on macOS.
func (w *Worker) Pid() int {
	return w.cmd.Process.Pid
}

// workerStarts is held while a worker is started and registered.
var workerStarts sync.RWMutex

// WithWorkerPIDs calls f with the PIDs (as Pid reports them) of every worker
// this process has started and not yet closed, holding off new workers until
// f returns, so a process table f reads holds no worker it is not told of.
func WithWorkerPIDs(f func(pids []int) error) error {
	workerStarts.RLock()
	defer workerStarts.RUnlock()
	var pids []int
	liveWorkers.Range(func(k, _ any) bool {
		pids = append(pids, k.(int))
		return true
	})
	return f(pids)
}

// IsDead returns true if the worker is known to be dead.
func (w *Worker) IsDead() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.dead
}
