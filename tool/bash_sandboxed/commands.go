package bash_sandboxed

import (
	"fmt"

	"mvdan.cc/sh/v3/syntax"
)

// allowedCommands is the whitelist of commands that are permitted to execute.
// Only non-destructive, non-code-execution commands are included.
// Excluded categories:
//   - Code execution: python, node, ruby, perl, go, java, gcc, etc. (trivial sandbox bypass)
//   - Networking: curl, wget, ping, nmap, etc. (data exfiltration / remote code fetch)
//   - tar, unzip, ar are allowed with arg validators restricting to read-only operations
//   - gzip, bzip2, xz compress/decompress beside their operands, which are write-checked
//   - Shell escape: exec (bypass command whitelist); eval and source are
//     allowed because their contents are validated like a bash -c script
//   - xargs, env, timeout, nice, nohup, setsid, stdbuf are allowed with arg
//     validators that recursively validate the wrapped command
//   - Version control: gh (can execute hooks, fetch remote code)
//   - git is allowed with arg validator restricting to read-only subcommands
//   - Package managers: npm, pip, cargo, etc. (arbitrary code execution via install scripts)
//
// When in doubt, commands are excluded.
var allowedCommands = map[string]bool{
	// Output / display (pure readers, no write capability)
	"echo":     true,
	"printf":   true,
	"cat":      true,
	"head":     true,
	"tail":     true,
	"less":     true,
	"more":     true,
	"wc":       true,
	"column":   true,
	"fold":     true,
	"paste":    true,
	"rev":      true,
	"tac":      true,
	"nl":       true,
	"pr":       true,
	"expand":   true,
	"unexpand": true,
	"col":      true,
	"colrm":    true,
	"vis":      true,
	"unvis":    true,
	"fmt":      true,
	"tput":     true,
	"clear":    true,

	// Search / find (read-only)
	"grep":    true,
	"egrep":   true,
	"fgrep":   true,
	"rg":      true,
	"find":    true,
	"fd":      true,
	"fdfind":  true,
	"locate":  true,
	"which":   true,
	"whereis": true,
	"type":    true,
	"look":    true,
	"rgrep":   true,

	// Navigation / directory management
	"cd":    true,
	"mkdir": true,

	// File info (read-only, no modification capability)
	"ls":        true,
	"dir":       true,
	"vdir":      true,
	"dircolors": true,
	"lsattr":    true,
	"namei":     true,
	"stat":      true,
	"file":      true,
	"du":        true,
	"df":        true,
	"readlink":  true,
	"realpath":  true,
	"basename":  true,
	"dirname":   true,
	"pathchk":   true,
	"pwd":       true,
	"sha256sum": true,
	"sha1sum":   true,
	"md5sum":    true,
	"md5":       true, // macOS/BSD; no option writes a file
	"shasum":    true,
	"cksum":     true,
	"b2sum":     true,
	"sha224sum": true,
	"sha384sum": true,
	"sha512sum": true,
	"sum":       true,

	// Text processing (stdin/stdout only, no file write capability)
	"sort":    true,
	"uniq":    true,
	"cut":     true,
	"tr":      true,
	"diff":    true,
	"diff3":   true, // arg validator: no --diff-program
	"sdiff":   true, // arg validator: no --diff-program, no interactive -o merge
	"cmp":     true,
	"comm":    true,
	"join":    true,
	"tsort":   true,
	"strings": true,
	"od":      true,
	"hexdump": true,
	"xxd":     true,
	"iconv":   true,
	"base32":  true,
	"basenc":  true,
	"getopt":  true,
	"shuf":    true, // -o is write-checked
	"split":   true, // arg validator: no --filter; the output prefix is write-checked
	"csplit":  true, // the output prefix is write-checked

	// JSON/structured data and text processing (stdin/stdout processors)
	"jq": true,
	"yq": true,
	// awk is executed via goawk with system() and file-writes disabled.
	"awk":    true,
	"base64": true,

	// Shell sourcing (file validated via OpenHandler + arg validators)
	"source": true,
	".":      true,
	// eval runs its arguments, joined by spaces, in the calling shell; the
	// joined text is parsed and validated as a script before it runs
	// (commandSpec.evalsArgs), and its commands pass the runtime handlers.
	"eval": true,

	// Shell builtins (non-destructive, no escape capability)
	"test":     true,
	"[":        true,
	":":        true,
	"true":     true,
	"false":    true,
	"read":     true,
	"set":      true,
	"unset":    true,
	"export":   true,
	"local":    true,
	"declare":  true,
	"typeset":  true,
	"readonly": true,
	"shift":    true,
	"getopts":  true,
	"let":      true,
	"expr":     true,

	// Process / system info (read-only)
	"ps":         true,
	"pgrep":      true, // arg validator: only a -F pid file is a path
	"pidof":      true,
	"top":        true,
	"free":       true,
	"vmstat":     true,
	"uptime":     true,
	"uname":      true,
	"arch":       true,
	"nproc":      true,
	"getconf":    true,
	"locale":     true,
	"lscpu":      true,
	"lsmem":      true,
	"lsblk":      true,
	"findmnt":    true,
	"mountpoint": true,
	"hostname":   true,
	"hostid":     true,
	"whoami":     true,
	"logname":    true,
	"id":         true,
	"groups":     true,
	"users":      true,
	"who":        true,
	"w":          true,
	"tty":        true,
	"env":        true, // arg validator recursively validates the wrapped command
	"printenv":   true,
	"date":       true,
	"cal":        true,
	// cygpath translates path strings between Windows and POSIX formats. It is
	// Cygwin/MSYS-only and does not exist on macOS or Linux, so it is inert
	// here. It is allowlisted because npm/pnpm cmd-shim launchers
	// (node_modules/.bin/*) all include a `case *CYGWIN*|*MINGW*|*MSYS*) ...
	// cygpath ...` branch that is dead code off Windows; without this the static
	// validator rejects every such launcher. Its path argument is still
	// path-validated like any other command.
	"cygpath": true,

	// Math / calculation (pure computation)
	"bc":      true,
	"dc":      true,
	"seq":     true,
	"factor":  true,
	"numfmt":  true,
	"uuidgen": true,

	// Compressed file readers (read-only, no extraction)
	"zcat":    true,
	"zless":   true,
	"zgrep":   true,
	"bzcat":   true,
	"xzcat":   true,
	"zcmp":    true,
	"zdiff":   true,
	"zegrep":  true,
	"zfgrep":  true,
	"bzgrep":  true,
	"bzegrep": true,
	"bzfgrep": true,
	"bzless":  true,
	"bzcmp":   true,
	"bzdiff":  true,
	"xzgrep":  true,
	"xzegrep": true,
	"xzfgrep": true,
	"xzless":  true,
	"xzcmp":   true,
	"xzdiff":  true,

	// Compression in place: the output lands beside each operand, so the
	// operands are write-checked (writeTargets). gzip's -N (restore the name
	// stored in the archive) and xz's --files (read operands from a file)
	// are refused by their validators.
	"gzip":    true,
	"gunzip":  true,
	"bzip2":   true,
	"bunzip2": true,
	"xz":      true,
	"unxz":    true,

	// Archive inspection, extraction, and creation (arg validators for
	// tar/unzip/zip/ar; what tar/unzip extract into and the archives tar -c
	// and zip write are write-checked, see validators_archive.go)
	"tar":     true,
	"unzip":   true,
	"zip":     true,
	"zipinfo": true,
	"ar":      true,

	// Version control (read-only, with arg validator for git)
	"git": true,

	// Nested shell (intercepted in ExecHandler, executed via sandbox interpreter)
	"bash": true,
	"sh":   true,

	// The toolchains (go, cargo, uv, ...) and python are not listed here: each
	// comes from a profile (config/profiles.go), which adds its commands to
	// the whitelist through the config's commands list when it is enabled.
	// Their validators are the profile's hooks, in profiles.go.

	// Cloud CLI tools (config-gated, credentials via IMDS)
	"aws": true,

	// Container tooling (config-gated, daemon access via filtering proxy)
	"docker": true,

	// Incus / LXD CLIs (config-gated, daemon access via filtering proxy)
	"incus": true,
	"lxc":   true,

	// Temp file/dir creation. mktemp writes to $TMPDIR (/tmp) by default; those
	// writes are contained by the OS sandbox's private /tmp when it is enabled.
	// With the OS sandbox off, temp files land in the host /tmp. Template/-p
	// arguments that name a path are still path-validated like any other command.
	"mktemp": true,

	// Scoped write commands (path-validated to stay within allowedPaths)
	"cp":        true,
	"mv":        true,
	"rm":        true,
	"touch":     true,
	"chmod":     true,
	"chown":     true,
	"chgrp":     true,
	"ln":        true,
	"link":      true,
	"unlink":    true,
	"rmdir":     true,
	"mkfifo":    true,
	"truncate":  true,
	"fallocate": true,
	"shred":     true,
	"install":   true, // arg validator: no -s/--strip-program (runs a program)
	"sed":       true,
	"tee":       true,
	"dd":        true, // if= is read-checked, of= write-checked
	"sync":      true,

	// Control flow / job control
	"sleep":    true,
	"wait":     true,
	"trap":     true,
	"return":   true,
	"exit":     true,
	"break":    true,
	"continue": true,
	"timeout":  true, // arg validator recursively validates the wrapped command
	"nice":     true, // arg validator recursively validates the wrapped command
	"nohup":    true, // arg validator recursively validates the wrapped command
	"setsid":   true, // arg validator recursively validates the wrapped command
	"stdbuf":   true, // arg validator recursively validates the wrapped command
	"time":     true,
	"yes":      true,

	// Safe introspection
	"command": true,
	"builtin": true,
	"hash":    true,
	"help":    true,
	"man":     true,
	"info":    true,
	"apropos": true,

	// Pipe utilities (allowed with arg validator for recursive whitelist enforcement)
	"xargs": true,
}

// osSandboxOnlyCommands are process-control commands that, under
// --bash-ast-hook-mode (where the real bash runs the command line, and with
// it the host's pkill), are permitted only when the OS sandbox is enabled,
// which contains them: on Linux the worker runs in its own PID namespace, and
// on macOS the seatbelt profile denies signaling any process outside the
// worker's process group. The sandbox's own interpreter runs pkill and
// killall in-process instead, confined to the processes it started with or
// without the OS sandbox (processSignalCommands, signal_cmds.go).
//
// A plain `kill` is the interpreter's builtin (see jobControlBuiltins), so
// the kill entry here only covers the external program, which the
// interpreter never runs by that name itself.
var osSandboxOnlyCommands = map[string]bool{
	"kill":    true,
	"pkill":   true,
	"killall": true,
}

// jobControlBuiltins are the interpreter's job-control builtins, allowed with
// or without the OS sandbox when the interpreter runs them as builtins. They
// act only on the shell's own state, or the sandbox's own processes: jobs,
// wait, and disown resolve their operands (%N, or the g1 $! reports) to the
// shell's own background jobs; kill stops such a job by cancelling it, which
// ends the commands it runs, and a numeric PID it is given is signaled by
// the sandbox (runKill), which reaches only the processes the sandbox
// started. umask sets the mode the shell's own redirections create files
// with (chmod is allowed anyway). Under a wrapper (`env kill`, `xargs kill`)
// the name would run the host program instead, so they are not on the
// whitelist: the wrapped form stays refused.
var jobControlBuiltins = map[string]bool{
	"kill":   true,
	"jobs":   true,
	"disown": true,
	"umask":  true,
}

func validateGitCommand(s *Sandbox, args []*syntax.Word) error {
	return validateGitArgs(args, s.getConfig().Git)
}

func validateAWSCommand(s *Sandbox, args []*syntax.Word) error {
	// s.cfg was already resolved for the working directory by the caller of
	// UpdateConfig, so any per-directory override applies to command validation
	// the same way it applies to the IMDS server and credential blocking.
	awsCfg := s.getConfig().AWS
	if awsCfg == nil || !awsCfg.AWSEnabled() {
		return fmt.Errorf("command \"aws\" is not allowed (aws.enabled is disabled)")
	}
	// AWS CLI credentials will come from IMDS endpoint, not files
	// No additional argument validation needed - all aws subcommands allowed
	return nil
}

// validateIncusCommand gates the incus and lxc CLIs the way docker is gated:
// enabled in the config, under the OS sandbox (which masks the real daemon
// socket) unless allow_unsandboxed, and only while the filtering proxy runs.
// The proxy enforces the policy on the wire, so arguments are not inspected.
func validateIncusCommand(s *Sandbox, args []*syntax.Word) error {
	name := "incus"
	if len(args) > 0 {
		name = args[0].Lit()
	}
	cfg := s.getConfig()
	if !cfg.Incus.IncusEnabled() {
		return fmt.Errorf("command %q is not allowed (incus.enabled is disabled)", name)
	}
	if !s.osSandboxEnabled() && !cfg.Incus.AllowsUnsandboxed() {
		return fmt.Errorf("command %q is not allowed without the OS sandbox (enable os_sandbox, or set incus.allow_unsandboxed to accept a bypassable boundary)", name)
	}
	if !s.IncusSocketConfigured() {
		return fmt.Errorf("command %q is not allowed (incus proxy is not running; restart required after enabling incus)", name)
	}
	return nil
}

func validateDockerCommand(s *Sandbox, args []*syntax.Word) error {
	cfg := s.getConfig()
	if cfg.Docker == nil || !cfg.Docker.DockerEnabled() {
		return fmt.Errorf("command \"docker\" is not allowed (docker.enabled is disabled)")
	}
	// Require the OS sandbox: only it can mask the real daemon socket so the
	// proxy is unbypassable. Without it a command can just `unset DOCKER_HOST`
	// (or pass -H) and talk to /var/run/docker.sock directly. allow_unsandboxed
	// opts into that weaker, bypassable boundary explicitly.
	if !s.osSandboxEnabled() && !cfg.Docker.AllowsUnsandboxed() {
		return fmt.Errorf("command \"docker\" is not allowed without the OS sandbox (enable os_sandbox, or set docker.allow_unsandboxed to accept a bypassable boundary)")
	}
	// Fail closed: only allow docker when the filtering proxy is actually wired
	// in (DOCKER_HOST will be injected). Without this, a command run before the
	// proxy is started — e.g. docker enabled via a live config reload, which
	// does not start the proxy — would fall back to the real /var/run/docker.sock
	// and bypass the privileged/bind-mount policy entirely.
	if !s.DockerHostConfigured() {
		return fmt.Errorf("command \"docker\" is not allowed (docker proxy is not running; restart required after enabling docker)")
	}
	// The docker CLI talks to the filtering proxy via DOCKER_HOST; the proxy
	// enforces the privileged and bind-mount policy on the wire, so no
	// argument-level validation is needed here.
	return nil
}
