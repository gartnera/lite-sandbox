package config

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fsnotify/fsnotify"
	"gopkg.in/yaml.v3"
)

const appName = "lite-sandbox"

// GitConfig controls granular git permission levels.
type GitConfig struct {
	LocalRead           *bool `yaml:"local_read,omitempty"`
	LocalWrite          *bool `yaml:"local_write,omitempty"`
	RemoteRead          *bool `yaml:"remote_read,omitempty"`
	RemoteWrite         *bool `yaml:"remote_write,omitempty"`
	AllowWorktreeParent *bool `yaml:"allow_worktree_parent,omitempty"`
}

// GitLocalRead returns whether local read git operations are allowed (default: true).
func (g *GitConfig) GitLocalRead() bool {
	if g == nil || g.LocalRead == nil {
		return true
	}
	return *g.LocalRead
}

// GitLocalWrite returns whether local write git operations are allowed (default: true).
func (g *GitConfig) GitLocalWrite() bool {
	if g == nil || g.LocalWrite == nil {
		return true
	}
	return *g.LocalWrite
}

// GitRemoteRead returns whether remote read git operations are allowed (default: true).
func (g *GitConfig) GitRemoteRead() bool {
	if g == nil || g.RemoteRead == nil {
		return true
	}
	return *g.RemoteRead
}

// GitRemoteWrite returns whether remote write git operations are allowed (default: false).
func (g *GitConfig) GitRemoteWrite() bool {
	if g == nil || g.RemoteWrite == nil {
		return false
	}
	return *g.RemoteWrite
}

// AllowsWorktreeParent returns whether the sandbox should extend its read/write
// paths to include the main worktree when the working directory is inside a
// linked git worktree (default: false).
func (g *GitConfig) AllowsWorktreeParent() bool {
	if g == nil || g.AllowWorktreeParent == nil {
		return false
	}
	return *g.AllowWorktreeParent
}

// AWSConfig controls AWS CLI permissions and credential delivery method.
// Two modes:
//  1. allow_raw_credentials: true - AWS CLI reads from ~/.aws/credentials directly (no blocking)
//  2. force_profile: "name" - AWS CLI uses IMDS server with specified profile (blocks ~/.aws/)
//
// Like every config section, AWS settings can be changed per working directory
// through the top-level scopes (see Config.Scopes and Config.ForDirectory): a
// replace-style scope that sets `aws:` replaces this whole section for its
// directory, so a single config can broker a different profile (or switch
// modes) depending on where the sandbox is launched. Resolve the config for a
// directory with Config.ForDirectory before reading the mode accessors.
type AWSConfig struct {
	AllowRawCredentials *bool  `yaml:"allow_raw_credentials,omitempty"`
	ForceProfile        string `yaml:"force_profile,omitempty"`
	// AllowedProfiles lists additional profiles a command may select at runtime
	// via AWS_PROFILE, on top of ForceProfile (which is the default when no
	// AWS_PROFILE is set and is always implicitly allowed). Each listed profile
	// gets its own brokered IMDS server; a command that sets AWS_PROFILE to a
	// profile outside this set (∪ ForceProfile) is denied. Only meaningful in
	// IMDS mode (ForceProfile set).
	AllowedProfiles []string `yaml:"allowed_profiles,omitempty"`
}

// AWSEnabled returns whether aws commands are allowed at all (default: false).
// Either allow_raw_credentials or force_profile must be set.
func (a *AWSConfig) AWSEnabled() bool {
	if a == nil {
		return false
	}
	return a.AllowRawCredentials != nil && *a.AllowRawCredentials || a.ForceProfile != ""
}

// AllowsRawCredentials returns whether AWS CLI can read from ~/.aws/credentials directly.
// If true, ~/.aws/ is NOT blocked and no IMDS server is started.
func (a *AWSConfig) AllowsRawCredentials() bool {
	if a == nil || a.AllowRawCredentials == nil {
		return false
	}
	return *a.AllowRawCredentials
}

// UsesIMDS returns whether AWS CLI should use IMDS server for credentials.
// If true, ~/.aws/ IS blocked and IMDS server provides credentials via force_profile.
func (a *AWSConfig) UsesIMDS() bool {
	if a == nil {
		return false
	}
	return a.ForceProfile != ""
}

// IMDSProfile returns the default AWS profile to use for IMDS credentials (used
// when a command sets no AWS_PROFILE). Only valid when UsesIMDS() returns true.
func (a *AWSConfig) IMDSProfile() string {
	return a.ForceProfile
}

// IMDSProfiles returns every profile that needs a brokered IMDS server: the
// default (ForceProfile) followed by AllowedProfiles, de-duplicated and with the
// default first. Returns nil when IMDS mode is off. Callers start one server per
// entry.
func (a *AWSConfig) IMDSProfiles() []string {
	if !a.UsesIMDS() {
		return nil
	}
	profiles := []string{a.ForceProfile}
	seen := map[string]bool{a.ForceProfile: true}
	for _, p := range a.AllowedProfiles {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		profiles = append(profiles, p)
	}
	return profiles
}

// DockerConfig controls access to the Docker daemon. When enabled, a local
// filtering proxy is started in front of the real Docker socket and the
// sandboxed `docker` CLI talks to it via DOCKER_HOST. The proxy rejects
// privileged containers and bind mounts whose host source falls outside the
// sandbox's readable/writable path boundary.
type DockerConfig struct {
	Enabled         *bool  `yaml:"enabled,omitempty"`
	SocketPath      string `yaml:"socket_path,omitempty"`      // upstream daemon socket, default /var/run/docker.sock
	AllowPrivileged *bool  `yaml:"allow_privileged,omitempty"` // default false
	// AllowHostNamespaces permits the host PID, network, and IPC namespaces
	// (--pid=host, --net=host, --ipc=host) without allowing full privileged mode.
	// Other escalation vectors (--privileged, --cap-add, --device, the host user
	// namespace, container-joined namespaces) remain blocked. Default false.
	AllowHostNamespaces *bool `yaml:"allow_host_namespaces,omitempty"`
	// AllowUnsandboxed permits the docker command without the OS sandbox. By
	// default docker requires os_sandbox, because only the OS sandbox can mask
	// the real daemon socket and make the filtering proxy unbypassable — without
	// it a command can simply `unset DOCKER_HOST` (or pass -H) and talk to the
	// real socket directly. Setting this accepts that weaker, bypassable boundary.
	AllowUnsandboxed *bool `yaml:"allow_unsandboxed,omitempty"`
}

// DefaultDockerSocket is the upstream Docker daemon socket used when SocketPath
// is not configured.
const DefaultDockerSocket = "/var/run/docker.sock"

// DockerEnabled returns whether docker commands are allowed (default: false).
func (d *DockerConfig) DockerEnabled() bool {
	if d == nil || d.Enabled == nil {
		return false
	}
	return *d.Enabled
}

// UpstreamSocket returns the upstream Docker daemon socket path the proxy
// forwards to. An explicit socket_path wins; otherwise it is autodetected the
// way the docker CLI resolves the daemon (DOCKER_HOST, active context, then
// well-known locations), falling back to /var/run/docker.sock.
func (d *DockerConfig) UpstreamSocket() string {
	if d != nil && d.SocketPath != "" {
		return d.SocketPath
	}
	return DetectDockerSocket()
}

// DetectDockerSocket resolves the host's Docker daemon unix socket the way the
// docker CLI would: the DOCKER_HOST env var, then the active docker context's
// endpoint, then well-known per-tool locations (Docker Desktop, OrbStack,
// Colima), falling back to /var/run/docker.sock. Only unix sockets are
// supported (the proxy dials a unix socket); a tcp:// DOCKER_HOST is ignored.
func DetectDockerSocket() string {
	if p := socketFromDockerHost(os.Getenv("DOCKER_HOST")); p != "" {
		return p
	}
	if p := socketFromDockerContext(); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err == nil {
		for _, c := range []string{
			filepath.Join(home, ".docker", "run", "docker.sock"),     // Docker Desktop (macOS)
			filepath.Join(home, ".orbstack", "run", "docker.sock"),   // OrbStack
			filepath.Join(home, ".colima", "default", "docker.sock"), // Colima
		} {
			if isUnixSocket(c) {
				return c
			}
		}
	}
	return DefaultDockerSocket
}

// socketFromDockerHost extracts the filesystem path from a unix:// DOCKER_HOST
// value, returning "" for empty, tcp://, or other non-unix endpoints.
func socketFromDockerHost(host string) string {
	if strings.HasPrefix(host, "unix://") {
		return strings.TrimPrefix(host, "unix://")
	}
	return ""
}

// socketFromDockerContext resolves the active docker context's unix endpoint by
// reading ~/.docker (the current context name, then its meta.json, whose
// directory is named with the sha256 hex digest of the context name).
func socketFromDockerContext() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}

	name := os.Getenv("DOCKER_CONTEXT")
	if name == "" {
		if data, err := os.ReadFile(filepath.Join(home, ".docker", "config.json")); err == nil {
			var cfg struct {
				CurrentContext string `json:"currentContext"`
			}
			_ = json.Unmarshal(data, &cfg)
			name = cfg.CurrentContext
		}
	}
	if name == "" || name == "default" {
		return ""
	}

	digest := sha256.Sum256([]byte(name))
	metaPath := filepath.Join(home, ".docker", "contexts", "meta", hex.EncodeToString(digest[:]), "meta.json")
	data, err := os.ReadFile(metaPath)
	if err != nil {
		return ""
	}
	var meta struct {
		Endpoints struct {
			Docker struct {
				Host string `json:"Host"`
			} `json:"docker"`
		} `json:"Endpoints"`
	}
	if err := json.Unmarshal(data, &meta); err != nil {
		return ""
	}
	return socketFromDockerHost(meta.Endpoints.Docker.Host)
}

// BuildxConfigDir returns the directory buildx keeps its state in (builder
// instances, last-activity stamps, local build history), resolved the way
// buildx does: $BUILDX_CONFIG, else the buildx directory of the docker config
// directory ($DOCKER_CONFIG, else ~/.docker). Returns "" when the home
// directory cannot be determined.
func BuildxConfigDir() string {
	if dir := os.Getenv("BUILDX_CONFIG"); dir != "" {
		return dir
	}
	if dir := DockerConfigDir(); dir != "" {
		return filepath.Join(dir, "buildx")
	}
	return ""
}

// DockerConfigDir returns the docker CLI's configuration directory (its
// config.json, contexts, and CLI plugins), resolved the way the CLI does:
// $DOCKER_CONFIG, else ~/.docker. Returns "" when the home directory cannot be
// determined.
func DockerConfigDir() string {
	if dir := os.Getenv("DOCKER_CONFIG"); dir != "" {
		return dir
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".docker")
}

// isUnixSocket reports whether path exists and is a unix socket.
func isUnixSocket(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode()&os.ModeSocket != 0
}

// AllowsPrivileged returns whether privileged containers (and equivalent
// escalation vectors) are permitted through the proxy (default: false).
func (d *DockerConfig) AllowsPrivileged() bool {
	if d == nil || d.AllowPrivileged == nil {
		return false
	}
	return *d.AllowPrivileged
}

// AllowsHostNamespaces returns whether the host PID, network, and IPC
// namespaces (--pid=host / --net=host / --ipc=host, and docker build
// --network=host) are permitted through the proxy (default: false).
func (d *DockerConfig) AllowsHostNamespaces() bool {
	if d == nil || d.AllowHostNamespaces == nil {
		return false
	}
	return *d.AllowHostNamespaces
}

// AllowsUnsandboxed returns whether the docker command may run without the OS
// sandbox (default: false). When false, docker requires os_sandbox so the real
// daemon socket can be masked and the proxy cannot be bypassed.
func (d *DockerConfig) AllowsUnsandboxed() bool {
	if d == nil || d.AllowUnsandboxed == nil {
		return false
	}
	return *d.AllowUnsandboxed
}

// LocalBinaryExecutionConfig controls whether direct path execution
// (./binary, ../binary, /path/to/binary) is allowed.
type LocalBinaryExecutionConfig struct {
	Enabled *bool `yaml:"enabled,omitempty"`
}

// IsEnabled returns whether local binary execution is allowed (default: false).
func (l *LocalBinaryExecutionConfig) IsEnabled() bool {
	if l == nil || l.Enabled == nil {
		return false
	}
	return *l.Enabled
}

// RuntimesConfig is the deprecated `runtimes` section, replaced by `profiles`
// (see ProfileEntry and MigrateRuntimes). It still loads: each runtime's
// enabled flag reads as its profile's, deno's and montypython's settings as
// the profile's options, and go.generate / <x>.publish as commands entries
// allowing "go generate" / "<tool> publish". Load rewrites it that way
// (MigrateRuntimes), in the file as well, and nothing writes it any more.
type RuntimesConfig struct {
	Go          *GoConfig          `yaml:"go,omitempty"`
	Pnpm        *PnpmConfig        `yaml:"pnpm,omitempty"`
	Rust        *RustConfig        `yaml:"rust,omitempty"`
	Deno        *DenoConfig        `yaml:"deno,omitempty"`
	Flutter     *FlutterConfig     `yaml:"flutter,omitempty"`
	Uv          *UvConfig          `yaml:"uv,omitempty"`
	MontyPython *MontyPythonConfig `yaml:"montypython,omitempty"`
}

// GoConfig is the deprecated runtimes.go section.
type GoConfig struct {
	Enabled  *bool `yaml:"enabled,omitempty"`
	Generate *bool `yaml:"generate,omitempty"`
}

// PnpmConfig is the deprecated runtimes.pnpm section.
type PnpmConfig struct {
	Enabled *bool `yaml:"enabled,omitempty"`
	Publish *bool `yaml:"publish,omitempty"`
}

// RustConfig is the deprecated runtimes.rust section.
type RustConfig struct {
	Enabled *bool `yaml:"enabled,omitempty"`
	Publish *bool `yaml:"publish,omitempty"`
}

// DenoConfig is the deprecated runtimes.deno section.
type DenoConfig struct {
	Enabled      *bool `yaml:"enabled,omitempty"`
	Publish      *bool `yaml:"publish,omitempty"`
	AutoSandbox  *bool `yaml:"auto_sandbox,omitempty"`
	AllowNetwork *bool `yaml:"allow_network,omitempty"`
	AllowImport  *bool `yaml:"allow_import,omitempty"`
}

// FlutterConfig is the deprecated runtimes.flutter section.
type FlutterConfig struct {
	Enabled *bool `yaml:"enabled,omitempty"`
}

// UvConfig is the deprecated runtimes.uv section.
type UvConfig struct {
	Enabled *bool `yaml:"enabled,omitempty"`
	Publish *bool `yaml:"publish,omitempty"`
}

// MontyPythonConfig is the deprecated runtimes.montypython section.
type MontyPythonConfig struct {
	Enabled    *bool `yaml:"enabled,omitempty"`
	InlineOnly *bool `yaml:"inline_only,omitempty"`
}

// Config holds all user configuration. New fields can be added over time;
// unknown YAML fields are silently ignored for forward compatibility.
type Config struct {
	// Mode is the enforcement posture: "open", "denylist", or "allowlist" (the
	// default when unset). See Mode for what each enforces.
	Mode string `yaml:"mode,omitempty"`
	// Audit, when true, records every validation finding — blocked or not,
	// tagged with the modes that would block it — to the audit log
	// (`lite-sandbox audit path`). Default false.
	Audit *bool `yaml:"audit,omitempty"`
	// Paths is the one list of path statements: what sandboxed commands may
	// read or write beyond the working directory, and what the OS sandbox must
	// hide or keep read-only in denylist mode. See PathEntry for the shape.
	// The six *Paths lists below are the deprecated one-list-per-kind spelling
	// of the same thing; they still load, resolve as the union with Paths, and
	// MigratePaths rewrites them. The CLI (`lite-sandbox config paths`) writes
	// only Paths.
	Paths []PathEntry `yaml:"paths,omitempty"`
	// DeniedReadPaths / DeniedWritePaths extend the built-in deny lists applied
	// by the OS sandbox in denylist mode (see DefaultDeniedReadPaths and
	// DefaultDeniedWritePaths). Read-denied paths are hidden entirely;
	// write-denied paths stay readable but cannot be modified.
	//
	// Deprecated: use Paths entries with read: false / write: false.
	DeniedReadPaths  []string `yaml:"denied_read_paths,omitempty"`
	DeniedWritePaths []string `yaml:"denied_write_paths,omitempty"`

	// Commands is the one list of command statements: what the sandbox allows
	// beyond the whitelist (and whether that runs on the host, outside the OS
	// sandbox), and what it refuses however else it was allowed. See
	// CommandEntry for the shape. The three *Commands lists below are the
	// deprecated one-list-per-kind spelling of the same thing; they still
	// load, resolve as the union with Commands, and MigrateCommands rewrites
	// them. The CLI (`lite-sandbox config commands`) writes only Commands.
	Commands []CommandEntry `yaml:"commands,omitempty"`
	// ExtraCommands allows commands beyond the whitelist; UnsandboxedCommands
	// does the same for commands that run directly on the host.
	//
	// Deprecated: use Commands entries with allow: true (plus no_sandbox: true
	// for the unsandboxed ones).
	ExtraCommands       []string `yaml:"extra_commands,omitempty"`
	UnsandboxedCommands []string `yaml:"unsandboxed_commands,omitempty"`
	// DeniedCommands extends the built-in command deny list (see
	// DefaultDeniedCommands) applied by the validation layers in denylist and
	// allowlist mode. Entries use the extra_commands format — a bare command
	// name, or a name plus a leading-argument prefix ("lite-sandbox config") —
	// and a match blocks the invocation even when extra_commands or
	// unsandboxed_commands allows it. An entry prefixed with "-" drops a
	// built-in default instead of adding one. See EffectiveDeniedCommands.
	//
	// Deprecated: use Commands entries with allow: false (and allow: true on a
	// built-in entry's text to lift it).
	DeniedCommands []string `yaml:"denied_commands,omitempty"`
	// ReadablePaths / WritablePaths widen the boundary the agent may read or
	// write beyond the working directory.
	//
	// Deprecated: use Paths entries with read: true / write: true.
	ReadablePaths []string `yaml:"readable_paths,omitempty"`
	WritablePaths []string `yaml:"writable_paths,omitempty"`
	// InternalReadablePaths / InternalWritablePaths grant access only at the OS
	// sandbox layer (the bwrap/sandbox-exec worker), so programs a command spawns
	// can reach their own data (e.g. a tool's ~/.cache directory) — while the
	// AST/interpreter validation layer still denies the agent reading or writing
	// those paths directly (cat, sed, redirections, the PreToolUse file-tool
	// hook, docker bind mounts, and Deno's injected --allow-read/--allow-write
	// all exclude them). Unlike readable_paths/writable_paths, these never widen
	// the agent-visible boundary.
	//
	// Deprecated: use Paths entries with internal: true.
	InternalReadablePaths []string   `yaml:"internal_readable_paths,omitempty"`
	InternalWritablePaths []string   `yaml:"internal_writable_paths,omitempty"`
	Git                   *GitConfig `yaml:"git,omitempty"`
	// Profiles enables the built-in toolchain presets (go, rust, uv, ...),
	// each a set of commands and paths; see Profile and ProfileEntry.
	Profiles []ProfileEntry `yaml:"profiles,omitempty"`
	// Runtimes is the deprecated spelling of Profiles; see RuntimesConfig.
	// Load migrates it (on disk too), so it is only ever set on a config built
	// in code.
	//
	// Deprecated: use Profiles.
	Runtimes             *RuntimesConfig             `yaml:"runtimes,omitempty"`
	AWS                  *AWSConfig                  `yaml:"aws,omitempty"`
	Docker               *DockerConfig               `yaml:"docker,omitempty"`
	Incus                *IncusConfig                `yaml:"incus,omitempty"` // incus/lxc via a filtering proxy; see IncusConfig
	SSH                  *SSHConfig                  `yaml:"ssh,omitempty"`   // ssh hosts and the ssh agent; see SSHConfig
	LocalBinaryExecution *LocalBinaryExecutionConfig `yaml:"local_binary_execution,omitempty"`
	OSSandbox            *bool                       `yaml:"os_sandbox,omitempty"`
	// OSSandboxHideHome, when enabled (the default), has the OS sandbox worker
	// hide the user's private state from the programs it runs: $HOME except
	// the grants (allowlist mode), the user's runtime directory with its
	// keyring, D-Bus and agent sockets, and the macOS keychain. See
	// hidden_home.go. Set to false to opt out.
	OSSandboxHideHome *bool `yaml:"os_sandbox_hide_home,omitempty"`
	// OSSandboxEnvPassthrough names environment variables that the commands
	// run in the OS sandbox worker keep although they are named like a
	// credential (NPM_TOKEN for a private registry, say). Every other such
	// variable is left out of their environment. See sandbox_env.go.
	OSSandboxEnvPassthrough []string `yaml:"os_sandbox_env_passthrough,omitempty"`
	// RejectRedundantCd, when enabled (the default), rejects a command that
	// begins by cd-ing into the working directory it already runs in — the
	// `cd /abs/path/to/repo && ...` prefix agents habitually emit even though the
	// sandbox is already anchored there. Only a leading, literal, absolute-path cd
	// whose target resolves exactly to the working directory is rejected; a cd into
	// a subdirectory is legitimate and left alone. Set to false to allow it.
	RejectRedundantCd *bool `yaml:"reject_redundant_cd,omitempty"`
	// BackgroundLongTasks, when enabled, has the bash tool run a foreground
	// command with a timeout of at most LongTaskTimeout (10 seconds, which is
	// also its default timeout then) and refuse a longer one, telling the agent
	// to run it with run_in_background: true and how to follow it from there.
	// It applies only to clients that run background commands as MCP tasks,
	// which wake the agent when the command exits; other clients keep the
	// usual timeouts. Default false.
	BackgroundLongTasks *bool `yaml:"background_long_tasks,omitempty"`
	// Skills tunes the text of lite-sandbox's agent skills, which the agent
	// loads by running `lite-sandbox skills <name>`: how they tell the agent
	// to work within the sandbox. See SkillsConfig.
	Skills *SkillsConfig `yaml:"skills,omitempty"`
	// Scopes change parts of the configuration for specific working
	// directories. Each entry pairs a path with a subset of config sections that
	// apply on top of the global config for commands run at or under that path;
	// the most specific match wins. Resolve the effective config for a directory
	// with ForDirectory. Any section can be set in a scope, not just AWS.
	Scopes []Scope `yaml:"scopes,omitempty"`
	// DeprecatedOverrides is the old name of Scopes (the `overrides` key). Parse
	// moves its entries into Scopes (see foldDeprecatedOverrides), so nothing
	// past parsing sees it set and the next save writes them under `scopes`.
	DeprecatedOverrides []Scope `yaml:"overrides,omitempty"`

	// effective marks a config returned by Effective, whose Paths and Commands
	// already hold every statement (profiles and deprecated keys included).
	effective bool
}

// ExpandPath expands ~ and resolves p to an absolute path (so "." and other
// relative paths become canonical), returning "" when p is empty or cannot be
// resolved. Callers persisting a user-supplied directory should canonicalize it
// with this so it doesn't later resolve against an unrelated working directory.
func ExpandPath(p string) string {
	return expandPath(p)
}

// expandPath expands ~ and resolves a single path to absolute, returning ""
// when the path is empty or cannot be resolved.
func expandPath(p string) string {
	if p == "" {
		return ""
	}
	expanded := expandPaths([]string{p})
	if len(expanded) == 0 {
		return ""
	}
	return expanded[0]
}

// expandPaths expands ~ to the user's home directory and resolves absolute paths.
func expandPaths(paths []string) []string {
	if len(paths) == 0 {
		return nil
	}
	home, _ := os.UserHomeDir()
	result := make([]string, 0, len(paths))
	for _, p := range paths {
		if home != "" && len(p) > 0 && p[0] == '~' {
			if len(p) == 1 {
				p = home
			} else if p[1] == '/' {
				p = filepath.Join(home, p[2:])
			}
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			continue
		}
		result = append(result, abs)
	}
	return result
}

// RejectsRedundantCd returns whether a leading redundant `cd` into the working
// directory should be rejected (default: true). See the RejectRedundantCd field.
func (c *Config) RejectsRedundantCd() bool {
	if c == nil || c.RejectRedundantCd == nil {
		return true
	}
	return *c.RejectRedundantCd
}

// SkillsConfig holds the options of the text lite-sandbox's agent skills
// print (`lite-sandbox skills <name>`). They change only what the agent is
// told, never what the sandbox enforces.
type SkillsConfig struct {
	// PreferNoSandbox has the skills tell the agent to ask for a command it
	// needs allowed with --no-sandbox (run on the host, outside the OS
	// sandbox) rather than confined, and to reach for that when the OS
	// sandbox is what stops a command. Default false: the guide steers the
	// agent to the narrowest change, a confined allow.
	PreferNoSandbox *bool `yaml:"prefer_no_sandbox,omitempty"`
}

// PrefersNoSandbox returns whether the skills steer the agent toward
// --no-sandbox allows (default: false). See SkillsConfig.PreferNoSandbox.
func (c *Config) PrefersNoSandbox() bool {
	if c == nil || c.Skills == nil || c.Skills.PreferNoSandbox == nil {
		return false
	}
	return *c.Skills.PreferNoSandbox
}

// LongTaskTimeout is the longest timeout a foreground bash command may have
// when background_long_tasks is enabled; anything longer must run in the
// background.
const LongTaskTimeout = 10 * time.Second

// RequiresBackgroundLongTasks returns whether commands that may run longer than
// LongTaskTimeout must run in the background (default: false). See the
// BackgroundLongTasks field.
func (c *Config) RequiresBackgroundLongTasks() bool {
	if c == nil || c.BackgroundLongTasks == nil {
		return false
	}
	return *c.BackgroundLongTasks
}

// OSSandboxEnabled returns whether OS-level sandboxing with bwrap is enabled (default: false).
func (c *Config) OSSandboxEnabled() bool {
	if c == nil || c.OSSandbox == nil {
		return false
	}
	return *c.OSSandbox
}

// Path returns the platform-appropriate config file path.
// If LITE_SANDBOX_CONFIG env var is set, that path is used directly.
func Path() (string, error) {
	if p := os.Getenv("LITE_SANDBOX_CONFIG"); p != "" {
		return p, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("unable to determine config directory: %w", err)
	}
	return filepath.Join(dir, appName, "config.yaml"), nil
}

// Load reads and parses the config file. A deprecated runtimes section is
// migrated to profiles (see MigrateRuntimes) and the file rewritten in the new
// form. If the file does not exist, a zero-value Config is returned with no
// error.
func Load() (*Config, error) {
	p, err := Path()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return &Config{}, nil
		}
		return nil, fmt.Errorf("reading config: %w", err)
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}
	// The deprecated runtimes section is migrated on load and the result
	// written back, once: the rewrite is exact (see MigrateRuntimes), so
	// nothing downstream ever sees the old section. A config that cannot be
	// written (a read-only dotfile) still loads migrated, and is retried on
	// the next load.
	if cfg.UsesDeprecatedRuntimes() {
		n := cfg.MigrateRuntimes()
		if err := writeConfigFile(p, cfg); err != nil {
			slog.Warn("migrated the deprecated runtimes section to profiles, but could not write it back", "path", p, "error", err)
		} else {
			slog.Info("migrated the deprecated runtimes section to profiles", "path", p, "entries", n)
		}
	}
	return cfg, nil
}

// LoadForDirectory loads the config and resolves it for dir, applying any
// scope matching it (see Config.ForDirectory) and merging profiles and
// deprecated keys into the one paths and commands lists (see Config.Effective),
// so the returned config is the effective one for commands run in dir. Callers that operate from a single
// working directory should use this instead of Load()+ForDirectory, so the merge
// happens once at load and every subsystem is handed an already-resolved config —
// none has to know scopes exist. Returns a zero-value config (resolved) when
// no file exists, matching Load.
func LoadForDirectory(dir string) (*Config, error) {
	cfg, err := Load()
	if err != nil {
		return nil, err
	}
	return cfg.ForDirectory(dir).Effective(), nil
}

// LoadSettingsForDirectory is LoadForDirectory without the Effective merge:
// the config as written, resolved for dir. It is for callers that only read a
// setting (the mode, the audit flag) and never hand the config to the sandbox,
// so they skip the profile path detection Effective runs.
func LoadSettingsForDirectory(dir string) (*Config, error) {
	cfg, err := Load()
	if err != nil {
		return nil, err
	}
	return cfg.ForDirectory(dir), nil
}

// Save writes the config to the YAML file, creating the directory if needed.
func Save(cfg *Config) error {
	p, err := Path()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return fmt.Errorf("creating config directory: %w", err)
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshaling config: %w", err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		return fmt.Errorf("writing config: %w", err)
	}
	return nil
}

// writeConfigFile replaces the config file at p with cfg atomically (a temp
// file renamed over it), for the migration Load writes back: Load runs in
// every hook process and in the MCP server's watcher, and none of them may
// ever read a half-written file. A symlinked config is written through to its
// target, so a dotfile manager's link stays a link. The file keeps its mode.
func writeConfigFile(p string, cfg *Config) error {
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshaling config: %w", err)
	}
	return writeFileAtomic(p, data)
}

// SaveRaw replaces the config file with data exactly as given — comments and
// layout included — creating the directory if needed. Unlike Save it does not
// re-encode a Config, so it is for callers holding text a person wrote (`config
// edit`); they must have checked it with ParseStrict first. The write is
// atomic, like the runtimes migration's, so the MCP server's watcher never
// reloads a half-written file.
func SaveRaw(data []byte) error {
	p, err := Path()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return fmt.Errorf("creating config directory: %w", err)
	}
	if err := writeFileAtomic(p, data); err != nil {
		return fmt.Errorf("writing config: %w", err)
	}
	return nil
}

// writeFileAtomic replaces the file at p with data via a temp file renamed
// over it. A symlinked file is written through to its target, so a dotfile
// manager's link stays a link. An existing file keeps its mode.
func writeFileAtomic(p string, data []byte) error {
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		p = resolved
	}
	mode := os.FileMode(0o644)
	if info, err := os.Stat(p); err == nil {
		mode = info.Mode().Perm()
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".config-*.yaml")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, p); err != nil {
		os.Remove(tmpName)
		return err
	}
	return nil
}

// Watch monitors the config file for changes and calls onChange with the
// newly loaded Config. It blocks until ctx is cancelled. If the config
// directory does not exist yet, Watch creates it so fsnotify can watch it.
func Watch(ctx context.Context, onChange func(*Config)) error {
	p, err := Path()
	if err != nil {
		return err
	}
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("creating config directory: %w", err)
	}

	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("creating watcher: %w", err)
	}
	defer watcher.Close()

	if err := watcher.Add(dir); err != nil {
		return fmt.Errorf("watching config directory: %w", err)
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case event, ok := <-watcher.Events:
			if !ok {
				return nil
			}
			// Only react to writes/creates of the config file itself.
			if filepath.Base(event.Name) != filepath.Base(p) {
				continue
			}
			if event.Has(fsnotify.Write) || event.Has(fsnotify.Create) {
				cfg, err := Load()
				if err != nil {
					slog.Error("failed to reload config", "error", err)
					continue
				}
				onChange(cfg)
			}
		case err, ok := <-watcher.Errors:
			if !ok {
				return nil
			}
			slog.Error("config watcher error", "error", err)
		}
	}
}
