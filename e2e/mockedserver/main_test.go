package mockedserver

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sync/errgroup"

	"github.com/gartnera/lite-sandbox/internal/ghrelease"
)

// e2eEnv gates the suite: the tests download and run third-party agent
// binaries, so they only run when it is set. Without it every test skips and
// `go test ./...` stays offline.
const e2eEnv = "LITE_SANDBOX_E2E"

// bins holds the binaries TestMain provisions. pathDirs are prepended to PATH
// for every subprocess so `lite-sandbox install` autodetection and the agents'
// own PATH lookups (e.g. `crush --version`) find them.
var bins struct {
	sandbox, crush, codex, claude, opencode, opencodeV2, grok, pi, agy string
	pathDirs                                                           []string
}

func TestMain(m *testing.M) {
	if logPath := os.Getenv(approverLogEnv); logPath != "" {
		if err := serveApprover(logPath); err != nil {
			fmt.Fprintf(os.Stderr, "e2e approver: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	if os.Getenv(e2eEnv) != "" {
		if err := provision(); err != nil {
			fmt.Fprintf(os.Stderr, "e2e: provisioning failed: %v\n", err)
			os.Exit(1)
		}
	}
	os.Exit(m.Run())
}

// requireE2E skips t unless the suite is enabled.
func requireE2E(t *testing.T) {
	t.Helper()
	if os.Getenv(e2eEnv) == "" {
		t.Skipf("set %s=1 to run the agent end-to-end tests (downloads pinned agent binaries)", e2eEnv)
	}
}

// provision builds lite-sandbox and installs the pinned agents — all as native
// release binaries, so nothing beyond Go is needed on the host. Everything
// lives under e2e/mockedserver/.bin (override with E2E_BIN_DIR): lite-sandbox is rebuilt
// every run; each agent is installed once into its own versioned directory
// (agents/<agent>/<version>), so switching versions — by editing versions.go or
// setting E2E_CRUSH_VERSION / E2E_CODEX_VERSION / E2E_CLAUDE_CODE_VERSION /
// E2E_OPENCODE_VERSION / E2E_OPENCODE_V2_VERSION / E2E_GROK_VERSION / E2E_PI_VERSION /
// E2E_ANTIGRAVITY_RELEASE for one run — never re-downloads a
// version that is already there.
func provision() error {
	binDir := os.Getenv("E2E_BIN_DIR")
	if binDir == "" {
		wd, err := os.Getwd()
		if err != nil {
			return err
		}
		binDir = filepath.Join(wd, ".bin")
	}
	agentsDir := filepath.Join(binDir, "agents")

	bins.sandbox = filepath.Join(binDir, "lite-sandbox")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		return err
	}

	// The build and the installs are independent (the installs are downloads);
	// run them all concurrently.
	var g errgroup.Group
	g.Go(func() error {
		if out, err := exec.Command("go", "build", "-o", bins.sandbox, "../..").CombinedOutput(); err != nil {
			return fmt.Errorf("go build lite-sandbox: %v\n%s", err, out)
		}
		return nil
	})
	crushVersion := versionFromEnv("E2E_CRUSH_VERSION", CrushVersion)
	codexVersion := versionFromEnv("E2E_CODEX_VERSION", CodexVersion)
	claudeVersion := versionFromEnv("E2E_CLAUDE_CODE_VERSION", ClaudeCodeVersion)
	opencodeVersion := versionFromEnv("E2E_OPENCODE_VERSION", OpencodeVersion)
	opencodeV2Version := versionFromEnv("E2E_OPENCODE_V2_VERSION", OpencodeV2Version)
	grokVersion := versionFromEnv("E2E_GROK_VERSION", GrokVersion)
	piVersion := versionFromEnv("E2E_PI_VERSION", PiVersion)
	agyRelease := versionFromEnv("E2E_ANTIGRAVITY_RELEASE", AntigravityRelease)
	crushDir := filepath.Join(agentsDir, "crush", crushVersion)
	codexDir := filepath.Join(agentsDir, "codex", codexVersion)
	claudeDir := filepath.Join(agentsDir, "claude-code", claudeVersion)
	opencodeDir := filepath.Join(agentsDir, "opencode", opencodeVersion)
	opencodeV2Dir := filepath.Join(agentsDir, "opencode", opencodeV2Version)
	grokDir := filepath.Join(agentsDir, "grok", grokVersion)
	piDir := filepath.Join(agentsDir, "pi", piVersion)
	agyDir := filepath.Join(agentsDir, "antigravity", agyRelease)
	bins.crush = filepath.Join(crushDir, "crush")
	bins.codex = filepath.Join(codexDir, "codex")
	bins.claude = filepath.Join(claudeDir, "claude")
	bins.opencode = filepath.Join(opencodeDir, "opencode")
	bins.opencodeV2 = filepath.Join(opencodeV2Dir, "opencode")
	bins.grok = filepath.Join(grokDir, "grok")
	bins.pi = filepath.Join(piDir, "pi")
	bins.agy = filepath.Join(agyDir, "agy")
	g.Go(func() error {
		return ensureInstalled(bins.crush, "crush "+crushVersion, func() error { return installCrush(crushDir, crushVersion) })
	})
	g.Go(func() error {
		return ensureInstalled(bins.codex, "codex "+codexVersion, func() error { return installCodex(codexDir, codexVersion) })
	})
	g.Go(func() error {
		return ensureInstalled(bins.claude, "claude-code "+claudeVersion, func() error { return installClaudeCode(claudeDir, claudeVersion) })
	})
	g.Go(func() error {
		return ensureInstalled(bins.opencode, "opencode "+opencodeVersion, func() error { return installOpencode(opencodeDir, opencodeVersion) })
	})
	g.Go(func() error {
		return ensureInstalled(bins.opencodeV2, "opencode "+opencodeV2Version, func() error { return installOpencode(opencodeV2Dir, opencodeV2Version) })
	})
	g.Go(func() error {
		return ensureInstalled(bins.grok, "grok "+grokVersion, func() error { return installGrok(grokDir, grokVersion) })
	})
	g.Go(func() error {
		return ensureInstalled(bins.pi, "pi "+piVersion, func() error { return installPi(piDir, piVersion) })
	})
	g.Go(func() error {
		return ensureInstalled(bins.agy, "antigravity "+agyRelease, func() error { return installAntigravity(agyDir, agyRelease) })
	})
	if err := g.Wait(); err != nil {
		return err
	}

	// Both opencode majors are named opencode, so only v1 goes on the shared
	// PATH; TestOpencodeV2 puts v2's directory ahead of it.
	bins.pathDirs = []string{binDir, filepath.Dir(bins.crush), filepath.Dir(bins.codex), filepath.Dir(bins.claude), filepath.Dir(bins.opencode), filepath.Dir(bins.grok), filepath.Dir(bins.pi), filepath.Dir(bins.agy)}
	for _, b := range []string{bins.sandbox, bins.crush, bins.codex, bins.claude, bins.opencode, bins.opencodeV2, bins.grok, bins.pi, bins.agy} {
		if _, err := os.Stat(b); err != nil {
			return fmt.Errorf("provisioned binary missing: %w", err)
		}
	}
	fmt.Fprintf(os.Stderr, "e2e: crush %s, codex %s, claude-code %s, opencode %s and %s, grok %s, pi %s, antigravity %s\n", crushVersion, codexVersion, claudeVersion, opencodeVersion, opencodeV2Version, grokVersion, piVersion, agyRelease)
	return nil
}

// versionFromEnv returns the version pinned in versions.go unless the named
// environment variable overrides it for this run.
func versionFromEnv(name, pinned string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return pinned
}

// ensureInstalled runs install to produce binary (into its directory) unless
// that directory already holds both the binary and a .complete marker. The
// marker is written last, so a failed or interrupted install is retried (from
// a clean directory) next time; checking the binary too means a directory laid
// out by an older provisioning scheme (e.g. restored from a CI cache) is
// rebuilt rather than trusted.
func ensureInstalled(binary, what string, install func() error) error {
	dir := filepath.Dir(binary)
	marker := filepath.Join(dir, ".complete")
	if _, err := os.Stat(marker); err == nil {
		if _, err := os.Stat(binary); err == nil {
			return nil
		}
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "e2e: installing %s into %s\n", what, dir)
	if err := install(); err != nil {
		return fmt.Errorf("installing %s: %w", what, err)
	}
	return os.WriteFile(marker, nil, 0644)
}

// githubRelease locates one agent's release asset for this host on GitHub.
type githubRelease struct {
	repo   string // owner/name
	tag    string // release tag, e.g. "v0.92.0" or "rust-v0.153.4"
	asset  string // attached archive file name (.tar.gz or .zip)
	member string // base name of the binary inside the archive
}

// releases downloads the agents' release assets. It authenticates with
// GITHUB_TOKEN / GH_TOKEN when set (the workflow passes the Actions token) so
// downloads are not subject to the per-IP rate limit shared by every job on a
// runner, and falls back to the public download URLs otherwise — see
// internal/ghrelease.
var releases = &ghrelease.Client{
	Warn: func(format string, args ...any) { fmt.Fprintf(os.Stderr, "e2e: "+format+"\n", args...) },
}

// install downloads the asset and writes its member to dest as an executable.
func (r githubRelease) install(dest string) error {
	return releases.Install(context.Background(), r.repo, r.tag, r.asset, r.member, dest)
}

// installCrush installs the Crush release for version and this OS/arch into dir.
func installCrush(dir, version string) error {
	goos := map[string]string{"linux": "Linux", "darwin": "Darwin"}[runtime.GOOS]
	arch := map[string]string{"amd64": "x86_64", "arm64": "arm64"}[runtime.GOARCH]
	if goos == "" || arch == "" {
		return fmt.Errorf("no crush release for %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	return githubRelease{
		repo: "charmbracelet/crush", tag: "v" + version,
		asset:  fmt.Sprintf("crush_%s_%s_%s.tar.gz", version, goos, arch),
		member: "crush",
	}.install(filepath.Join(dir, "crush"))
}

// installCodex installs the Codex release for version and this OS/arch into
// dir: a single native binary named after the Rust target triple.
func installCodex(dir, version string) error {
	arch := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH]
	sys := map[string]string{"linux": "unknown-linux-musl", "darwin": "apple-darwin"}[runtime.GOOS]
	if arch == "" || sys == "" {
		return fmt.Errorf("no codex release for %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	triple := arch + "-" + sys
	return githubRelease{
		repo: "openai/codex", tag: "rust-v" + version,
		asset:  "codex-" + triple + ".tar.gz",
		member: "codex-" + triple,
	}.install(filepath.Join(dir, "codex"))
}

// installOpencode installs the opencode release for version and this OS/arch
// into dir: a .tar.gz on Linux, a .zip on macOS. This follows
// https://opencode.ai/install, minus its "-baseline" (no-AVX2) variant, which
// no supported CI runner or developer machine needs.
func installOpencode(dir, version string) error {
	arch := map[string]string{"amd64": "x64", "arm64": "arm64"}[runtime.GOARCH]
	if arch == "" || (runtime.GOOS != "linux" && runtime.GOOS != "darwin") {
		return fmt.Errorf("no opencode release for %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	target := runtime.GOOS + "-" + arch
	if runtime.GOOS == "linux" && isMusl() {
		target += "-musl"
	}
	ext := map[string]string{"linux": ".tar.gz", "darwin": ".zip"}[runtime.GOOS]
	return githubRelease{
		repo: "anomalyco/opencode", tag: "v" + version,
		asset:  "opencode-" + target + ext,
		member: "opencode",
	}.install(filepath.Join(dir, "opencode"))
}

// claudeCodeReleases is the download base of Claude Code's native (non-npm)
// distribution — the one https://claude.ai/install.sh uses. Each version
// publishes a manifest.json with a SHA-256 per platform, and the binary at
// <version>/<platform>/claude.
const claudeCodeReleases = "https://downloads.claude.ai/claude-code-releases"

// installClaudeCode downloads the native Claude Code binary for version and
// this OS/arch into dir, verifying it against the release manifest.
func installClaudeCode(dir, version string) error {
	arch := map[string]string{"amd64": "x64", "arm64": "arm64"}[runtime.GOARCH]
	if arch == "" || (runtime.GOOS != "linux" && runtime.GOOS != "darwin") {
		return fmt.Errorf("no claude-code release for %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	platform := runtime.GOOS + "-" + arch
	if runtime.GOOS == "linux" && isMusl() {
		platform += "-musl"
	}

	var manifest struct {
		Platforms map[string]struct {
			Checksum string `json:"checksum"`
		} `json:"platforms"`
	}
	body, err := fetch(claudeCodeReleases + "/" + version + "/manifest.json")
	if err != nil {
		return err
	}
	err = json.NewDecoder(body).Decode(&manifest)
	body.Close()
	if err != nil {
		return fmt.Errorf("decoding claude-code manifest: %w", err)
	}
	want := manifest.Platforms[platform].Checksum
	if want == "" {
		return fmt.Errorf("claude-code %s has no build for %s", version, platform)
	}

	body, err = fetch(claudeCodeReleases + "/" + version + "/" + platform + "/claude")
	if err != nil {
		return err
	}
	defer body.Close()
	sum := sha256.New()
	if err := writeExecutable(filepath.Join(dir, "claude"), io.TeeReader(body, sum)); err != nil {
		return err
	}
	if got := hex.EncodeToString(sum.Sum(nil)); got != want {
		return fmt.Errorf("claude-code %s/%s checksum mismatch: got %s, manifest says %s", version, platform, got, want)
	}
	return nil
}

// grokReleases are the download bases of Grok Build's distribution, the ones
// https://x.ai/cli/install.sh uses: the x.ai front first, then the bucket
// behind it. Each version publishes grok-<version>-<os>-<arch>, plain and
// gzip-compressed, with no checksum alongside (see grokSHA256).
var grokReleases = []string{"https://x.ai/cli", "https://storage.googleapis.com/grok-build-public-artifacts/cli"}

// installGrok downloads the Grok Build binary for version and this OS/arch
// into dir, trying each mirror in turn and verifying the pinned checksum when
// version is GrokVersion.
func installGrok(dir, version string) error {
	goos := map[string]string{"linux": "linux", "darwin": "macos"}[runtime.GOOS]
	arch := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH]
	if goos == "" || arch == "" {
		return fmt.Errorf("no grok release for %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	platform := goos + "-" + arch
	want := ""
	if version == GrokVersion {
		if want = grokSHA256[platform]; want == "" {
			return fmt.Errorf("no pinned grok %s checksum for %s", version, platform)
		}
	}
	var errs []error
	for _, base := range grokReleases {
		err := installGrokFrom(fmt.Sprintf("%s/grok-%s-%s.gz", base, version, platform), filepath.Join(dir, "grok"), want)
		if err == nil {
			return nil
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// installGrokFrom downloads one gzip-compressed binary to dest, checking its
// SHA-256 against want unless want is empty.
func installGrokFrom(url, dest, want string) error {
	body, err := fetch(url)
	if err != nil {
		return err
	}
	defer body.Close()
	gz, err := gzip.NewReader(body)
	if err != nil {
		return fmt.Errorf("%s: %w", url, err)
	}
	sum := sha256.New()
	if err := writeExecutable(dest, io.TeeReader(gz, sum)); err != nil {
		return fmt.Errorf("%s: %w", url, err)
	}
	if got := hex.EncodeToString(sum.Sum(nil)); want != "" && got != want {
		os.Remove(dest)
		return fmt.Errorf("%s: checksum mismatch: got %s, pinned %s", url, got, want)
	}
	return nil
}

// installPi installs the pi release for version and this OS/arch into dir.
// pi is a Bun-compiled binary that reads files shipped beside it (its
// package.json, themes, wasm, native helpers), so the whole archive is
// extracted, minus its top-level pi/ directory.
func installPi(dir, version string) error {
	arch := map[string]string{"amd64": "x64", "arm64": "arm64"}[runtime.GOARCH]
	if arch == "" || (runtime.GOOS != "linux" && runtime.GOOS != "darwin") {
		return fmt.Errorf("no pi release for %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	asset := fmt.Sprintf("pi-%s-%s.tar.gz", runtime.GOOS, arch)
	body, err := releases.Open(context.Background(), "earendil-works/pi", "v"+version, asset)
	if err != nil {
		return err
	}
	defer body.Close()
	gz, err := gzip.NewReader(body)
	if err != nil {
		return fmt.Errorf("%s: %w", asset, err)
	}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%s: %w", asset, err)
		}
		_, rel, ok := strings.Cut(filepath.Clean(hdr.Name), string(filepath.Separator))
		if !ok || rel == "" || !filepath.IsLocal(rel) {
			continue
		}
		dest := filepath.Join(dir, rel)
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(dest, 0755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
				return err
			}
			f, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(hdr.Mode)&0755|0644)
			if err != nil {
				return err
			}
			_, err = io.Copy(f, tr)
			if err := errors.Join(err, f.Close()); err != nil {
				return err
			}
		}
	}
}

// antigravityReleases is the download base of Antigravity CLI's
// distribution, the one https://antigravity.google/cli/install.sh resolves
// through its manifests: <release>/<platform dir>/<archive>.
const antigravityReleases = "https://storage.googleapis.com/antigravity-public/antigravity-cli"

// installAntigravity downloads the Antigravity CLI archive for release and
// this OS/arch, verifies its pinned SHA-512 when release is
// AntigravityRelease, and installs its antigravity member as dir/agy, the
// name install.sh gives it.
func installAntigravity(dir, release string) error {
	platform := runtime.GOOS + "/" + runtime.GOARCH
	if runtime.GOOS == "linux" && isMusl() {
		platform += "-musl"
	}
	asset := map[string]string{
		"linux/amd64":      "linux-x64/cli_linux_x64.tar.gz",
		"linux/arm64":      "linux-arm/cli_linux_arm64.tar.gz",
		"linux/amd64-musl": "linux-x64-musl/cli_linux_x64_musl.tar.gz",
		"linux/arm64-musl": "linux-arm-musl/cli_linux_arm64_musl.tar.gz",
		"darwin/arm64":     "darwin-arm/cli_mac_arm64.tar.gz",
		"darwin/amd64":     "darwin-x64/cli_mac_x64.tar.gz",
	}[platform]
	if asset == "" {
		return fmt.Errorf("no antigravity release for %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	want := ""
	if release == AntigravityRelease {
		if want = antigravitySHA512[asset]; want == "" {
			return fmt.Errorf("no pinned antigravity %s checksum for %s", release, asset)
		}
	}
	url := antigravityReleases + "/" + release + "/" + asset
	body, err := fetch(url)
	if err != nil {
		return err
	}
	defer body.Close()
	// Verify the whole archive before trusting any of it.
	archive := filepath.Join(dir, "agy.tar.gz")
	sum := sha512.New()
	if err := writeExecutable(archive, io.TeeReader(body, sum)); err != nil {
		return err
	}
	defer os.Remove(archive)
	if got := hex.EncodeToString(sum.Sum(nil)); want != "" && got != want {
		return fmt.Errorf("%s: checksum mismatch: got %s, pinned %s", url, got, want)
	}
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("%s: %w", url, err)
	}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("%s: no antigravity binary in the archive", url)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", url, err)
		}
		if hdr.Typeflag == tar.TypeReg && filepath.Clean(hdr.Name) == "antigravity" {
			return writeExecutable(filepath.Join(dir, "agy"), tr)
		}
	}
}

// isMusl reports whether this Linux host uses musl rather than glibc, the way
// Claude Code's installer detects it.
func isMusl() bool {
	for _, lib := range []string{"/lib/libc.musl-x86_64.so.1", "/lib/libc.musl-aarch64.so.1"} {
		if _, err := os.Stat(lib); err == nil {
			return true
		}
	}
	return false
}

// fetch GETs url and returns the body, failing on a non-200 status.
func fetch(url string) (io.ReadCloser, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	return resp.Body, nil
}

// writeExecutable writes r to path with mode 0755.
func writeExecutable(path string, r io.Reader) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, r)
	return errors.Join(err, f.Close())
}
