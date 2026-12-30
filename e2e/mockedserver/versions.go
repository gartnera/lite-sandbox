// Package mockedserver drives real agent binaries (Crush, Codex, Claude Code,
// opencode v1 and v2, Grok Build, pi, Antigravity CLI) through
// `lite-sandbox install` and a non-interactive run against a mocked model
// server (the mockmodel package), so it needs no API key. The sibling
// e2e/claude suite uses a real model instead. See the *_test.go files; this file pins the agent
// versions the suite provisions.
package mockedserver

// Pinned agent releases. TestMain downloads exactly these into e2e/mockedserver/.bin/agents
// (locally and in CI, which caches that directory keyed on this file), so a
// run is reproducible on any machine. Bump deliberately, and re-run the suite.
const (
	// CrushVersion is a charmbracelet/crush GitHub release (without the "v").
	CrushVersion = "1.2.1"
	// CodexVersion is an openai/codex GitHub release (tag rust-v<version>).
	CodexVersion = "0.180.0"
	// ClaudeCodeVersion is a Claude Code release, fetched from the native
	// distribution that https://claude.ai/install.sh uses.
	ClaudeCodeVersion = "2.1.358"
	// OpencodeVersion is an anomalyco/opencode v1 GitHub release (without the "v").
	OpencodeVersion = "1.19.6"
	// OpencodeV2Version is an anomalyco/opencode v2 GitHub release (without
	// the "v"). v2 changed the config format, so both majors are tested.
	OpencodeV2Version = "2.7.0"
	// GrokVersion is a Grok Build release, fetched from the distribution that
	// https://x.ai/cli/install.sh uses.
	GrokVersion = "1.0.122"
	// PiVersion is an earendil-works/pi GitHub release (without the "v").
	PiVersion = "1.12.0"
	// AntigravityRelease is an Antigravity CLI (agy) release, as
	// <version>-<build> in its download path, fetched from the distribution
	// that https://antigravity.google/cli/install.sh uses (whose per-platform
	// manifests name the latest release's URL and SHA-512).
	AntigravityRelease = "1.6.6-5246849309868032"
)

// antigravitySHA512 pins the SHA-512 of the AntigravityRelease archive per
// platform, copied from the distribution's manifests at
// https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests/<os>_<arch>.json
// (which only describe the latest release). Update it with
// AntigravityRelease; an E2E_ANTIGRAVITY_RELEASE override runs unverified.
var antigravitySHA512 = map[string]string{
	"linux-x64/cli_linux_x64.tar.gz":   "c094bc26f28e5fe1808ad9dc68362cb1e3d3baa02ddbc7431da85aee76a240887556cb34f412810cc953851b32e5cb9667013795d574b1bcfbb637c89f49c96a",
	"linux-arm/cli_linux_arm64.tar.gz": "cadbc20a94043e7fd7d0c5441bdb98f8545171e8f9aa4f6cd68656278e12d6a9b1853928e26e334133bd6f0ecf25aaa74622f2f76960ee92f308c342e648e900",
	"darwin-arm/cli_mac_arm64.tar.gz":  "664171a394974cad3fe068cc7bb3b3885afe2e4faf3bb65f1f3c296b9d2d764a984d763c5d7920ad107ebd30a49f9fe58761222b8d0d5bc9c38315f2eb69af4c",
	"darwin-x64/cli_mac_x64.tar.gz":    "88f5fd32f372ec3e2dff68422e1348b72e645546c633e53828d42b2741ebdd8e6d4d16bd8e2907909337c3f6345aa9b96dadc840b4796867f7d5f292e9e651ea",
}

// grokSHA256 pins the SHA-256 of the (decompressed) GrokVersion binary per
// <os>-<arch>, since Grok's distribution publishes no checksum. Update it
// with GrokVersion; an E2E_GROK_VERSION override runs unverified.
var grokSHA256 = map[string]string{
	"linux-x86_64":  "a13cf78925562bfd98517f272675d735f6881b4983ca40862bc89dee8f9e87f3",
	"linux-aarch64": "2c57d898e74b9fb4628ed68cae197c8d7bf791414f3b3e541bb082f454167296",
	"macos-aarch64": "0a819a8818d0fa17c3bba861eb733e4d92998730af2c786bd9e616bd8501fd39",
	"macos-x86_64":  "0453c9648c78f7a2086efa285fe753661580801bbd5cf315abc6647baf565285",
}
