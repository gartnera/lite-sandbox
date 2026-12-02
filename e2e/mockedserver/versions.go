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
	CrushVersion = "0.104.0"
	// CodexVersion is an openai/codex GitHub release (tag rust-v<version>).
	CodexVersion = "0.173.0"
	// ClaudeCodeVersion is a Claude Code release, fetched from the native
	// distribution that https://claude.ai/install.sh uses.
	ClaudeCodeVersion = "2.1.334"
	// OpencodeVersion is an anomalyco/opencode v1 GitHub release (without the "v").
	OpencodeVersion = "1.19.6"
	// OpencodeV2Version is an anomalyco/opencode v2 GitHub release (without
	// the "v"). v2 changed the config format, so both majors are tested.
	OpencodeV2Version = "2.4.3"
	// GrokVersion is a Grok Build release, fetched from the distribution that
	// https://x.ai/cli/install.sh uses.
	GrokVersion = "1.0.98"
	// PiVersion is an earendil-works/pi GitHub release (without the "v").
	PiVersion = "1.7.0"
	// AntigravityRelease is an Antigravity CLI (agy) release, as
	// <version>-<build> in its download path, fetched from the distribution
	// that https://antigravity.google/cli/install.sh uses (whose per-platform
	// manifests name the latest release's URL and SHA-512).
	AntigravityRelease = "1.5.21-6662629461196800"
)

// antigravitySHA512 pins the SHA-512 of the AntigravityRelease archive per
// platform, copied from the distribution's manifests at
// https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests/<os>_<arch>[_musl].json
// (which only describe the latest release). Update it with
// AntigravityRelease; an E2E_ANTIGRAVITY_RELEASE override runs unverified.
var antigravitySHA512 = map[string]string{
	"linux-x64/cli_linux_x64.tar.gz":             "bc704c0539f15dcf6f9b0661a68a2a5c18d63ef5e87061b677200e0c2f44cb93ab8920fd3db609cd54b061559620734955112fdc64900ddaa7c48ad621dc06ae",
	"linux-arm/cli_linux_arm64.tar.gz":           "1a8bba2c2a1397b614be1df2101c5dad3f238a56332831ff464079ddafa1e893f6b5a68fb05a0f316e50ae4b5297acba93c1ddef230bcfe1192d23c14c49623d",
	"linux-x64-musl/cli_linux_x64_musl.tar.gz":   "877aa7aca73fe55e247fe3706714f6c4e67b4491502a344e71255df059b317374bb903b3480d4f82a137ba1bea3b9dd21584f076daf919d07faa4ab69e5881f6",
	"linux-arm-musl/cli_linux_arm64_musl.tar.gz": "790bdeecc30d3fe9df1bf3074ad19c7342bb45fbe0e327730785925ec7711eda79c1e8938afebe379c1e0ca9f3308fb5e39d046beec56e467c16339e16bc6858",
	"darwin-arm/cli_mac_arm64.tar.gz":            "57774b4dfe6450f0be611f108fb5321d821291631fcee9372f4630d373426a41085b22883c4b33540f28e9b666b64a4dc21b45f42059223ec373e5ed1ef288fe",
	"darwin-x64/cli_mac_x64.tar.gz":              "1127942c313690d61522fcb7f23d33b4763e04a6ec0bfae3a79a1fb00bdc529f11b82223f74b4edc57a870381ccc295258a0f352a0b3d1adb6685644b43f9e8e",
}

// grokSHA256 pins the SHA-256 of the (decompressed) GrokVersion binary per
// <os>-<arch>, since Grok's distribution publishes no checksum. Update it
// with GrokVersion; an E2E_GROK_VERSION override runs unverified.
var grokSHA256 = map[string]string{
	"linux-x86_64":  "60e9ae9afbe0f06ed154877593a31a26460b6bc61374ebab1ec1009261c5b0aa",
	"linux-aarch64": "3b8c74a2131245730738765e2a15699f594f067e74cfd4121352062cd4915a20",
	"macos-aarch64": "24f2280ab78d679b0cee09d3714845ca466034f8a8ec95b061f33ba12b7c3351",
	"macos-x86_64":  "ecef42ef000123b5360c348ac9ae1db72882756180f0c9fbdab1e9a55a16977d",
}
