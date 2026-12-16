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
	CrushVersion = "1.0.0"
	// CodexVersion is an openai/codex GitHub release (tag rust-v<version>).
	CodexVersion = "0.178.0"
	// ClaudeCodeVersion is a Claude Code release, fetched from the native
	// distribution that https://claude.ai/install.sh uses.
	ClaudeCodeVersion = "2.1.348"
	// OpencodeVersion is an anomalyco/opencode v1 GitHub release (without the "v").
	OpencodeVersion = "1.19.6"
	// OpencodeV2Version is an anomalyco/opencode v2 GitHub release (without
	// the "v"). v2 changed the config format, so both majors are tested.
	OpencodeV2Version = "2.5.1"
	// GrokVersion is a Grok Build release, fetched from the distribution that
	// https://x.ai/cli/install.sh uses.
	GrokVersion = "1.0.112"
	// PiVersion is an earendil-works/pi GitHub release (without the "v").
	PiVersion = "1.10.0"
	// AntigravityRelease is an Antigravity CLI (agy) release, as
	// <version>-<build> in its download path, fetched from the distribution
	// that https://antigravity.google/cli/install.sh uses (whose per-platform
	// manifests name the latest release's URL and SHA-512).
	AntigravityRelease = "1.5.31-6688508300099584"
)

// antigravitySHA512 pins the SHA-512 of the AntigravityRelease archive per
// platform, copied from the distribution's manifests at
// https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests/<os>_<arch>[_musl].json
// (which only describe the latest release). Update it with
// AntigravityRelease; an E2E_ANTIGRAVITY_RELEASE override runs unverified.
var antigravitySHA512 = map[string]string{
	"linux-x64/cli_linux_x64.tar.gz":             "b9ac5518d117a83a2e785a9d8e82f923a3b90fc2babf412fce90d374d82627a1b40e3b54896420e70b2cb2ecbdd92ba83f14b1400ca543d377da1ade3437bb9b",
	"linux-arm/cli_linux_arm64.tar.gz":           "1d9356f01104f43ad851009ad0afd28edf909fe8e3d217469714841a44e38f788617468fa46990b95a53d3e56b7fe3602b76dc8781364215ddd6d498cd1527b9",
	"linux-x64-musl/cli_linux_x64_musl.tar.gz":   "11a0ce133eaa77ecfe392b569a25eea1fda26f2a468d975f466dddb16b943c5699d522681913106d2b36f375af59cc3c2878196385224a9208e1dd60e1b5a0f6",
	"linux-arm-musl/cli_linux_arm64_musl.tar.gz": "7be88be634e9bfa30189c5660c71ef2f0e5b24392c4468ae96b83dbb331880b79b68c7afee190c74f891a7486d52b22da5cea8d9dd71246f30f6ec0269cdb00e",
	"darwin-arm/cli_mac_arm64.tar.gz":            "2020075cd98915b64e9dbeb2344ad774e6b1119b568473b492e94c7943f2524d80d2f9b31f685b1c1a84e55d89c8648d9ef8dc6b25221bd3e3968b7b01fce76b",
	"darwin-x64/cli_mac_x64.tar.gz":              "02c0d1ba73a8f0b8f5971463d8188aad4f9a21cf29d159b90ec0f3f2166e4ecbb8943734b3dbd4c29255f7882eb524ddde77fabd82be305334e7b7093ed5dcf4",
}

// grokSHA256 pins the SHA-256 of the (decompressed) GrokVersion binary per
// <os>-<arch>, since Grok's distribution publishes no checksum. Update it
// with GrokVersion; an E2E_GROK_VERSION override runs unverified.
var grokSHA256 = map[string]string{
	"linux-x86_64":  "ceafd11e39f97a608b7ff467bc7830a4f2102ae5ca2465445f032c12e2233145",
	"linux-aarch64": "9c6df4f65f27989298260b52bc206404472b2b878b803cf094115fbac07b9d27",
	"macos-aarch64": "ac589c5944722f099731e54e6e8ed13964c87a84440efc97fe7a73105c04dbd0",
	"macos-x86_64":  "7216ae4fbdde3ed0aac383c7857e672d4b2e1e2425b1b41038967cfe5b45d75b",
}
