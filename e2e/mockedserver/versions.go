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
	CrushVersion = "1.1.0"
	// CodexVersion is an openai/codex GitHub release (tag rust-v<version>).
	CodexVersion = "0.180.0"
	// ClaudeCodeVersion is a Claude Code release, fetched from the native
	// distribution that https://claude.ai/install.sh uses.
	ClaudeCodeVersion = "2.1.357"
	// OpencodeVersion is an anomalyco/opencode v1 GitHub release (without the "v").
	OpencodeVersion = "1.19.6"
	// OpencodeV2Version is an anomalyco/opencode v2 GitHub release (without
	// the "v"). v2 changed the config format, so both majors are tested.
	OpencodeV2Version = "2.6.7"
	// GrokVersion is a Grok Build release, fetched from the distribution that
	// https://x.ai/cli/install.sh uses.
	GrokVersion = "1.0.116"
	// PiVersion is an earendil-works/pi GitHub release (without the "v").
	PiVersion = "1.11.0"
	// AntigravityRelease is an Antigravity CLI (agy) release, as
	// <version>-<build> in its download path, fetched from the distribution
	// that https://antigravity.google/cli/install.sh uses (whose per-platform
	// manifests name the latest release's URL and SHA-512).
	AntigravityRelease = "1.6.3-6436761342181376"
)

// antigravitySHA512 pins the SHA-512 of the AntigravityRelease archive per
// platform, copied from the distribution's manifests at
// https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests/<os>_<arch>[_musl].json
// (which only describe the latest release). Update it with
// AntigravityRelease; an E2E_ANTIGRAVITY_RELEASE override runs unverified.
var antigravitySHA512 = map[string]string{
	"linux-x64/cli_linux_x64.tar.gz":             "f54007ef7aaafea36535459780c4450f86bf37c402503a87d880363645400eab63fda19fcf2deb55e451bbf901968ece1590e648a91e43be3ac072314ce1104f",
	"linux-arm/cli_linux_arm64.tar.gz":           "2dfabab22d081f94d9b6abfddd2a06dc2afacbd64fc13889d128f644c1cdc1742db510351c38925a12d1f5da2c7c9bab5ce88f938df62517d8205e4e25b741a6",
	"linux-x64-musl/cli_linux_x64_musl.tar.gz":   "0f8eac643067d2002cffe3d62a0ed87e1ee2341b1c5d90ceb90d9f2d3858b1e5ff96d27db648cfee3267b6567b2c2401dc799ce3b01a47a5538aa2ace4437118",
	"linux-arm-musl/cli_linux_arm64_musl.tar.gz": "082cb61fa0439c7e640b040b561c8a61ab547e4843328439b46908cd70d3d9070070128c8018b3981a6417972371302cc812f1585305c6541139fb44c0729afe",
	"darwin-arm/cli_mac_arm64.tar.gz":            "715a299e17b68ae6231e33f5759cc96d8f96294bee14b2774d62559e42a97e65cb9663bf8aeb79f50aaadf0277fc1a013a750a180f8fbe42e607bcf22f65e78d",
	"darwin-x64/cli_mac_x64.tar.gz":              "ddf391a886e021effcdbeee9eabaee4650c76c6211a42c7b0031596a04fe36709b34b8a626974e2b4c832851b6f92b8d6ab4487a7eeeb896bdd5bf5f478dd4b1",
}

// grokSHA256 pins the SHA-256 of the (decompressed) GrokVersion binary per
// <os>-<arch>, since Grok's distribution publishes no checksum. Update it
// with GrokVersion; an E2E_GROK_VERSION override runs unverified.
var grokSHA256 = map[string]string{
	"linux-x86_64":  "96b7d436d7405eb8b4da5ad5fd9f97c900b8d63175682aa41db119a5ec1c29c0",
	"linux-aarch64": "a6ca2d0d93579b4f035037e791e0c2079929a4c905ce61a6fe037ce82636f07c",
	"macos-aarch64": "f9a61bb280d4f9995055986ff31d7f802fd4877d65fd4082e12a98c87d6e080f",
	"macos-x86_64":  "c45c677101be90cc6880560342a3bd8de07d7b4672ca94e06f07e08665d8c946",
}
