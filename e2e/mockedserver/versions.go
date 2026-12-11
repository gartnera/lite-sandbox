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
	CrushVersion = "0.105.0"
	// CodexVersion is an openai/codex GitHub release (tag rust-v<version>).
	CodexVersion = "0.175.0"
	// ClaudeCodeVersion is a Claude Code release, fetched from the native
	// distribution that https://claude.ai/install.sh uses.
	ClaudeCodeVersion = "2.1.340"
	// OpencodeVersion is an anomalyco/opencode v1 GitHub release (without the "v").
	OpencodeVersion = "1.19.6"
	// OpencodeV2Version is an anomalyco/opencode v2 GitHub release (without
	// the "v"). v2 changed the config format, so both majors are tested.
	OpencodeV2Version = "2.5.0"
	// GrokVersion is a Grok Build release, fetched from the distribution that
	// https://x.ai/cli/install.sh uses.
	GrokVersion = "1.0.106"
	// PiVersion is an earendil-works/pi GitHub release (without the "v").
	PiVersion = "1.8.0"
	// AntigravityRelease is an Antigravity CLI (agy) release, as
	// <version>-<build> in its download path, fetched from the distribution
	// that https://antigravity.google/cli/install.sh uses (whose per-platform
	// manifests name the latest release's URL and SHA-512).
	AntigravityRelease = "1.5.27-6126849739325440"
)

// antigravitySHA512 pins the SHA-512 of the AntigravityRelease archive per
// platform, copied from the distribution's manifests at
// https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests/<os>_<arch>[_musl].json
// (which only describe the latest release). Update it with
// AntigravityRelease; an E2E_ANTIGRAVITY_RELEASE override runs unverified.
var antigravitySHA512 = map[string]string{
	"linux-x64/cli_linux_x64.tar.gz":             "10e4b681c388e020d56f25e07c1838d5dee2a23a57b2cd36bc354c02a58d212b6cbc3b0b7e713c8acd697ac1e74317abbd60aeebb6351ae21c3a158c7ecef8be",
	"linux-arm/cli_linux_arm64.tar.gz":           "a3fd0c0844122e9c49471dca97064a34767291243466465be87ade0a258c2f3f36b206b3d0b3c4d281464a8541f56f8675c179952bb258b75d018b95e4d2bf23",
	"linux-x64-musl/cli_linux_x64_musl.tar.gz":   "636f1ac4050ea1a3b6c322fa74b758805c35323e5c17d652820916d1c1e249925fea0f5a84a43a238db6cf0b5a5114462d6925ed7281a601508cfb1703d130fb",
	"linux-arm-musl/cli_linux_arm64_musl.tar.gz": "f5eb581d81cebb247c7a5aefb8d6cdb1db75cb2e5a44aa438697486a1df95e919716dccd681978cbff3ecf6e401651c3decd2587cdddce1090207f609d1e66ab",
	"darwin-arm/cli_mac_arm64.tar.gz":            "3a6b3b50c27d2977439518818bfedb18f76df7248be7b0a9fe8cfdc2fd70e1fdd761be1fff08ef58311f9b90484ae80cf169d00a4925ecbdd8307875423b1ff2",
	"darwin-x64/cli_mac_x64.tar.gz":              "bb9490c4279769d4e5a0c9e8719ef16e77a40815bc42f5ea5a7f67c6b93148d39c8e8ced5faacdd225532967f7b42bf6363dd525b9974a443bd0d30f5e75289a",
}

// grokSHA256 pins the SHA-256 of the (decompressed) GrokVersion binary per
// <os>-<arch>, since Grok's distribution publishes no checksum. Update it
// with GrokVersion; an E2E_GROK_VERSION override runs unverified.
var grokSHA256 = map[string]string{
	"linux-x86_64":  "73e6e0dcb737e85ead1f463073fae12662262493e4bbc4df5368042ae0bfa1cd",
	"linux-aarch64": "235612a56544557bef8cac1b4384a1c17e817df857e640f3f945a2d848fdec13",
	"macos-aarch64": "3ee7ba24e3c1b8252882d5ccd4e30c3b0d0c245527266f81447a1ba20e80ae42",
	"macos-x86_64":  "2dfc822e957803ccd70e5836fb74fef2b79f3aba4f232f333a6bfae631581644",
}
