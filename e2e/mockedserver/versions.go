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
	// Held at 0.99.0: from 0.100.0 (charmbracelet/crush 2000857d, the
	// coalescing pubsub broker) `crush run` can return when the agent finishes
	// before printing the final message's last update, so the answer is
	// intermittently missing from its output.
	CrushVersion = "0.99.0"
	// CodexVersion is an openai/codex GitHub release (tag rust-v<version>).
	CodexVersion = "0.172.0"
	// ClaudeCodeVersion is a Claude Code release, fetched from the native
	// distribution that https://claude.ai/install.sh uses.
	ClaudeCodeVersion = "2.1.332"
	// OpencodeVersion is an anomalyco/opencode v1 GitHub release (without the "v").
	OpencodeVersion = "1.19.6"
	// OpencodeV2Version is an anomalyco/opencode v2 GitHub release (without
	// the "v"). v2 changed the config format, so both majors are tested.
	OpencodeV2Version = "2.4.1"
	// GrokVersion is a Grok Build release, fetched from the distribution that
	// https://x.ai/cli/install.sh uses.
	GrokVersion = "1.0.92"
	// PiVersion is an earendil-works/pi GitHub release (without the "v").
	PiVersion = "1.6.0"
	// AntigravityRelease is an Antigravity CLI (agy) release, as
	// <version>-<build> in its download path, fetched from the distribution
	// that https://antigravity.google/cli/install.sh uses (whose per-platform
	// manifests name the latest release's URL and SHA-512).
	AntigravityRelease = "1.5.20-6722198040346624"
)

// antigravitySHA512 pins the SHA-512 of the AntigravityRelease archive per
// platform, copied from the distribution's manifests at
// https://antigravity-cli-auto-updater-974169037036.us-central1.run.app/manifests/<platform>.json
// (which only describe the latest release). Update it with
// AntigravityRelease; an E2E_ANTIGRAVITY_RELEASE override runs unverified.
var antigravitySHA512 = map[string]string{
	"linux-x64/cli_linux_x64.tar.gz":             "18f3e9fde2aa605762b1b0950915fa6675ec19c2fbc207119ef20b1e8ff02ff6a85e5c7b90e3db44004127dc32bd0b5da717284624d339b7c559a143a30f2f4c",
	"linux-arm/cli_linux_arm64.tar.gz":           "03b1ead36217ab57eb10ab7ddeb2957133da12011b8b579786419a35c51a94757a66240af2cbd0e6de20a29020f9c8447d46baf8e812330f3f351e247f3755df",
	"linux-x64-musl/cli_linux_x64_musl.tar.gz":   "0d25dec7e1dc0cb27ad18bafcf9ed49a8989f6c5d2449e39f41ea68ec174aaeb841ca8d1164c7615a1fd390bd629f35963d27ff1f9008c31aef85052d4b69b33",
	"linux-arm-musl/cli_linux_arm64_musl.tar.gz": "f474818339e97175d43f31a543bd700f5614ca1b6dfae7794677ecbcd2ab355a2ac1baef9e4294e11f1af33dc219d0d83cd88738d36201c3b5e8ee25c520c645",
	"darwin-arm/cli_mac_arm64.tar.gz":            "06e86a6cf6d7a23b81228675603bd7550bdb5d491d78fb01100dad8880b07e87435c40f636399bf3437ab377712d5d35f180041c7324b8a1c4860428e60779c0",
	"darwin-x64/cli_mac_x64.tar.gz":              "3f273dbc3c672ca1b60e70eb817518cad09a382c5db4b418bb9d58ac2a791e0a07be4983a14a8f85ec008c64d2bdb620a7f2be55a6e763a3d69489bf7402472a",
}

// grokSHA256 pins the SHA-256 of the (decompressed) GrokVersion binary per
// <os>-<arch>, since Grok's distribution publishes no checksum. Update it
// with GrokVersion; an E2E_GROK_VERSION override runs unverified.
var grokSHA256 = map[string]string{
	"linux-x86_64":  "add4d201dbf2c0bd6077a36feb55a76939de30bae48dbb06f16b2307d38ceacb",
	"linux-aarch64": "8c74f1dc6cdc1befff6b9faada06bec4cf6759d04f2a60cdc28ece5ff696b44f",
	"macos-aarch64": "8b5f67b24f2cc9a4341d8e2eb7f67e3228d7d647ed04752a4f932f7133e5ab08",
	"macos-x86_64":  "66b7a3ef1d647280ac649b68d89b5a3d4800b1ae9df76707c011e2d400858ea9",
}
