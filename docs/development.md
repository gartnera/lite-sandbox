# Building & Development

## Building

```bash
go install .            # Build and install lite-sandbox to $GOPATH/bin
lite-sandbox install    # Configure the detected agent CLIs
```

`go build -o lite-sandbox` builds the binary in the working directory instead.

## Development

```bash
go test ./...              # Run all tests
go test -v ./tool/...      # Run tool package tests with verbose output
```

The `Docs` workflow runs [lychee](https://github.com/lycheeverse/lychee) on every Markdown file to check relative links and `#anchor` fragments, with the options in `lychee.toml` (offline; external URLs aren't fetched). To run the same check locally:

```bash
lychee './**/*.md'
```

### Headless development with `autodev`

The repository ships a Claude Code skill, `autodev`
(`.claude/skills/autodev/SKILL.md`), that takes a feature or fix all the way to
a merged pull request without check-ins. It implements the change, tests only
the packages it judges the change affects and leaves full coverage to CI, then
commits, rebases, runs a code review, then a separate security review when
the diff touches the sandbox's security boundary, triages the findings, and
opens a PR with one `release:*` label. It enables auto-merge as soon as the
PR is open, so the checks `main` requires gate the merge, and it keeps fixing CI failures and merge conflicts until the PR
merges. It fixes pre-existing problems it finds in the same PR, each in its
own commit, when the requested change needs them to be coherent, when they
block it, or when the fix is under 40 lines. It reports the rest as GitHub
issues, searching existing issues and PRs first so it reuses an issue instead
of filing a duplicate. Start it with `/autodev <request>`, or include the
word "autodev" in a prompt.

### Adding or changing a command

Everything the sandbox knows about how a command treats its arguments is one
`commandSpec` entry in `commandTable` (`tool/bash_sandboxed/commands_table.go`),
a single statically declared table: its argument validator, whether its paths
are checked against the write set, what its option values and operands are,
any paths its own syntax hides from the generic check, and, for a wrapper, the
command it runs. The static walk, the runtime handlers, the path checks,
wrapper recursion, and routing all look the command up there, so none of them
change when a command is added. A command with no entry is a plain reader. To
add one:

1. Put it on the whitelist: `allowedCommands` (`commands.go`) for a built-in,
   or a profile in `config/profiles.go`; a command a config section allows
   goes in `config/section_commands.go`.
2. Add its `commandTable` entry. Never walk an argv by hand: declare the
   command's options as an `optSpec` (`opts.go`), from its `--help` or man
   page (every option that takes a value, plus the long flags so
   abbreviations expand as the tool expands them), and what its option values
   and operands are as an `argLayout` (`arg_layout.go`; `commands_core.go` has
   the coreutils-style ones). The command line is parsed by
   [`jonathonwebb/getopt`](https://github.com/jonathonwebb/getopt), a port of
   glibc's `getopt_long`, under both GNU permutation and a stop at the first
   operand (`POSIXLY_CORRECT`, BSD tools). A new wrapper is an entry in
   `wrapperSpecs` (`wrappers.go`), and its `commandTable` entry takes its
   `layout` (`wrapperSpec.commandLayout`; a command that finds its tool
   another way, like `xcrun`, supplies its own), plus `replaceStrings` if
   its options make it put its input in the command it runs (`xargs -I`).
   Every check that looks through a chain of wrappers walks it with
   `wrapperLayers`, which reads only those two fields, so none of them
   names a wrapper.
3. Add the new command lines to `getoptVectors` (`opts_test.go`).
   `TestGetoptMatchesGlibc` checks the parser's reading of each against
   util-linux `getopt(1)`, which parses with glibc itself (skipped where it
   isn't installed, as on macOS).
4. If the command must not see part of the environment, add that to
   `restrictCommandEnv` (`ssh_agent.go`), which every exec path applies.

### Supporting another agent in the hook

The PreToolUse hook classifies each event once, by the marker the sending agent
puts on it (`hook.Event.Agent`, `internal/hook/agent.go`), and everything that
differs by agent is a row in one of two tables keyed by that classification:
the agent's tool vocabulary (`agentVocabularies`, the same file: input
decoders and shell tool names) and its decision traits (`agentTraitTable`,
`cmd/hook_agents.go`: whether it can put an "ask" to the user, makes config
requests, has file writes approved, how it names the sandbox's MCP tools, how
its deferrals and allows are mapped, ...). The traits are positive, so an agent
without a row gets the restrictive default rather than Claude Code's. To add an
agent, add its marker to `Event.Agents` and its `Agent` constant, then a row in
each table; `TestAgentTraitRows` and `TestAgentVocabularyRows` fail until both
exist. An event carrying several agents' markers gets the strictest combination
of their rows (`eventTraits`); `TestHookAgentMarkerDecisions` pins the decision
for every combination.

## Releasing

**Every push to `main` is tagged and released** by `.github/workflows/release.yaml`. It builds Linux and macOS (amd64/arm64) binaries with [GoReleaser](https://goreleaser.com) (`.goreleaser.yaml`) and uploads them, with a `checksums.txt` and GitHub-generated release notes, to a [GitHub release](https://github.com/gartnera/lite-sandbox/releases). Every asset gets a signed build-provenance attestation, and releases are published as immutable. No manual steps are needed.

### Version bumps via PR labels

The semver bump comes from the `release:*` labels on the pull requests merged since the last release. `.github/scripts/next-version.sh` maps each first-parent commit in `<last tag>..HEAD` to its merged PR through the GitHub API.

| Label | Bump | Use for |
|---|---|---|
| `release:major` | major (minor while on 0.x, see below) | breaking changes |
| `release:minor` | minor | new features |
| `release:patch` | patch | fixes and chores; **the default** for an unlabeled PR or a direct push |
| `release:skip` | none | changes that need no release (docs, CI) |

When several PRs are released together (for example, when a failed run on one commit leaves its changes for the next successful one), the highest bump wins. A release is skipped only when every PR is `release:skip`. The `PR labels` workflow fails a PR with more than one of these labels.

**The project stays on 0.x for now.** `RELEASE_ALLOW_MAJOR` in `release.yaml` is `"false"`, so `release:major` bumps the minor version instead (with a note in the run log). To move to 1.0, set it to `"true"` and merge a `release:major` PR, or push a `v1.0.0` tag by hand and re-run the workflow, since the script starts from the highest existing `v*` tag.

### How the workflow runs

- It runs on every push to `main`. `CI` and `E2E` don't gate it; they're expected to have passed on the pull request (enable a merge queue if that needs enforcing). Runs are serialized (`concurrency: release`) so two merges can't race on the version.
- The workflow creates the tag through the GitHub API (a lightweight tag on the released commit). GoReleaser then builds against it and uploads to a **draft** release (`release.draft: true`). The workflow attests the assets and publishes the draft as its last step, so a half-built release is never visible. If a run fails after the tag exists, re-running the workflow redoes that release, as long as `main` hasn't moved on: the leftover draft is replaced (`replace_existing_draft`), and the version script only counts a *published* release as done. If `main` has moved on, the next release starts from the orphaned tag, which is left with nothing or with an unpublished draft that a maintainer can delete.
- **Immutable releases.** Turn on *release immutability* for the repository once, under *Settings → General → Releases* (or `gh api -X PUT repos/gartnera/lite-sandbox/immutable-releases`; this needs admin, which the workflow token doesn't have). After that, a published release's assets can't be added, changed, or removed, its tag can't be moved or deleted, and GitHub signs a release attestation for the assets on publish. That's why everything that touches assets happens while the release is a draft: GoReleaser refuses to update an immutable release. The workflow prints a warning if a release came out mutable (the setting is off). Releases published before the setting was turned on stay mutable.
- **Attestations.** `actions/attest` signs a [SLSA build-provenance attestation](https://docs.github.com/en/actions/concepts/security/artifact-attestations) for each `*.tar.gz` and for `checksums.txt` through GitHub's Sigstore instance (the job has `id-token: write` and `attestations: write`). Attestations are stored on the repository, not as release assets, so the asset list `lite-sandbox update` relies on is unchanged. See [Verifying a download](installation.md#verifying-a-download) for the `gh attestation verify` command.
- The version script fails the run on a GitHub API error instead of guessing, so a failed `Release` run always needs a look; it never means "nothing to release". GitHub keeps at most one pending run per concurrency group, so a burst of merges can drop a pending run. The next release then covers everything since the last tag, so a commit's release is delayed, not lost.
- **Manual release**: *Actions → Release → Run workflow* on `main`. The `bump` input overrides the labels.
- The binaries embed the tag, short commit, and commit date (RFC 3339) in `internal/version` via `-ldflags -X`, and `lite-sandbox version` prints them (`lite-sandbox v0.4.0 (1a2b3c4, 2026-09-05T18:11:02Z)`). Other builds fall back to Go build info: a `go install`ed binary reports its module version, and a `go build` in a checkout reports the tag at HEAD, or a pseudo-version for an untagged commit (so `lite-sandbox update` treats a local build of a tagged commit as up to date). Only a build with no version information reports `dev`.

`lite-sandbox update` (`internal/selfupdate`, built on the GitHub release downloader in `internal/ghrelease` that the e2e suite also uses) and `install.sh` depend on the asset names GoReleaser produces (`lite-sandbox_<version>_<os>_<arch>.tar.gz` and `checksums.txt`), so change `.goreleaser.yaml`, `selfupdate.AssetName`/`ChecksumsFile`, and `install.sh` together. `install.sh` also only accepts attestations signed by `.github/workflows/release.yaml` running on `main`, so update it if that workflow is renamed or releases move to another branch.

To dry-run the release build locally without a tag or token:

```bash
go run github.com/goreleaser/goreleaser/v2@latest release --snapshot --clean   # artifacts land in dist/
```

## E2E Testing

There are two suites under `e2e/`. `e2e/mockedserver` runs the real agent binaries against a mock model server; it needs no API key and checks that each installer's configuration works end to end. `e2e/claude` uses a real model to check that Claude actually *chooses* the sandbox tool.

### `e2e/mockedserver`: agents against a mocked model server

This suite runs the **real agent binaries** ([Crush](https://github.com/charmbracelet/crush), [Codex](https://developers.openai.com/codex), [Claude Code](https://code.claude.com), [opencode](https://opencode.ai) v1 and v2, [Grok Build](https://x.ai/cli), [pi](https://pi.dev), and [Antigravity CLI](https://antigravity.google/product/antigravity-cli)) through `lite-sandbox install <agent>` (and, for every agent but Grok Build and Antigravity, `lite-sandbox launch <agent>`) and a non-interactive run. It checks that each agent loaded the generated config, launched `lite-sandbox serve-mcp`, offered the sandbox tools (and dropped or blocked its built-in shell), and passed the sandbox's results back to the model. `e2e/mockedserver/mockmodel` stands in for the LLM, so no API key is needed.

```bash
LITE_SANDBOX_E2E=1 go test ./e2e/mockedserver/ -v                 # all agents
LITE_SANDBOX_E2E=1 go test ./e2e/mockedserver/ -v -run TestCodex  # one agent
```

Before any test runs, regardless of `-run`, `TestMain` sets up everything in `e2e/mockedserver/.bin` (override with `E2E_BIN_DIR`). It builds `lite-sandbox`, downloads the pinned Crush, Codex, and opencode GitHub releases, downloads the pinned Claude Code native binary from the distribution `claude.ai/install.sh` uses, verified against its manifest checksum, and downloads the pinned Grok Build binary from the distribution `x.ai/cli/install.sh` uses, verified against a SHA-256 pinned in `versions.go` (Grok publishes no checksum), downloads the pinned pi GitHub release, a Bun-compiled binary extracted with the files it ships beside it, and downloads the pinned Antigravity CLI archive from the distribution `antigravity.google/cli/install.sh` uses, verified against the SHA-512 pinned in `versions.go` (copied from the distribution's manifest, which only describes the latest release). No Node or npm is involved. If `GITHUB_TOKEN` (or `GH_TOKEN`) is set, as it is in the workflow, GitHub downloads go through the authenticated REST API and avoid the per-IP rate limit; otherwise they use the public download URLs.

On Linux the suite needs a glibc distribution: Antigravity publishes no musl build.

Versions are pinned in `e2e/mockedserver/versions.go`. Each agent is installed into its own versioned directory (`e2e/mockedserver/.bin/agents/<agent>/<version>`), so switching versions never re-downloads one that's already there. To try a different version for one run, set `E2E_CRUSH_VERSION`, `E2E_CODEX_VERSION`, `E2E_CLAUDE_CODE_VERSION`, `E2E_OPENCODE_VERSION`, `E2E_OPENCODE_V2_VERSION`, `E2E_GROK_VERSION`, `E2E_PI_VERSION`, or `E2E_ANTIGRAVITY_RELEASE` (`<version>-<build>`, as in its download path; an override runs unverified). Without `LITE_SANDBOX_E2E`, every test skips, so `go test ./...` stays offline. The `E2E` GitHub workflow runs the same command on Linux and macOS, caching `e2e/mockedserver/.bin/agents` keyed on `versions.go` and `main_test.go`, so CI behaves the same as a local run.

The runs are offline. The model is the mock, and each agent's update and telemetry calls are turned off where the agent has a switch (`DISABLE_AUTOUPDATER` for Claude Code, `check_for_update_on_startup = false` for Codex, `PI_OFFLINE` and `PI_SKIP_VERSION_CHECK` for pi, which has no telemetry since 1.7.0; `AGY_CLI_DISABLE_AUTO_UPDATE=true` for Antigravity, which ignores other values; Crush's background version check has none). The harness also points `HTTPS_PROXY` at a closed loopback port, so any other outbound https call fails fast and the same way on every machine (`NO_PROXY` keeps the loopback mock off the proxy).

Each test isolates its agent in per-test temp directories using the agent's own config-dir variables (`CRUSH_GLOBAL_CONFIG`, `CODEX_HOME`, `CLAUDE_CONFIG_DIR`, `GROK_HOME`, `PI_CODING_AGENT_DIR`, the XDG directories for opencode, and `HOME` for Antigravity, which keeps everything under `~/.gemini`). The installers honor the same variables, so nothing on the developer's machine is read or written.

That isolation lets every test and subtest run in parallel (`t.Parallel()`), up to `-parallel` (default: one per CPU) agents at a time. An agent run is mostly waiting on its subprocesses, so this cuts the suite from over two minutes to well under one. A new test must call `t.Parallel()` too, and so can't use `t.Setenv`: pass anything it needs to the subprocess's environment instead. `TestMain` builds `lite-sandbox` while the agents download.

#### The mock model

The agents use four wire protocols: Crush, opencode, Grok (configured with a custom `chat_completions` model), and pi (an `openai-completions` provider in `models.json`) use OpenAI chat completions, Codex uses only the OpenAI Responses API, Claude Code uses the Anthropic Messages API, and Antigravity (`modelProvider: "gemini"` with `GOOGLE_GEMINI_BASE_URL` pointing at the mock) uses the Gemini API. `mockmodel` is one server with those endpoints (`/v1/chat/completions`, `/v1/responses`, `/v1/messages`, and `…/models/<model>:generateContent` / `:streamGenerateContent`, plus the Gemini API's model metadata and `countTokens`), streaming and non-streaming. Tests don't see the protocol: every request is normalized into a `Turn` (the tool names offered and the tool results so far), and the scripted behavior is the same for all of them: make the next scripted tool call, or give the final answer once every call has a result. Codex exposes MCP tools under a namespace (`mcp__lite_sandbox` with functions `bash`, …), which the mock records as `mcp__lite_sandbox__bash` and calls back with the namespace-qualified form. Grok offers no MCP tools directly: the mock calls its `use_tool` dispatcher with `tool_name` `lite-sandbox__bash`. Grok names each session through a separate request offering a lone `session_title` tool, which the mock treats as a side request (`Script.SideTools`). A scripted call can list `Alternatives`, other spellings of the same call; the mock issues the first one the agent offered, which lets the Antigravity test reach the sandbox either as the eager `mcp_lite-sandbox_sandbox_bash` (`mcp_lite-sandbox_bash` with `--plugin=false`) or through `call_mcp_tool`. The mock answers 404 to anything else and records it (`Server.Unhandled`), and for the Gemini API it records each tool's parameter schema (`Turn.ToolSchemas`), which the Antigravity test logs when it fails.

The shared scenario asks each agent to run a blocked command (`curl`, which isn't whitelisted) and then an allowed one, checks the sandbox's rejection and output in the results, and checks that the installer's usage directive (`CLAUDE.md` / `AGENTS.md` / `CRUSH.md`, or the system prompt section pi's extension adds) reached the model. The install modes are covered too:

- **Claude Code plugins** (the default `install claude`): the `lite-sandbox` plugin (its hook blocks `Bash` with a redirect, the directive comes from its `SessionStart` hook, its skill is listed), plan mode, `--with-tool-hook` (the file tools plugin denies a `Write` outside the writable paths), `--bash-ast-hook-mode`, plugins toggled in `enabledPlugins`, and the hook failing closed.
- **Claude Code settings-file install** (`--plugin=false`): default (built-in `Bash` denied and removed from the tool list), `--with-tool-hook` (`Bash` stays but the hook blocks it with a redirect, and a `Write` outside the writable paths is denied), and `--bash-ast-hook-mode` (no MCP server; the hook rejects `curl` and lets `echo` run).
- **Codex**: default (the hook redirects the built-in shell, then the MCP tool runs the scenario), `--bash-ast-hook-mode`, and the hook failing closed (its command broken, the shell call is refused). `codex exec` runs with `--dangerously-bypass-hook-trust`, since Codex otherwise skips hooks the user hasn't trusted via `/hooks`.
- **Crush**: both config formats the installer edits (`crushrc` and the legacy `crush.json`). Crush has no hook integration.
- **opencode v1** (`opencode_test.go`): the one install mode (built-in `bash` denied via permissions and removed from the tool list), and `launch`. opencode has no hook protocol.
- **opencode v2** (`opencode_v2_test.go`): the same against the v2 binary, put first on `PATH` so the installer and `launch` detect it (built-in `shell` denied, v2's config format). v2 reaches the sandbox through Code Mode, so the mock's calls are `execute` programs calling `tools["lite-sandbox"].bash`. v2 also connects MCP servers in the background and only offers their tools from the next turn, which the instant mock would outrun. The install test therefore starts `opencode serve`, waits for `opencode mcp list` to report the sandbox connected, and runs with `run --server`. The launch test (`--standalone`, so there's no server to poll) has the mock hold its first reply, a harmless `read`, with `Script.FirstTurnDelay`.
- **opencode v2 plugin** (`opencode_v2_plugin_test.go`): `launch` against v2 with a script that reads and writes inside and outside the project with the built-in `read` and `write` tools, then makes a config request and runs an ordinary command through Code Mode. The plugin must reject the out-of-project calls with lite-sandbox's reason and let the others through. The config request is declined in a plain `opencode run`, which rejects every permission prompt, and approved with `run --auto`, after which the project's config allows `make`. `TestOpencodeV2API` checks that a Code Mode program can't reach opencode's own API to run a command, by lite-sandbox's rule or, where an agent's own permissions allow it, by the plugin, and that creating a session outside the project asks.
- **Grok Build**: default (the hook redirects `run_terminal_command` and denies a `read_file` outside the project, then `use_tool` runs the scenario, which headless `grok -p` only allows because of the installer's permission rule) and `--bash-ast-hook-mode` (the hook rejects `curl`, lets `echo` run, and still denies the out-of-bounds read), and the hook failing closed (its command broken, the out-of-bounds read is refused), each with lite-sandbox's plugin (the default) and with `--plugin=false`; and the plugin turned off in `[plugins].disabled`, which lets the out-of-bounds read through.
- **pi**: default (the extension's hook denies a `read` outside the project and a `write` into the project's `.pi/extensions`, the built-in `bash` is not offered, and `mcp__lite_sandbox__bash` runs the scenario) and `--bash-ast-hook-mode` (the hook rejects `curl` in pi's own `bash`, lets `echo` run, and still denies the out-of-bounds read).

- **Antigravity CLI** (`antigravity_test.go`): default (lite-sandbox's plugin; the hook denies `run_command`, a `read_file` outside the project, and a `write_file` into the project's `.agents`, then the eager `mcp_lite-sandbox_sandbox_bash` runs the scenario, which headless `agy -p` only allows because the hook answers `auto_approve`) and `--always-load=false` (the same, with the sandbox reached through `call_mcp_tool`), and both again with `--plugin=false`, where the server is named `lite-sandbox`. `TestAntigravityPluginDisabled` turns the plugin off with `agy plugin disable`, reinstalls (which must keep it off), and checks the `.agents` write then goes through. `TestAntigravityWorkspace` runs `pwd` and a relative write under both install modes and checks they happen in the project, which under the plugin means the server learned it from Antigravity's MCP roots. The runs use `accept-edits` mode, so Auto mode's model-reviewed command checks stay out of them, and trust the project up front.

### `e2e/claude`: Claude Agent SDK against a real model

`e2e/claude` sends real prompts through the Claude Agent SDK and checks that Claude uses the sandboxed MCP tool instead of falling back to built-in Bash. It needs an Anthropic API key and runs on demand, not in CI:

```bash
cd e2e/claude
uv run pytest -v          # Run all e2e tests
uv run pytest -v -k test_go_project_workflow  # Run specific test
```

`e2e/claude/test_go_runtime_e2e.py` runs a full Go workflow (module init, writing code and tests, `go test`, and a git commit) using only the `bash` MCP tool, with no built-in Bash calls.
