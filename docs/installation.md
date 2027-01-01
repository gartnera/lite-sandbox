# Installing & Configuring

## Getting the binary

Every merge to `main` publishes a [GitHub release](https://github.com/gartnera/lite-sandbox/releases) with prebuilt binaries for Linux and macOS on amd64 and arm64, as `lite-sandbox_<version>_<os>_<arch>.tar.gz` archives plus a `checksums.txt`. The install script picks the archive for your platform and installs the binary to `~/.local/bin`:

```bash
curl -fsSL https://github.com/gartnera/lite-sandbox/raw/main/install.sh | sh
```

The script ends by telling you what to run next. If `~/.local/bin` isn't on your `PATH` yet, it prints the full path to the binary and the `export PATH=...` line to add to your shell profile.

Pass options after `sh -s --`:

```bash
curl -fsSL https://github.com/gartnera/lite-sandbox/raw/main/install.sh | sh -s -- --version v0.4.0
curl -fsSL https://github.com/gartnera/lite-sandbox/raw/main/install.sh | sh -s -- --dir /usr/local/bin
```

How the script downloads and verifies the archive depends on the [GitHub CLI](https://cli.github.com):

- **`gh` 2.67 or later, logged in** (`gh auth status`): it downloads with `gh release download` and checks the archive's [build provenance attestation](#verifying-a-download) with `gh attestation verify`, requiring it to be signed by this repository's release workflow running on `main`. A failed verification stops the install. Older `gh` versions are skipped: before 2.49 they have no `gh attestation`, and before 2.67 `gh attestation verify` can pass an archive that has no attestation ([CVE-2025-25204](https://osv.dev/vulnerability/CVE-2025-25204)).
- **Otherwise**: it downloads with `curl` and checks the archive's SHA-256 against the release's `checksums.txt`. This catches a corrupted download but, unlike the attestation, does not prove where the archive came from.

The binary is replaced atomically, so a running `lite-sandbox serve-mcp` keeps the old build until your agent restarts. Afterwards the script checks your `PATH`: it warns if the install directory isn't on it (with the `export PATH=...` line to add to your shell profile), or if another `lite-sandbox` earlier on `PATH` (for example an old `go install` in `$GOPATH/bin`) would run instead.

To build from source instead:

```bash
go install github.com/gartnera/lite-sandbox@latest   # latest release, into $GOPATH/bin
```

### Verifying a download

Releases are immutable, and each asset has a signed [build provenance attestation](https://docs.github.com/en/actions/concepts/security/artifact-attestations) showing it was built from this repository by the release workflow. The install script checks it when `gh` is available. To verify an archive by hand:

```bash
gh attestation verify lite-sandbox_<version>_<os>_<arch>.tar.gz -R gartnera/lite-sandbox
```

### Updating

`lite-sandbox update` replaces the running binary with the latest release, wherever it is installed. It follows symlinks to the real file, so a `go install`ed binary in `$GOPATH/bin` updates too:

```bash
lite-sandbox update                   # install the latest release
lite-sandbox update --check           # only report whether one is available
lite-sandbox update --version v0.4.0  # install (or roll back to) a specific release
lite-sandbox update --force           # reinstall even if already on the target version
```

It downloads the archive for this OS/arch, verifies it against the release's `checksums.txt`, and atomically renames a temp file over the binary. A failed update never leaves a half-written binary, and running MCP servers keep using the old build. **Restart your agent afterwards** so its `lite-sandbox serve-mcp` picks up the new version. If the binary is in a directory you can't write to, use `sudo`. Downloads are anonymous by default; set `GITHUB_TOKEN` (or `GH_TOKEN`) to use the authenticated GitHub API if you hit the anonymous rate limit.

## Automatic Installation

```bash
lite-sandbox install
```

With no arguments, `install` detects which supported agent CLIs are installed ([Claude Code](#claude-code), [OpenAI Codex CLI](#openai-codex-cli), [opencode](#opencode), [Crush](#crush), [Grok Build](#grok-build), [pi](#pi), and [Antigravity CLI](#antigravity-cli)) and configures each one. A CLI counts as installed when its binary is on `PATH` (`claude`, `codex`, `opencode`, `crush`, `grok`, `pi`, `agy`) or its config directory exists (`~/.claude`/`$CLAUDE_CONFIG_DIR`, `~/.codex`/`$CODEX_HOME`, `~/.config/opencode`/`$XDG_CONFIG_HOME/opencode`/`$OPENCODE_CONFIG_DIR`, `~/.config/crush`/`$XDG_CONFIG_HOME/crush`/`$CRUSH_GLOBAL_CONFIG`, `~/.grok`/`$GROK_HOME`, `~/.pi/agent`/`$PI_CODING_AGENT_DIR`, `~/.gemini/antigravity-cli`). Name agents to configure only those:

```bash
lite-sandbox install                  # autodetect claude / codex / opencode / crush / grok / pi / agy
lite-sandbox install codex            # configure only Codex
lite-sandbox install claude opencode  # configure exactly these
```

`install` also sets up lite-sandbox's own config (`lite-sandbox config path`). A **first-time** config is created with only `audit: true`, so the mode is the `allowlist` default and validation findings are logged for `lite-sandbox audit report`. An **existing** config is left alone. To start in a looser mode, pass `--mode denylist` (or `open`). `denylist` also enables the OS sandbox if `os_sandbox` was never set and bubblewrap (Linux) or sandbox-exec (macOS) passes a preflight check. See [Incremental adoption](adoption.md).

`install` sets Claude Code, Grok Build and Antigravity CLI up with lite-sandbox's own plugins for them, which carry the MCP server, the hooks and (for Claude Code and Antigravity) the usage directive. What a plugin can't carry, such as Grok's and Antigravity's permission rules, still goes in the agent's config. Pass `--plugin=false` to write everything into the agent's config files instead. `--plugin` doesn't apply to the other agents: Codex only loads plugins from a marketplace, opencode v2 and pi already get a plugin and an extension of their own, Crush has no plugin mechanism, and opencode v1's plugin API isn't supported.

The `--with-tool-hook` and `--bash-ast-hook-mode` flags described below apply to `claude`, `codex`, and `grok`, which share lite-sandbox's PreToolUse hook protocol, and to `pi`, whose lite-sandbox extension runs the same hook (for `grok` and `pi`, `--with-tool-hook` is always on). opencode v2's file tools are always confined by lite-sandbox's [opencode plugin](#opencode-v2), which runs the same hook. opencode v1 has no compatible hook protocol, and lite-sandbox's hook doesn't govern Crush's built-in tools, so `--with-tool-hook` does nothing for those two. Antigravity CLI's file tools are always confined by the same hook, which understands its own protocol. `--bash-ast-hook-mode` skips opencode (both majors), Crush, and Antigravity CLI.

## Temporary setup: `lite-sandbox launch`

`launch` starts an agent CLI with the sandbox wired up, without writing to the agent's configuration. Everything `install` would write to the agent's config files is passed on the agent's command line or in its environment instead, so the sandbox applies to that session only.

It supports Claude Code, Codex, opencode, Crush, and pi:

```bash
lite-sandbox launch claude                     # interactive session, sandboxed
lite-sandbox launch claude -p "run the tests"  # arguments after the agent are passed through
lite-sandbox launch codex exec "run the tests"
lite-sandbox launch opencode
lite-sandbox launch crush
lite-sandbox launch pi
lite-sandbox launch --dry-run codex            # print the command instead of running it
```

Everything after the agent name is passed to the agent unchanged, so lite-sandbox's own flags go before it (or are separated with `--`).

Grok Build isn't supported. Its `GROK_CONFIG` overlay only accepts soft settings and `--plugin-dir` only works with `grok agent stdio`, so the interactive CLI has no way to add an MCP server or hook for one session. Use `lite-sandbox install grok`. Antigravity CLI isn't supported either: it loads hooks only from `hooks.json` files. Use `lite-sandbox install agy`.

### What it passes

**These are added on top of your own configuration.** Your own settings, MCP servers, and instruction files still load, and your sign-in state is untouched.

| Agent | What `install` writes | What `launch` passes |
| --- | --- | --- |
| Claude Code | [Plugins](#claude-code) in `~/.claude/skills` carrying the MCP server, hooks and directive; with `--plugin=false`, the rows below | |
| | MCP server in `~/.claude.json` | `--mcp-config` (without `--strict-mcp-config`, so your servers still load) |
| | Permissions + `PreToolUse` and `PermissionRequest` hooks in `~/.claude/settings.json` | `--settings`, merged with your `settings.json` |
| | Usage directive in `~/.claude/CLAUDE.md` | `--append-system-prompt` |
| Codex | `[mcp_servers.lite-sandbox]` in `config.toml` | `-c mcp_servers.lite-sandbox.*` overrides |
| | Usage directive in `AGENTS.md` | `-c developer_instructions`, after any `developer_instructions` of your own from `config.toml` (one from a `--profile` file is replaced for the session) |
| | `PreToolUse` hook redirecting the built-in shell | `--disable shell_tool`: the built-in shell is removed from the session |
| | `PreToolUse` hook for the file tools (`--with-tool-hook`) | `-c hooks.PreToolUse`, `--enable hooks`, and `--dangerously-bypass-hook-trust` ([below](#codex-hook-trust)) |
| opencode v1 | MCP server and permissions in `opencode.json` | `OPENCODE_CONFIG_CONTENT`, which opencode merges over your global and project configs (and over an `OPENCODE_CONFIG_CONTENT` you already set) |
| opencode v2 | v2's MCP server and permission rules in `opencode.json` | The same in `OPENCODE_CONFIG_CONTENT`, plus `--standalone` (see [below](#opencode-v2-standalone)) |
| | Plugin in `plugins/lite-sandbox/` beside `opencode.json` | `plugins` in `OPENCODE_CONFIG_CONTENT`, naming the same plugin kept in lite-sandbox's cache directory (`<cache>/lite-sandbox/launch/opencode`, named by its content). Left out when the plugin is already installed, since opencode loads that one |
| | Usage directive in `AGENTS.md` | `instructions` naming a file in lite-sandbox's cache directory |
| Crush | MCP server and permissions in `crushrc` (or `crush.json`) | `CRUSH_GLOBAL_CONFIG` pointing at a stand-in config directory ([below](#crush-stand-in-config)) |
| | Usage directive in `CRUSH.md` | A global context path in the stand-in `crushrc` |
| pi | Extension in `~/.pi/agent/extensions/lite-sandbox.ts` (MCP server, hook, usage directive) | `-e`, with the same extension kept in lite-sandbox's cache directory (`<cache>/lite-sandbox/launch/pi`, named by its content) |
| | `"-bash"` in `defaultTools` in `~/.pi/agent/settings.json` | `--exclude-tools bash` |

<a id="opencode-v2-standalone"></a>
#### opencode v2: `--standalone`

By default, v2's TUI and `opencode run` hand the session to a background service that every opencode client shares. The service is started with whatever environment its first client had and is reused while it's healthy, so a launched session's `OPENCODE_CONFIG_CONTENT` would never reach it, and the session would run with the built-in shell and without the sandbox. `launch` therefore adds `--standalone`, which runs a private server that inherits the sandbox configuration, and refuses `--server`, which connects to a server started without it.

#### Codex hook trust

Codex runs only the hooks you've trusted in its `/hooks` screen, and it records that trust in `config.toml`, so a hook passed for one session would be silently skipped. Its only per-session way past that is `--dangerously-bypass-hook-trust`, which `launch codex` passes whenever it registers a hook (the default `--with-tool-hook`, or `--bash-ast-hook-mode`), along with `--enable hooks` in case you turned the hooks feature off. The bypass covers every enabled hook in the session, so **your own enabled user and plugin hooks also run without review**. Project hooks still need the project to be trusted. Pass `--with-tool-hook=false` to launch with no hook and no bypass. The built-in shell is removed either way, so blocking it doesn't depend on a hook.

#### Crush stand-in config

Crush has no flag or variable that adds configuration, only `CRUSH_GLOBAL_CONFIG`, which moves its whole global config directory. `launch crush` points it at a stand-in directory, `<cache>/lite-sandbox/launch/crush/<id>` (`<cache>` is `~/.cache` on Linux, `~/Library/Caches` on macOS). There's one per config directory and lite-sandbox binary, since Crush reloads its `crushrc` while it runs, and launch rewrites it on every launch:

- `crush.json` is a symlink to your global `crush.json`, if you have one.
- `crushrc` sources your global `crushrc`, if you have one, in a subshell from your config directory, so it runs as it would without the launch and an `exit` in it can't skip what follows. Then it adds the sandbox's MCP server, `permissions deny bash terminal`, and `permissions allow` for the sandbox tools, as `install crush` writes them. Last, it sets the global context paths to your `CRUSH.md`, the `AGENTS.md` beside your config directory (Crush's defaults), and the usage directive. These are added to any `global_context_paths` you set yourself, so if you dropped one of the defaults, it comes back for launched sessions.

Crush's data directory, skills, and commands don't depend on `CRUSH_GLOBAL_CONFIG`, and project configs still load. `launch crush` needs crush v0.88.0 or newer, since older versions don't read `crushrc`.

`launch pi` refuses to run when the extension is already installed in `~/.pi/agent/extensions`: plain `pi` is then sandboxed already, and pi would refuse to load a second copy.

### Defaults

Because it configures one session rather than every project, `launch` is stricter than `install` by default:

- **The built-in shell is blocked outright.** Claude Code's `Bash` is denied as in the default install, so the model isn't offered it. Codex's is removed with `--disable shell_tool`. opencode's `bash` (v2: `shell`) is denied and Crush's is disabled, as `install` does, and pi's is left out with `--exclude-tools`.
- **`--with-tool-hook` is on** for Claude Code and Codex, and always on for opencode v2 and pi. The `PreToolUse` hook confines the built-in `Read`/`Glob`/`Grep` to the sandbox's readable paths and `Write`/`Edit`/`NotebookEdit` (and Codex's `apply_patch`) to its writable paths, and handles writes into another agent's configuration as described in [Security](security.md#static-preflight-ast-level-before-execution). For Claude Code this is stricter than `install --with-tool-hook`, which moves the `Bash` block into the hook so the redirect message reaches the model; `launch` keeps the permission deny and adds the file-tool boundary. Pass `--with-tool-hook=false` to get install's default behavior. opencode v1 and Crush have no compatible hook, so their file tools aren't confined, as with `install`. opencode v2's and pi's are always confined, as with `install`, so `--with-tool-hook=false` is refused for them.
- **`--permission-mode acceptEdits`** (Claude Code only), written as `permissions.defaultMode`, so edits in the project apply without a prompt. The hook keeps them inside the boundary, and a write outside it is still denied. A write to a path granted with `paths allow <path> --write` outside the project is allowed by the hook itself (see [Built-in tool boundaries](#built-in-tool-boundaries)), since `acceptEdits` covers only the working directory. Pass `--permission-mode ""` to keep Claude Code's own default, or pass your own `--permission-mode` *after* the agent name, which overrides the setting.

`--bash-ast-hook-mode` and `--always-load` behave as they do for `install` (see below), for Claude Code and Codex, and `--bash-ast-hook-mode` for pi too. A flag that has no effect on the chosen agent (`--permission-mode` for anything but Claude Code, `--bash-ast-hook-mode` for opencode or Crush, an explicit `--with-tool-hook` for opencode v1 or Crush) is refused rather than ignored.

`launch` reads lite-sandbox's own config (`lite-sandbox config path`) as usual but, unlike `install`, never creates or modifies it. A host without one runs at the `allowlist` default. Use `lite-sandbox config ...` to change it, and `install` for a persistent agent setup. The only files `launch` writes are opencode's directive and plugin, Crush's stand-in config, and pi's extension, under lite-sandbox's cache directory. That directory is as protected as lite-sandbox's config file: outside the path boundary, and read-only under the OS sandbox in `denylist` mode. This matters for Crush, which runs the stand-in `crushrc` as a script, and for opencode's plugin and pi's extension, which run as code inside those agents.

## Claude Code

For Claude Code, `lite-sandbox install` (or `lite-sandbox install claude`) writes three lite-sandbox plugins into Claude Code's skills directory, `~/.claude/skills` (`$CLAUDE_CONFIG_DIR/skills` when that is set). Claude Code loads a directory there holding a `.claude-plugin/plugin.json` as a [skills-directory plugin](https://code.claude.com/docs/en/plugins/loading.md), in every session and with no marketplace, as `<name>@skills-dir`. `install` touches nothing else in Claude Code's config, and each plugin can be turned on or off with `/plugin` (or `claude plugin enable|disable <name>@skills-dir`, which set `enabledPlugins` in `settings.json`):

| Plugin | What it does | On by default |
|---|---|---|
| `lite-sandbox` | The MCP server (`lite-sandbox serve-mcp --config-requests`, with [`alwaysLoad`](#always-load)); a `PreToolUse` hook that blocks the built-in `Bash` and `Monitor` with a redirect to the sandbox tool and pre-approves the sandbox tools, also in subagents and skills, asking you about [config requests](configuration.md#config-requests-the-agent-runs-lite-sandbox-config-with-your-approval) and [commands that ask first](configuration.md#commands-that-ask-first); the plan-mode `PermissionRequest` hook; the usage directive; and a `sandbox-guide` skill on working within the sandbox's boundaries and handling a rejected command (a stub that has the agent load the text with `lite-sandbox skills sandbox-guide`, which follows the [`skills`](configuration.md#agent-skills) config) | unless `--bash-ast-hook-mode` |
| `lite-sandbox-file-tools` | Confines `Read`, `Glob` and `Grep` to the sandbox's readable paths and `Write`, `Edit` and `NotebookEdit` to its writable ones (see [Built-in tool boundaries](#built-in-tool-boundaries)) | with `--with-tool-hook` |
| `lite-sandbox-bash-ast` | AST-checks the built-in `Bash` and `Monitor` in place (see [AST-check mode](#ast-check-mode---bash-ast-hook-mode)); no MCP server | with `--bash-ast-hook-mode` |

The flags only choose which plugins start enabled (the manifest's `defaultEnabled`); a choice you make in `/plugin` overrides it. Use `lite-sandbox` or `lite-sandbox-bash-ast`, not both: with both on, the `lite-sandbox` hook's deny wins and `Bash` stays blocked. `lite-sandbox-file-tools` goes with either.

The plugins' hook and MCP server commands name the `lite-sandbox` binary by its absolute path, as the settings-file install does, so rerun `install` after moving it. A rerun replaces the three plugin directories; a directory of the same name that isn't a lite-sandbox plugin is left alone and reported. How the plugins differ from the settings-file install below:

- **`Bash` is blocked by the hook, not a permission rule.** A plugin can't add permission rules, so `Bash` is still offered to the model, and the hook blocks each call with the redirect, as with `--with-tool-hook` (see [Bash: hook vs. permission deny](#bash-hook-vs-permission-deny)). The hooks that guard built-in tools are registered with `"onFailure": "block"`, so a hook that can't run blocks the call. Disabling the `lite-sandbox` plugin, `disableAllHooks`, or a managed `allowManagedHooksOnly` (unless your organization force-enables the plugin) turns the block off along with the rest of the plugin.
- **The directive comes from a hook.** Plugins can't add to `CLAUDE.md`, so `SessionStart` (startup, resume, `/clear`, compaction) and `SubagentStart` hooks add the usage directive to the context, along with a line for Code Mode: its REPL's `$` helper runs the blocked `Bash`, so the model aliases the sandbox tool to an `sh` tagged template instead.
- **The tools have the plugin's names.** Claude Code names a plugin's MCP tools `mcp__plugin_<plugin>_<server>__<tool>`, so the sandbox's bash tool is `mcp__plugin_lite-sandbox_sandbox__bash`. Permission rules and hooks of your own that name `mcp__lite-sandbox__*` don't match it.
- **Managed settings can turn skills-directory plugins off.** An organization that sets `strictPluginOnlyCustomization`, or a `strictKnownMarketplaces` list without a `skills-dir` entry, keeps them from loading, without an error. Use `--plugin=false` there.

Restart Claude Code after running the install command.

### Settings-file install (`--plugin=false`)

With `--plugin=false`, `lite-sandbox install claude`:
1. Adds the MCP server (`lite-sandbox serve-mcp --config-requests`) to `~/.claude.json` (user-scoped) with `"alwaysLoad": true` (see [`--always-load`](#always-load) below)
2. Adds allow rules for the lite-sandbox MCP tools (`bash`, `kill_shell`, `list_shells`) **and denies the built-in `Bash` tool** in `~/.claude/settings.json`
3. Registers a `PreToolUse` hook matching `mcp__lite-sandbox__.*` that allows those tools. Subagents and skills don't inherit `permissions.allow` from `settings.json` ([anthropics/claude-code#18950](https://github.com/anthropics/claude-code/issues/18950)), but hooks still fire there, so this keeps the sandbox tools prompt-free inside them. It grants nothing the allow rules don't: the tools validate every command themselves, and a `permissions.deny` rule still overrides a hook allow. The one bash command it doesn't allow is a [config request](configuration.md#config-requests-the-agent-runs-lite-sandbox-config-with-your-approval), a lone `lite-sandbox config ...` that the agent runs to change the sandbox's policy. For that command the hook answers `ask` (unless it only reads, such as `--help` or `lite-sandbox config show`), so you approve each change (the hook is registered as `lite-sandbox hook --config-requests`). It answers `ask` the same way for a command that runs a [command that asks first](configuration.md#commands-that-ask-first) (`commands` entry with `ask: true`).
4. Registers a `PermissionRequest` hook matching `mcp__lite-sandbox__.*` (the same `lite-sandbox hook --config-requests` command) that allows those tools in **plan mode**. There, Claude Code ignores both the `PreToolUse` allow and the `permissions.allow` rules for any call it doesn't consider read-only, which includes every MCP tool ([hook approvals in plan mode](https://code.claude.com/docs/en/permissions.md#hook-approvals-in-plan-mode), [anthropics/claude-code#104446](https://github.com/anthropics/claude-code/issues/104446)), so without this hook every sandbox command prompts. A `PermissionRequest` hook answers the prompt Claude Code is about to show, which still applies in plan mode. It answers only in plan mode and only for the sandbox tools. It stays out of the prompts the `PreToolUse` hook asked for on purpose (a config request that changes the config, a command with `ask: true`), so you still approve those. Commands it allows run with the sandbox's usual read and write paths, so plan mode can, for example, `git clone` into a writable path for research.
5. Adds a usage directive to `~/.claude/CLAUDE.md`, replacing the one an earlier release wrote there

All of these honor `CLAUDE_CONFIG_DIR` the way Claude Code does: when it is set, `settings.json`, `CLAUDE.md`, and `.claude.json` are all written under that directory (Claude Code then keeps its user config at `$CLAUDE_CONFIG_DIR/.claude.json` instead of `~/.claude.json`).

Denying the built-in `Bash` tool leaves Claude Code no unvalidated shell, so every command goes through AST validation and, if enabled, the OS sandbox. Claude Code applies `Bash` permission rules to its [`Monitor`](https://code.claude.com/docs/en/tools-reference#monitor-tool) tool too, which runs a command in the background and streams its output to the model, so the deny covers it as well.

To extend the sandbox to Claude Code's **built-in tools** in this install, add `--with-tool-hook`:

```bash
lite-sandbox install claude --plugin=false --with-tool-hook
```

This widens the `PreToolUse` hook matcher. Besides allowing the `mcp__lite-sandbox__*` tools, the hook then (1) blocks the built-in `Bash` and `Monitor` tools with a message redirecting the model to `mcp__lite-sandbox__bash`, and (2) denies `Read` outside the sandbox's readable paths and `Write`/`Edit`/`NotebookEdit` outside its writable paths (see [Built-in tool boundaries](#built-in-tool-boundaries)). It is off by default. When on, the hook blocks `Bash` instead of the permission `deny` rule, so the redirect message reaches the model.

To keep using Claude Code's own `Bash` tool with a static check in front of it, add `--bash-ast-hook-mode`:

```bash
lite-sandbox install claude --plugin=false --bash-ast-hook-mode                  # AST-check Bash only
lite-sandbox install claude --plugin=false --with-tool-hook --bash-ast-hook-mode # AST-check Bash + confine Read/Write/Edit
```

In this mode the hook parses each `Bash` and `Monitor` command and checks it against the same whitelist and path boundaries as the bash tool. It allows the command without a permission prompt if it passes and denies it with the validation error if it doesn't; a passing command that runs a [command that asks first](configuration.md#commands-that-ask-first) gets Claude Code's permission prompt instead (Codex, which doesn't support `ask` (before 0.173.0 it runs the call instead of asking; since then the hook's `onFailure = "block"` refuses it without a reason), gets a denial: the hook recognizes its events by the `turn_id` field Codex adds). **`Bash` and `Monitor` still run unsandboxed.** There is no runtime enforcement, only the static check, so this is weaker than running commands through the MCP tool (see [Built-in tool boundaries](#built-in-tool-boundaries)). Since nothing is redirected to the MCP tool, this mode **does not configure the MCP server** (no MCP allow, no `CLAUDE.md` directive). On its own it governs only `Bash` and `Monitor`; add `--with-tool-hook` to also confine the built-in `Read`/`Write`/`Edit` tools.

<a id="always-load"></a>

### `--always-load`

Claude Code's [Tool Search](https://docs.claude.com/en/docs/claude-code/mcp) defers MCP tool definitions by default and loads them on demand. With the built-in `Bash` tool denied, the sandbox `bash` tool is needed on almost every turn, so `install claude` sets `"alwaysLoad": true` on the MCP server entry: in the `lite-sandbox` plugin's `.mcp.json`, or in `~/.claude.json` with `--plugin=false`. Its tools are then present at session start instead of appearing only after a Tool Search:

```jsonc
// ~/.claude.json
{
  "mcpServers": {
    "lite-sandbox": {
      "command": "/path/to/lite-sandbox",
      "args": ["serve-mcp"],
      "alwaysLoad": true
    }
  }
}
```

To let the sandbox tools be deferred like any other MCP server, pass `--always-load=false`:

```bash
lite-sandbox install claude --always-load=false
```

Codex works the same way. Newer Codex models defer MCP tools behind Codex's `tool_search` by default, so `install codex` sets `omit_tools_from = ["deferred"]` on its server table, which keeps the sandbox tools in the model's initial tool list. `--always-load=false` omits it there too. For Antigravity CLI, `install agy` marks the sandbox's tools `"eager": true` in `mcp_config.json`, so they're declared to the model up front instead of being reached through `call_mcp_tool`; `--always-load=false` leaves them lazy. The flag does nothing for opencode, Crush, and Grok Build (which always reaches MCP tools through its `search_tool`/`use_tool` pair; opencode v2 reaches them through Code Mode), or in `--bash-ast-hook-mode` (which doesn't configure the MCP server).

## OpenAI Codex CLI

To configure [OpenAI Codex CLI](https://developers.openai.com/codex), run the install (autodetected, or named explicitly):

```bash
lite-sandbox install codex
```

(The old `--codex` flag still works but is deprecated.)

This:
1. Registers the MCP server under `[mcp_servers.lite-sandbox]` in `~/.codex/config.toml`, with `default_tools_approval_mode = "approve"` so Codex auto-approves the sandboxed tools, and `omit_tools_from = ["deferred"]` (Codex's equivalent of Claude's `alwaysLoad`; see [`--always-load`](#always-load)). A per-call Codex prompt would be redundant since lite-sandbox is itself the boundary. Only this server's tools are affected. Older Codex versions that don't know these keys ignore them.
2. Adds a usage directive to `~/.codex/AGENTS.md` pointing Codex to the sandboxed `bash` tool
3. Registers a `PreToolUse` hook (`[[hooks.PreToolUse]]`) that blocks Codex's built-in shell and redirects it to the sandboxed MCP tool. The hook is registered with `onFailure = "block"`, so if it can't start (a `lite-sandbox` binary that was moved or deleted), times out, or exits with an unexpected code, Codex (0.173.0 or later) refuses the call instead of running it unchecked. Older versions ignore the key and let such a call through. Because a hook entry whose binary is gone then blocks every tool it matches, remove the managed hook block from `config.toml` before deleting the binary, or rerun `install codex` from the binary's new location after moving it. The hook doesn't answer Codex with `permissionDecision: "allow"`, which Codex doesn't support and counts as a failed run: a call it would allow for Claude Code (a validated command, an in-bounds write) is left to Codex's own approval instead.

> **Trust the hook.** Codex skips hooks it hasn't been told to trust. Trust is recorded against the hook's exact definition, so a new or changed hook does nothing until you open Codex, run `/hooks`, and trust the lite-sandbox entry. Do this again whenever a reinstall changes it: a different mode or binary path, or a lite-sandbox upgrade that changes the entry (as adding `onFailure` did). Codex runs the hook command through a shell, so the installer shell-quotes the binary path when it needs quoting (a directory with a space, say, is written as `'/Users/Jane Doe/bin/lite-sandbox' hook`); earlier versions wrote such a path unquoted, which split at the space so the hook never ran. Reinstall and trust the quoted entry. An ordinary path is written as before, so its trust carries over. Non-interactive runs (`codex exec`) can pass `--dangerously-bypass-hook-trust` instead. Until the hook is trusted, the built-in shell is *not* blocked, though the MCP server and `AGENTS.md` directive still work. Hooks also require `[features] hooks` to be enabled, which is the default.

Both files honor `CODEX_HOME` (`$CODEX_HOME` when set, otherwise `~/.codex`). They are edited as text, so your existing tables, ordering, and comments are preserved. The `[mcp_servers.lite-sandbox]` table is rewritten in place and the hook lives in a marked managed block, so re-running the install (including to switch modes) is idempotent.

### One config for both Claude Code and Codex

Codex's hook protocol matches Claude Code's: the same `PreToolUse` event, the same JSON payload on stdin (`tool_name`, `tool_input`, `cwd`, …), and the same `permissionDecision: "deny"` response. Both agents use **the same `hook` binary and the same config file** (`paths`, extra commands, git settings; see [Configuration](configuration.md)), so a change like `lite-sandbox config paths allow … --write` applies to both.

To also confine **reads and writes** to the sandbox's paths, add `--with-tool-hook` as with Claude Code:

```bash
lite-sandbox install codex --with-tool-hook
```

This widens the hook matcher to cover Codex's file tools. The two agents reach the filesystem differently:

- **Reads**: Codex has no `Read` tool; it reads by running `cat`, `sed`, `rg`, and so on. Those go through the sandboxed shell, which enforces the readable paths at runtime. Claude Code's `Read`/`Glob`/`Grep` are checked by the hook directly.
- **Writes**: Codex edits files with its native `apply_patch` tool. The hook parses the patch envelope (`*** Add/Update/Delete File:`, `*** Move to:`) and denies the call if any target is outside the writable paths. Claude Code's `Write`/`Edit`/`NotebookEdit` are checked directly.

`--bash-ast-hook-mode` also works with `install codex`: the built-in shell is AST-validated in place instead of redirected, and no MCP server is configured.

> **Coverage caveat.** Codex hooks are on by default; if you've set `[features] hooks = false` in `config.toml`, the hook won't run until you re-enable it. OpenAI's docs say `PreToolUse` fires for the shell, `apply_patch`, and MCP tools, but hook coverage has known gaps (e.g. some newer exec paths), so treat the hook as a guardrail, not an absolute boundary. Commands run through `mcp__lite-sandbox__bash` are validated and path-checked at execution time regardless of hook coverage, which makes the MCP tool the strongest layer. For extra protection on writes, you can also set Codex's native `sandbox_mode` / `writable_roots`.

### Manual Codex setup

Add the MCP server and hook to `~/.codex/config.toml` (replace the path with your built binary):

```toml
[mcp_servers.lite-sandbox]
command = "/path/to/lite-sandbox"
args = ["serve-mcp"]
default_tools_approval_mode = "approve"
omit_tools_from = ["deferred"]  # keep the tools out of tool-search deferral

[[hooks.PreToolUse]]
matcher = "Bash|Read|Edit|Write|NotebookEdit|Glob|Grep|apply_patch"

[[hooks.PreToolUse.hooks]]
type = "command"
command = "/path/to/lite-sandbox hook"
```

Use `matcher = "Bash"` to govern only the shell, or `command = "/path/to/lite-sandbox hook --validate-bash"` to AST-validate the shell in place instead of redirecting it. Then add a directive to `~/.codex/AGENTS.md` (global) or a project-level `AGENTS.md`:

```markdown
Prefer the `bash` tool from the `lite-sandbox` MCP server for running shell commands. It runs commands through lite-sandbox's AST validation and filesystem path boundaries, which the built-in shell bypasses. Use it instead of the built-in shell whenever possible.
```

Restart Codex after making these changes.

## opencode

To configure [opencode](https://opencode.ai), run the install (autodetected, or named explicitly):

```bash
lite-sandbox install opencode
```

opencode v1 and v2 are configured differently enough to be treated as two agents that share a binary name, so the install writes the setup that matches the installed one:

- If `opencode --version` reports v2, the install writes [v2's setup](#opencode-v2). If it reports v1, it writes [v1's](#opencode-v1).
- With no `opencode` on `PATH`, the existing config decides. A config that already uses v2's `permissions` array or `mcp.servers` gets v2's setup. Anything else gets v1's, which v2 also reads (normalizing it in memory).

Both edit opencode's **global** config and add a usage directive to its `AGENTS.md`. All other keys are preserved, and re-running is idempotent. `opencode.json` (plain JSON) and `opencode.jsonc` (JSONC, with comments and trailing commas) are both edited in place, and comments and formatting in a `.jsonc` file are preserved. If both exist, `opencode.json` is edited; if neither exists, a new `opencode.json` is created.

opencode has **no PreToolUse hook protocol**. For v2, lite-sandbox installs a plugin that runs its hook from v2's tool hooks, confining the built-in file tools and putting [config requests](configuration.md#config-requests-the-agent-runs-lite-sandbox-config-with-your-approval) to you (see [opencode v2](#opencode-v2)). v1's plugin API is different and isn't supported, so for v1 `--with-tool-hook` does nothing (use opencode's own `edit` / `external_directory` permission rules to confine its file tools). `--bash-ast-hook-mode` skips opencode. Reads and writes made *through the sandboxed shell* are confined at runtime either way.

The directive, for `~/.config/opencode/AGENTS.md` (global) or a project-level `AGENTS.md` when configuring by hand. For v1:

```markdown
ALWAYS use the `bash` tool from the `lite-sandbox` MCP server for running shell commands (in Code Mode, call `tools["lite-sandbox"].bash({ command })` from `execute`). The built-in shell tool is denied by the permission config and will not run. The sandboxed tool runs commands through lite-sandbox's AST validation and filesystem path boundaries.
```

For v2:

```markdown
ALWAYS use the `bash` tool from the `lite-sandbox` MCP server for running shell commands (in Code Mode, call `tools["lite-sandbox"].bash({ command })` from `execute`). The built-in shell tool is blocked and will not run. The sandboxed tool runs commands through lite-sandbox's AST validation and filesystem path boundaries. The built-in `read`, `glob`, `grep`, `write`, `edit` and `patch` tools are confined to the same paths: reads outside the sandbox's readable paths and writes outside its writable paths are blocked, as are writes into `.git` and agent configuration.
```

Re-running the install for the other major swaps one directive for the other.

Restart opencode after the install or a manual change.

### opencode v1

The install edits `~/.config/opencode` (honoring `$XDG_CONFIG_HOME`):

1. Registers the MCP server under `mcp.lite-sandbox` in `opencode.json` (or `opencode.jsonc`)
2. Sets `permission.bash` to `"deny"` so the built-in bash tool is blocked (replacing any existing granular `bash` rule), and sets `permission."lite-sandbox*"` to `"allow"` so the sandbox's tools (`lite-sandbox_bash`, `lite-sandbox_list_shells`, ...) never prompt
3. Adds the usage directive to `AGENTS.md`

The model calls `lite-sandbox_bash` directly. To configure it by hand, add this to `~/.config/opencode/opencode.json` (replace the path with your built binary), then add the directive above:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "lite-sandbox": {
      "type": "local",
      "command": ["/path/to/lite-sandbox", "serve-mcp"],
      "enabled": true
    }
  },
  "permission": {
    "bash": "deny",
    "lite-sandbox*": "allow"
  }
}
```

### opencode v2

The install edits `~/.config/opencode` (honoring `$XDG_CONFIG_HOME`), or `$OPENCODE_CONFIG_DIR` when set, which v2 reads in its place:

1. Registers the MCP server under `mcp.servers.lite-sandbox` in `opencode.json` (or `opencode.jsonc`), run as `serve-mcp --config-requests`
2. Appends three rules to the end of `permissions`: `{"action": "shell", "resource": "*", "effect": "deny"}` blocks the built-in shell tool (v1's `bash`) and removes it from the model's tools, `{"action": "opencode_api", "resource": "*", "effect": "deny"}` blocks Code Mode's access to opencode's own API, which can run commands outside the sandbox (opencode v2.7.0 and later; older releases ignore the rule), and `{"action": "lite-sandbox_*", "resource": "*", "effect": "allow"}` auto-allows the sandbox's tools
3. Writes lite-sandbox's plugin to `plugins/lite-sandbox/server.ts`, which v2 loads from its plugins directory on its own (v1 loads only the files directly in that directory, so it ignores the plugin)
4. Adds the usage directive to `AGENTS.md`

The plugin hooks v2's `tool.execute.before`, which runs for every tool call, including each call a Code Mode program makes. For the built-in `shell`, `read`, `glob`, `grep`, `write`, `edit`, `patch`, `generate_image` and `generate_video` tools, and the sandbox's own `bash` tool, it runs `lite-sandbox hook` on the call, as Claude Code's `PreToolUse` hook does:

- **File tools are confined.** `read`, `glob` and `grep` must stay inside the sandbox's readable paths, and `write`, `edit`, `patch` (every file the patch adds, updates, deletes or moves to) and the media tools' `path` inside its writable paths, along with the existing files beside it that opencode may write in its place (`generate_image` saves under the image's real extension, `generate_video` numbers its later videos). The files the media tools read (`images`, `start`, `end`, `references`) must be readable. Writes into `.git` and into any agent's configuration are refused, and so is a write through a symlink whose target doesn't exist yet, since the link could be repointed before opencode writes through it (the boundary check itself follows such a link to its target). A path starting with `~` is checked as the home-directory path opencode opens. A call is rejected with lite-sandbox's reason, which the model reads.
- **Config requests and commands with `ask: true` are put to you.** A `lite-sandbox config ...` command run through the sandbox's `bash` tool, or a command whose [`commands` entry asks](configuration.md#commands-that-ask-first), raises opencode's own permission prompt. opencode shows a plugin's prompt only by its title, so the title carries the whole request: `lite-sandbox: ` and the command, then the scope a config request applies to (`✓ this project (<dir>)`) or the `commands` entries that ask. A command that asks but can't be shown on one line (a line break, a control character) is refused instead. Allow it once and the call runs; reject it and the model is told. The prompt offers no "always allow", and the plugin makes it ask even when a rule of yours would allow everything. A non-interactive `opencode run` rejects it, unless you pass `--auto` (or `--yolo` / `--dangerously-skip-permissions`), which allows every prompt unattended.
- **opencode's API is off, and other directories ask.** The plugin also hooks opencode's permission checks. Whatever your rules say, it denies `opencode_api` requests and the `shell` permission that shell automations need. From v2.7.0 it also puts creating, moving or prompting a session in another directory to you, since the sandbox's boundary follows a session's directory.
- **It fails closed.** When the hook is missing, fails, gives no decision, or doesn't answer within 30 seconds, the call is rejected.

What differs from v1, and why the setup accounts for it:

- **Rule order.** v2 applies the *last* matching permission rule, so the install appends its rules after yours and moves them back to the end on every re-run; your own rules are kept. v2 applies global rules after its built-in agents' rules, so the deny also covers the explore subagent, which allows the shell itself. A rule in a project config, or in an agent's own `permissions`, is applied after the global rules and can still re-allow the shell. Sandboxed commands can't write those (`opencode.json`, `opencode.jsonc`, and `.opencode/` are read-only to them, as is every agent's project configuration; see [security](security.md#static-preflight-ast-level-before-execution)), so such a rule has to come from the project itself or from your own edit.
- **Code Mode.** v2 reaches MCP tools through [Code Mode](https://opencode.ai/v2/docs/mcp-servers/) by default: the model calls `tools["lite-sandbox"].bash({ command })` from a short program it passes to the `execute` tool. The install leaves that on (and keeps a `codemode` setting you add to the server entry). In a release build Code Mode is an interpreter with no filesystem or process access of its own. It can only call the tools opencode offers, fetch URLs (behind opencode's `webfetch` permission), and reach opencode's own API, which the install denies. So commands still run only through the sandbox, and each tool call goes through the plugin. Some of v2's experimental flags change that; see [security](security.md#general-limitations).
- **Background MCP startup.** v2 connects MCP servers in the background, so in a fresh session the sandbox's tools can be missing from the first turn and appear from the next one.
- **External directories.** v2 allows `external_directory` by default; add an `ask` rule for it to restore v1's prompting.
- **Upgrading.** Re-running the install after upgrading from v1 replaces the v1 entries it wrote in the same file with their v2 equivalents. Re-run it after upgrading to v2.7.0 too: an older install doesn't block [opencode's API](security.md#general-limitations).

To configure it by hand, add this to `opencode.json` (replace the path with your built binary), keeping the three rules at the end of `permissions`, then add the directive above. The plugin is generated for your binary's path, so let `lite-sandbox install opencode` write it; without it, leave `--config-requests` off the server's command:

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "lite-sandbox": {
        "type": "local",
        "command": ["/path/to/lite-sandbox", "serve-mcp", "--config-requests"]
      }
    }
  },
  "permissions": [
    {"action": "shell", "resource": "*", "effect": "deny"},
    {"action": "opencode_api", "resource": "*", "effect": "deny"},
    {"action": "lite-sandbox_*", "resource": "*", "effect": "allow"}
  ]
}
```

## Crush

To configure [Crush](https://github.com/charmbracelet/crush), run the install (autodetected, or named explicitly):

```bash
lite-sandbox install crush
```

This edits Crush's **global** config in `~/.config/crush` (honoring `$XDG_CONFIG_HOME` and `$CRUSH_GLOBAL_CONFIG`):

1. Registers the MCP server as `lite-sandbox` (stdio, `lite-sandbox serve-mcp`). Crush names MCP tools `mcp__<server>__<tool>`, so the sandbox shell appears as `mcp__lite-sandbox__bash` (before Crush v0.105.0 the names were `mcp_<server>_<tool>`, and the shell `mcp_lite-sandbox_bash`).
2. Removes the built-in shells from the model's tool list with `permissions deny bash terminal` (Crush's `options.disabled_tools`): `bash`, and `terminal`, the interactive shell Crush v1.0.0 added to its TUI, which runs commands in a real shell outside the sandbox (older Crush ignores the unknown name). It also auto-allows the sandbox's tools (`bash`, `kill_shell`, and `list_shells`, each under both spellings of its Crush name, so the rules hold whichever Crush release reads them) with `permissions allow` (`permissions.allowed_tools`) so they never prompt
3. Adds a usage directive to `CRUSH.md`, the global context file Crush loads into every session. It names the tool both ways, and replaces the directive an install before the rename wrote

Crush reads and merges two global config files: `crushrc` (Crush's current Bash-based format, introduced in v0.88.0) takes precedence over the deprecated `crush.json`. The installer edits whichever exists, `crushrc` if both do. If neither exists it creates a `crushrc`, or a `crush.json` if `crush --version` reports a release older than v0.88.0. In a `crushrc`, the settings go in a marked managed block at the end of the file, so `mcp add` overrides any earlier definition of the same server. In `crush.json`, the `mcp.lite-sandbox`, `options.disabled_tools`, and `permissions.allowed_tools` entries are edited in place. All other content is preserved and re-running is idempotent.

Crush's [hooks](https://github.com/charmbracelet/crush/tree/main/docs/hooks) use Claude Code's protocol, but its built-in tools have different names (`bash`, `view`, `edit`, …) from the ones `lite-sandbox hook` governs, so the hook-based modes don't apply: `--with-tool-hook` does nothing for Crush and `--bash-ast-hook-mode` skips it. Removing the built-in shells is a stronger block than a hook anyway, since the model never sees it. Reads and writes made *through the sandboxed shell* are confined at runtime.

### Manual Crush setup

Add this to `~/.config/crush/crushrc` (replace the path with your built binary):

```bash
mcp add lite-sandbox --type stdio --command /path/to/lite-sandbox --args serve-mcp
permissions deny bash terminal
permissions allow mcp__lite-sandbox__bash mcp__lite-sandbox__kill_shell mcp__lite-sandbox__list_shells
```

Crush before v0.105.0 names the tools `mcp_lite-sandbox_bash`, `mcp_lite-sandbox_kill_shell`, and `mcp_lite-sandbox_list_shells`; allow those instead there, or both sets, as the installer does.

Or, for the legacy JSON config (`~/.config/crush/crush.json`, required on Crush releases before v0.88.0):

```json
{
  "$schema": "https://charm.land/crush.json",
  "mcp": {
    "lite-sandbox": {
      "type": "stdio",
      "command": "/path/to/lite-sandbox",
      "args": ["serve-mcp"]
    }
  },
  "options": {
    "disabled_tools": ["bash", "terminal"]
  },
  "permissions": {
    "allowed_tools": [
      "mcp_lite-sandbox_bash",
      "mcp_lite-sandbox_kill_shell",
      "mcp_lite-sandbox_list_shells",
      "mcp__lite-sandbox__bash",
      "mcp__lite-sandbox__kill_shell",
      "mcp__lite-sandbox__list_shells"
    ]
  }
}
```

The first three names are the ones Crush used before v0.105.0, which every release that needs `crush.json` does; the last three keep the rules working if the file outlives an upgrade.

Then add a directive to `~/.config/crush/CRUSH.md` (global) or a project-level `CRUSH.md`:

```markdown
ALWAYS use the lite-sandbox MCP server's bash tool for running shell commands: `mcp__lite-sandbox__bash` (named `mcp_lite-sandbox_bash` before Crush v0.105.0). The built-in `bash` tool is disabled and not available. The sandboxed tool is pre-approved and requires no permission prompts; it runs commands through lite-sandbox's AST validation and filesystem path boundaries.
```

Restart Crush after making these changes.

## Grok Build

To configure [Grok Build](https://x.ai/cli) (xAI's `grok` CLI), run the install (autodetected, or named explicitly):

```bash
lite-sandbox install grok
```

This sets Grok up with lite-sandbox's **plugin**, in Grok's **user** config directory `~/.grok` (honoring `$GROK_HOME`):

1. Writes the plugin to `plugins/lite-sandbox/`: a `.grok-plugin/plugin.json` manifest, the MCP server in `.mcp.json`, and the `PreToolUse` hook in `hooks/hooks.json`. Grok trusts plugins in its user plugins directory automatically, unlike project plugins, but loads them only once they're enabled, so the installer also adds `"lite-sandbox"` to `enabled` in the `[plugins]` table of `config.toml`. It keeps the table's other entries, but rewrites the table, so comments inside it are lost. A `[plugins]` table it can't rewrite in place (an inline table, say) stops the install before anything is changed; add `"lite-sandbox"` to its `enabled` list by hand and rerun, or use `--plugin=false`. Grok doesn't qualify a plugin's server names, so the MCP tools keep their names: Grok names MCP tools `<server>__<tool>` and doesn't list them to the model directly; the model calls `use_tool` with `tool_name` `lite-sandbox__bash`.
2. Adds two `[[permission.rules]]` to `config.toml`: one allows the sandbox's tools (`tool = "mcp"`, `pattern = "lite-sandbox__*"`), and one denies the built-in shell (`tool = "bash"`). A plugin can't carry permission rules. The allow rule is required: a hook's `allow` doesn't skip Grok's approval prompt, and headless `grok -p` stops at a prompt it can't answer. The rules live in a marked managed block. If your `[permission]` section already defines `rules = [...]` inline, which `[[permission.rules]]` tables can't extend, the installer leaves the file alone and prints the rules for you to add by hand.
3. The hook redirects the built-in shell tools (`run_terminal_command`, `monitor`, and `Shell` on the daemon route) to `lite-sandbox__bash`. It also confines Grok's file tools to the sandbox's paths: `read_file`, `grep`, and `list_dir` to the readable paths, `search_replace`, `write`, and `Delete` to the writable paths. The same goes for the variants other toolsets use (`hashline_*`, `apply_patch`, the opencode-style `read`/`edit`/`glob`, and the names the daemon route (`--leader`, `features.shared_daemon`) and the Cursor preset show, `StrReplace`, `EditNotebook`, `Read` and `Write`) and for local image paths passed to `image_edit`, `image_to_video`, and `reference_to_video`, which Grok reads and uploads. Unlike Claude Code, **this is always on** (`--with-tool-hook` is implied). Grok treats `read_file`, `grep`, and `list_dir` as read-only and runs them anywhere on disk without a prompt, so the hook is the only thing confining them.
4. Writes a usage directive to `rules/lite-sandbox.md`. Grok loads it in every project, whatever the folder trust. A plugin can't carry rules, and Grok doesn't add a `SessionStart` hook's output to the conversation, so the directive stays a rules file.

The hook's matcher is written at install time, so rerun `lite-sandbox install grok` after upgrading lite-sandbox: an older install's matcher doesn't send newer tool names (such as `Delete`) to the hook.

`grok inspect` lists the plugin as `lite-sandbox (user, enabled)`. To turn it off, add it to `disabled` in `[plugins]` (`disabled = ["lite-sandbox"]`), which wins over `enabled` and which a reinstall leaves as it is. `grok plugin enable|disable` only manage plugins installed with `grok plugin install`, so they don't find it. With the plugin off, the hook no longer confines the file tools, but the permission rule still denies the built-in shell.

With `--plugin=false`, the installer writes the MCP server under `[mcp_servers.lite-sandbox]` in `config.toml` and the hook to `hooks/lite-sandbox.json` (hooks in `~/.grok/hooks` are always trusted, like user plugins) instead of the plugin, with the same permission rules and directive.

Neither mode removes what the other wrote, so when you switch, remove the other mode's files by hand (paths relative to `~/.grok`, or `$GROK_HOME`). Otherwise Grok runs the hook twice, and a `[mcp_servers.lite-sandbox]` table takes precedence over the plugin's server of the same name:

- **To the plugin** (from an earlier install, or `--plugin=false`): delete `hooks/lite-sandbox.json` and the `[mcp_servers.lite-sandbox]` table in `config.toml`.
- **To `--plugin=false`**: delete `plugins/lite-sandbox/` and remove `"lite-sandbox"` from `enabled` in `[plugins]` in `config.toml`.

Re-running the install is idempotent. The plugin directory, hook file and rules file are owned outright and rewritten, the permission block is replaced, and the MCP table (with `--plugin=false`) is rewritten in place. A `plugins/lite-sandbox` directory that isn't lite-sandbox's plugin stops the install. `--bash-ast-hook-mode` works too: the hook AST-checks `run_terminal_command` in place instead of redirecting it (a daemon-route `Shell` call that sets `working_directory` is denied, since the check resolves paths from the session's folder), the shell deny rule is dropped, and no MCP server or directive is configured (the plugin carries only the hook). The file tools stay confined.

Things to know about Grok's hook runner:

- **It fails open unless told otherwise.** By default a hook that crashes, times out, or can't start doesn't block the call. The installer registers the hook with `"failClosed": true`, so Grok (1.0.71 or later) denies the call instead; older versions ignore the field and let such a call through. Because a hook entry whose binary is gone then blocks every tool it matches, rerun `install grok` after moving the binary, and remove the plugin (or the hook file) before deleting it. A run that exits 0 and prints nothing, which is how the hook defers, still lets the call through. The installer also sets a 30-second timeout (Grok's default is 5) and adds the shell deny rule as a backstop that holds even when the hook doesn't answer.
- **It truncates large inputs.** A tool input over 128 KiB reaches the hook as a clipped string with no usable path or command. For the tools it governs, the hook denies such a call instead of deferring (except in `open` mode) and tells the model to split it, e.g. a large `write` into a smaller write plus edits. Arguments that don't decode (a path that isn't a string) are denied the same way, since Grok's own parsing may still accept them, and so is a file read, write or `Delete` that names no path the hook can read. Every path spelling a call sets is checked, and keys are matched case-sensitively, as Grok matches them. On the daemon route the event's `resolvedPath`, the path the tool opens, is checked too.
- **It clips deny reasons to 256 characters** before the model sees them, so lite-sandbox sends Grok shorter denials than Claude Code gets, with the verdict and the fix first. The audit log keeps the full reason.
- **It also loads Claude Code's config** by default: hooks and permissions from `~/.claude/settings.json`, MCP servers from `~/.claude.json`, and `~/.claude/CLAUDE.md`. A Claude Code install of lite-sandbox with `--plugin=false` therefore also applies to Grok. The default Claude Code plugin install writes none of those files, so it doesn't; use `install grok` for Grok. The hook understands Grok's tool names whichever file registered it. If the two agents were installed in different modes, both hooks run and the first denial wins, and a default Claude Code install's `Bash` deny rule blocks Grok's shell too, even under `install grok --bash-ast-hook-mode`. Set `[compat.claude] hooks = false` (or `mcps`, `agents`) in `~/.grok/config.toml` to stop Grok reading them.

Grok's own sandbox mode (`grok --sandbox workspace|read-only|strict`, Landlock on Linux and Seatbelt on macOS) is a separate, optional layer. It applies to the Grok process and everything it spawns, including `lite-sandbox serve-mcp` and the hook. The installer doesn't turn it on.

### Manual Grok Build setup

The plugin is generated for your binary's path, so let `lite-sandbox install grok` write it. By hand, set up the `--plugin=false` equivalent. Add this to `~/.grok/config.toml` (replace the path with your built binary):

```toml
[mcp_servers.lite-sandbox]
command = "/path/to/lite-sandbox"
args = ["serve-mcp"]

[[permission.rules]]
action = "allow"
tool = "mcp"
pattern = "lite-sandbox__*"

[[permission.rules]]
action = "deny"
tool = "bash"
```

Then create `~/.grok/hooks/lite-sandbox.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "run_terminal_command|run_terminal_cmd|bash|monitor|Shell|read_file|hashline_read|read|grep|hashline_grep|grep_files|list_dir|glob|search_replace|hashline_edit|edit|write|Delete|StrReplace|EditNotebook|image_edit|image_to_video|reference_to_video|apply_patch|Read|Write",
        "hooks": [
          {"type": "command", "command": "/path/to/lite-sandbox hook", "timeout": 30, "failClosed": true}
        ]
      }
    ]
  }
}
```

A plain `|`-list matcher is an exact match on each name in Grok, not a regex. Finally, add a directive to `~/.grok/rules/lite-sandbox.md`:

```markdown
For every shell command, run it with the `lite-sandbox__bash` MCP tool: call `use_tool` with `tool_name` "lite-sandbox__bash" and `tool_input` {"command": "<the command>"}. The built-in shell tools are blocked and will not run.
```

Restart Grok after making these changes; `/hooks` lists the loaded hook.

## pi

To configure [pi](https://pi.dev) (`@earendil-works/pi-coding-agent`, 1.0 or later), run the install (autodetected, or named explicitly):

```bash
lite-sandbox install pi
```

pi has no hook protocol or permission prompts of its own; it is extended with TypeScript [extensions](https://github.com/earendil-works/pi/blob/main/packages/coding-agent/docs/extensions.md) that run inside the pi process. So the installer writes one, in pi's **agent directory** (`~/.pi/agent`, or `$PI_CODING_AGENT_DIR`):

1. `extensions/lite-sandbox.ts`, which pi loads in every session. It:
   - registers the MCP server (`lite-sandbox serve-mcp --config-requests`) with `exposure: "direct"`, so its tools are declared to the model like built-in ones (pi's default for MCP servers, `codemode`, would hide them behind scripts). pi names MCP tools `mcp__<server>__<tool>` with `-` replaced by `_`, so the sandbox shell is `mcp__lite_sandbox__bash`. The server runs for the whole session, like with the other agents.
   - forwards each call of pi's built-in `bash`, `powershell`, `read`, `write`, `edit`, `grep`, `find`, and `ls` tools, and of `mcp__lite_sandbox__bash`, to `lite-sandbox hook --config-requests` from pi's `tool_call` event. The hook redirects `bash` and `powershell` to the sandbox tool, confines `read`/`grep`/`find`/`ls` to the readable paths and `write`/`edit` to the writable paths (and denies writes into `.git` and into any agent's configuration: `.pi`, `.claude`, `opencode.json`, `.opencode`, ...), and answers `ask` for a [config request](configuration.md#config-requests-the-agent-runs-lite-sandbox-config-with-your-approval) or a [command that asks first](configuration.md#commands-that-ask-first). A denial blocks the call with the hook's reason. An `ask` opens a confirmation dialog, and the call runs only if you approve; in print (`-p`) and JSON mode, which have no UI, it is blocked. Unlike the other agents' hooks, **the extension fails closed**: if the hook can't be run, exits with an error, prints an unreadable answer, or takes more than 30 seconds, the call is blocked.
   - adds a usage directive to the system prompt as a section of its own.
2. `"-bash"` in `defaultTools` in `settings.json`, so the model isn't offered pi's built-in shell. Any other `bash` entry is removed first; an empty `defaultTools` (all built-in tools off) is left alone. If the extension fails to load, pi then has no shell at all rather than an unsandboxed one. Its file tools, though, run unconfined in such a session, so treat an extension load error that pi reports at startup as the sandbox being off.

Like for Grok Build, the file tools are **always** confined (`--with-tool-hook` is implied): pi never asks before a tool call, so the hook is the only thing keeping `read` and `write` inside the project. `--bash-ast-hook-mode` works too: the extension registers no MCP server and adds no directive, the built-in `bash` stays enabled (a `"-bash"` an earlier install added is removed), and the hook AST-checks each command (`lite-sandbox hook --validate-bash`). `powershell` is always redirected, since the check parses bash. Outside `allowlist` mode a command that passes the check isn't on a full whitelist, and pi's `bash` runs it unsandboxed, so the extension asks you before running it (where Claude Code would show its own permission prompt). The installer refuses a pi on `PATH` older than 1.0, the first release with built-in MCP support, and warns when `settings.json` disables it (`"-builtin:mcp"` in `extensions`).

Re-running the install (including to switch modes) is idempotent: the extension file is owned outright and rewritten, and only the `bash` entries of `defaultTools` are touched. Restart pi, or run `/reload`, for the changes to take effect; `/mcp` lists the lite-sandbox server.

Things to know:

- **Extensions are trusted code.** The hook's checks hold only while the lite-sandbox extension runs. pi runs `tool_call` handlers in load order, and a later extension's handler can still change a call's arguments after lite-sandbox approved them. The `--no-extensions`, `--no-mcp`, `--tools`, and `-e` flags change what loads for one run.
- **Project `.pi` directories are read-only to the sandbox.** pi loads a project's `.pi/settings.json`, `.pi/extensions`, and `.pi/mcp.json` into its own process once you trust the project, so neither sandboxed commands nor pi's `write`/`edit` tools may write there (see [Security](security.md)). The same holds for every other agent's project configuration (`.claude`, `.codex`, `opencode.json`, `.opencode`, `crushrc`, `.grok`, ...). Make such changes yourself.
- **`!` commands you type run unsandboxed.** pi's `user_bash` event (`!cmd` and `!!cmd`) is left alone: the commands are yours, not the model's.

### Manual pi setup

The extension is generated from [`cmd/pi_extension.ts`](../cmd/pi_extension.ts) with the binary path and mode filled in, so the simplest manual setup is to run the installer with `PI_CODING_AGENT_DIR` pointing at a scratch directory and copy `extensions/lite-sandbox.ts` from there. Then add `"-bash"` to `defaultTools` in `~/.pi/agent/settings.json`:

```json
{
  "defaultTools": ["-bash"]
}
```

Restart pi after making these changes.

## Antigravity CLI

To configure [Antigravity CLI](https://antigravity.google/product/antigravity-cli) (Google's `agy`), run the install (autodetected, or named explicitly as `agy` or `antigravity`):

```bash
lite-sandbox install agy
```

It's detected when `agy` is on `PATH` or `~/.gemini/antigravity-cli` exists (`~/.gemini` alone doesn't count, since Gemini CLI uses it too). The installer writes lite-sandbox's Antigravity **plugin** and edits one settings file:

1. `~/.gemini/config/plugins/lite-sandbox/`: the plugin, which Antigravity loads in every session and lists in `agy plugin list`. It holds:
   - `.antigravity-plugin/plugin.json`, the manifest.
   - `mcp_config.json`: the MCP server under the key `sandbox` (`lite-sandbox serve-mcp`). Antigravity names a plugin's server `<plugin>_<key>`, so the server is `lite-sandbox_sandbox`, the same plugin and server pair as the [Claude Code plugin](#claude-code)'s. Antigravity loads MCP tools lazily by default: the model reads a tool's schema from disk, then calls it through the built-in `call_mcp_tool` (`ServerName`, `ToolName`, `Arguments`). The installer marks the sandbox's tools `"eager": true` instead, so they're declared to the model up front, as `mcp_lite-sandbox_sandbox_bash` and so on. `--always-load=false` leaves them lazy.

     Antigravity starts a plugin's MCP servers in the plugin's directory rather than the workspace, and expands no workspace variable in a plugin server's `cwd`. So when the server finds itself started in `$PLUGIN_ROOT`, it learns the workspace from Antigravity's MCP roots: the first `bash` call asks for them (an `input_required` result, which Antigravity answers and retries), and the first root becomes the directory commands run in and the one its [scope](configuration.md#scopes) is resolved for. The workspace is set once per session and never changes after that. If Antigravity offers no usable root, `bash` refuses to run rather than run in the plugin directory; if setting the workspace up fails (say, the docker proxy can't start), every `bash` call reports that error until Antigravity restarts the server, where another agent's server would have failed to start. The `--plugin=false` install's server is started in the workspace and doesn't need this.
   - `hooks.json`: a `lite-sandbox` hook for `PreToolUse`, run as `lite-sandbox hook --antigravity-plugin` so it knows the server's plugin name. Antigravity has a hook protocol of its own (a `toolCall` object in, a `decision` out), which `lite-sandbox hook` recognizes and answers in kind. The hook:
     - denies `run_command` and points the model at the sandbox's `bash` tool;
     - confines `read_file` to the readable paths and `write_file` and `edit_file` to the writable paths (also denying writes into `.git`, into any agent's configuration, `.agents` included, and through a symlink whose target doesn't exist yet). These are the file tools CLI 1.5.20 offers; it has no separate search or listing tools, so the model searches with the sandbox's `bash`. The hook also covers the file tools Antigravity's hooks docs list, which its App and IDE may offer: `view_file`, `list_dir`, `find_by_name` and `grep_search` (and the image paths `generate_image` reads) for reads, `write_to_file`, `replace_file_content` and `multi_replace_file_content` for writes;
     - answers `auto_approve` for the sandbox's own MCP tools, eager or through `call_mcp_tool`, so they run without a prompt. It matches the server by its exact name, `lite-sandbox_sandbox`, so another server's tools aren't approved. Antigravity's own `deny` and `ask` rules, and any administrator policy, still apply.

     Like for Grok Build and pi, **this is always on** (`--with-tool-hook` is implied). Antigravity reads and writes anywhere in the workspace without asking, so the hook is the only thing confining its file tools to the sandbox's paths.
   - `rules/lite-sandbox.md`: the usage directive, as an `always_on` rule.
2. `~/.gemini/antigravity-cli/settings.json`: adds `mcp(lite-sandbox_sandbox/*)` to `permissions.allow` and `command(*)` to `permissions.deny`. A plugin can't carry permission rules. The deny rule is a backstop that blocks `run_command` even when the hook doesn't answer, or the plugin is turned off.

`agy plugin disable lite-sandbox` (or `/plugin` in the TUI) turns the plugin off: Antigravity records that in `~/.gemini/config/config.json`, and a reinstall leaves it as it is. With the plugin off, its hook no longer confines the file tools and its MCP server isn't loaded, but the deny rule still blocks `run_command`.

With `--plugin=false`, the installer writes the plugin's parts into Antigravity's global config files instead: the MCP server under `mcpServers.lite-sandbox` in `~/.gemini/config/mcp_config.json` (its tools then named `mcp_lite-sandbox_bash`, ...), the `lite-sandbox` hook in `~/.gemini/config/hooks.json` (leaving your other hooks alone), and the directive in `~/.gemini/config/rules/lite-sandbox.md`, and allows `mcp(lite-sandbox/*)` instead.

Neither mode removes what the other wrote, so when you switch, remove the other mode's entries by hand. Otherwise Antigravity loads two sandbox servers and runs the hook twice:

- **To the plugin** (from an earlier install, or `--plugin=false`): in `~/.gemini/config`, delete the `lite-sandbox` entry under `mcpServers` in `mcp_config.json`, the `lite-sandbox` entry in `hooks.json`, and `rules/lite-sandbox.md`; in `~/.gemini/antigravity-cli/settings.json`, delete `mcp(lite-sandbox/*)` from `permissions.allow`.
- **To `--plugin=false`**: delete `~/.gemini/config/plugins/lite-sandbox/` (or run `agy plugin uninstall lite-sandbox`), and `mcp(lite-sandbox_sandbox/*)` from `permissions.allow`.

Re-running the install is idempotent: the plugin directory is owned outright and rewritten, and in the other files it replaces lite-sandbox's entries and keeps everything else. A `plugins/lite-sandbox` directory that isn't lite-sandbox's plugin stops the plugin install. The files must be plain JSON (a UTF-8 byte order mark is fine); if one doesn't parse, the installer stops and leaves it as it was. Restart `agy` for the changes to take effect: `/hooks` lists the lite-sandbox hook and `/mcp` the server.

Things to know:

- **`~/.gemini/config` is shared.** The Antigravity App and IDE load the same plugins (and, with `--plugin=false`, the same `mcp_config.json`, `hooks.json`, and rules), so the MCP server, hook, and directive apply there too. The `command(*)` deny rule only goes in the CLI's settings, though.
- **Antigravity can't be asked.** Antigravity prompts on a hook's `force_ask`, but its docs don't say what a headless `agy -p` or `--dangerously-skip-permissions` run does with one. So lite-sandbox treats it like Codex and Grok Build: there are no [config requests](configuration.md#config-requests-the-agent-runs-lite-sandbox-config-with-your-approval), a [command that asks first](configuration.md#commands-that-ask-first) is refused, and a file-tool write into agent configuration is denied rather than asked about.
- **Uninspectable arguments are denied.** Antigravity's arguments are PascalCase (`Path`, `CommandLine`, ...), and its CLI is written in Go, whose JSON decoding ignores key case. So the hook checks every member whose key matches ignoring case. For a governed tool, it denies a call whose path isn't a string, except in `open` mode. It also checks each path with surrounding white space and quotes trimmed and a leading `~` expanded, in case Antigravity cleans paths up before opening them.
- **`--bash-ast-hook-mode` isn't supported.** `install agy` skips Antigravity in that mode. Antigravity's own terminal sandbox and Auto mode decide what runs unprompted, so the built-in shell is always redirected.
- **`launch` isn't supported.** Antigravity loads hooks only from `hooks.json` files, never from `settings.json` or a `--settings` file, so a session can't be given one on the command line.
- **Project `.agents` directories are read-only to the sandbox.** Antigravity loads a workspace's `.agents/hooks.json`, `.agents/mcp_config.json`, rules, and skills (and the same from `.agent`, `_agents`, and `_agent`, the other names it takes a customization folder by), so neither sandboxed commands nor its file tools may write to any of the four (see [Security](security.md)).

### Manual Antigravity CLI setup

The plugin is generated for your binary's path, so let `lite-sandbox install agy` write it. By hand, set up the `--plugin=false` equivalent. Add the server to `~/.gemini/config/mcp_config.json` (replace the path with your built binary):

```json
{
  "mcpServers": {
    "lite-sandbox": {
      "command": "/path/to/lite-sandbox",
      "args": ["serve-mcp"],
      "tools": {"bash": {"eager": true}, "kill_shell": {"eager": true}, "list_shells": {"eager": true}}
    }
  }
}
```

Add the hook to `~/.gemini/config/hooks.json`:

```json
{
  "lite-sandbox": {
    "PreToolUse": [
      {
        "matcher": "^(run_command|read_file|write_file|edit_file|view_file|list_dir|find_by_name|grep_search|write_to_file|replace_file_content|multi_replace_file_content|generate_image|call_mcp_tool|mcp_lite-sandbox_bash|mcp_lite-sandbox_kill_shell|mcp_lite-sandbox_list_shells)$",
        "hooks": [{"type": "command", "command": "/path/to/lite-sandbox hook", "timeout": 30}]
      }
    ]
  }
}
```

Add the permission rules to `~/.gemini/antigravity-cli/settings.json`:

```json
{
  "permissions": {
    "allow": ["mcp(lite-sandbox/*)"],
    "deny": ["command(*)"]
  }
}
```

Finally, write the directive to `~/.gemini/config/rules/lite-sandbox.md`, starting with frontmatter (Antigravity drops a rule file without it):

```markdown
---
trigger: always_on
description: "Run every shell command through the lite-sandbox MCP server's bash tool."
---

For every shell command, use the `bash` tool of the `lite-sandbox` MCP server. The built-in `run_command` tool is blocked.
```

## Manual Claude Code setup

### 1. Add the MCP server

Add this to `.mcp.json` in your project root (project-scoped) or to `~/.claude.json` under the `mcpServers` key (user-scoped):

```json
{
  "mcpServers": {
    "lite-sandbox": {
      "command": "/path/to/lite-sandbox",
      "args": ["serve-mcp"]
    }
  }
}
```

Replace `/path/to/lite-sandbox` with the path to the built binary.

### 2. Auto-allow the sandbox tool and deny built-in Bash

Add this to `~/.claude/settings.json` so Claude Code never prompts for the sandboxed tools and can't use the built-in `Bash` tool:

```json
{
  "permissions": {
    "allow": [
      "mcp__lite-sandbox__bash",
      "mcp__lite-sandbox__kill_shell",
      "mcp__lite-sandbox__list_shells"
    ],
    "deny": [
      "Bash"
    ]
  }
}
```

The `kill_shell` and `list_shells` entries cover the background-process
tools, so checking on and stopping background commands don't prompt either.
Sessions that run background commands as MCP tasks don't get those two tools
at all (see [Background processes](background-processes.md)).

Without the `Bash` deny, Claude could fall back to the unvalidated built-in shell whenever the sandbox rejected a command.

Subagents and skills don't inherit these `allow` entries ([anthropics/claude-code#18950](https://github.com/anthropics/claude-code/issues/18950)), so also register a `PreToolUse` hook that allows the sandbox tools there. Plan mode ignores both the `allow` entries and the `PreToolUse` allow, so register the same command as a `PermissionRequest` hook too, which allows the sandbox tools in plan mode (see [Claude Code](#claude-code)):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "mcp__lite-sandbox__.*",
        "hooks": [
          {"type": "command", "command": "/path/to/lite-sandbox hook"}
        ]
      }
    ],
    "PermissionRequest": [
      {
        "matcher": "mcp__lite-sandbox__.*",
        "hooks": [
          {"type": "command", "command": "/path/to/lite-sandbox hook"}
        ]
      }
    ]
  }
}
```

### 3. Direct Claude to use the sandboxed tool

Add this to `~/.claude/CLAUDE.md` (global) or a project-level `CLAUDE.md`:

```markdown
ALWAYS use the mcp__lite-sandbox__bash tool for running shell commands. The built-in Bash tool is denied and will not run. The sandboxed tool is pre-approved and requires no permission prompts.
```

> **Note**: Tool names follow the pattern `mcp__<server-name>__<tool-name>`. If you gave the server a different name in your MCP config, adjust the tool name to match.

## Built-in tool boundaries

The bash tool confines shell commands to the sandbox's readable and writable paths, but Claude Code's **built-in tools** bypass the sandbox. (This section is about Claude Code. Codex, Grok Build, and pi get the same hook; see [OpenAI Codex CLI](#openai-codex-cli), [Grok Build](#grok-build), and [pi](#pi) for their tool names.) The built-in `Bash` tool runs unvalidated shell, and `Read`/`Write`/`Edit`/`NotebookEdit` (plus the `Grep`/`Glob` path argument and an absolute `Glob` pattern) can read and write anywhere, so an agent could read `~/.ssh/id_rsa` or write outside the project through them. The optional tool hook closes that gap.

Enable it at install time:

```bash
lite-sandbox install --with-tool-hook
```

With the default [plugin install](#claude-code), this turns on the `lite-sandbox-file-tools` plugin, whose `PreToolUse` hook confines the file tools; the `lite-sandbox` plugin's hook already redirects `Bash` and `Monitor` and allows the sandbox's own tools, which it names `mcp__plugin_lite-sandbox_sandbox__*`. With `--plugin=false`, it registers one `PreToolUse` hook (`lite-sandbox hook`) in `~/.claude/settings.json` that does all of the following. On each matching tool call the hook:

- **redirects `Bash` and `Monitor`**: the built-in shell tools are denied with a message telling the model to use `mcp__lite-sandbox__bash` instead (for a `Monitor` watch, to run it in a background shell with `run_in_background`, written to exit, printing a line, once the condition it waits for is met so that its finishing is the signal). A `Monitor` call that watches a WebSocket instead of running a command runs no shell, so it defers to Claude Code's own prompt;
- **denies reads** (`Read`, `Grep`/`Glob` with an explicit `path`, and a `Glob` with an absolute pattern, judged by the directory it searches from, the pattern's leading literal directory) outside the readable paths;
- **denies writes** (`Write`, `Edit`, `NotebookEdit`) outside the writable paths;
- **allows the sandbox's own tools** (`mcp__lite-sandbox__*`), so they stay prompt-free in subagents and skills, which don't inherit `permissions.allow` ([anthropics/claude-code#18950](https://github.com/anthropics/claude-code/issues/18950));
- **allows writes** (`Write`, `Edit`, `NotebookEdit`) inside the writable paths in `allowlist` and `denylist` mode, whatever Claude Code's permission mode, so neither an edit in the project nor a write to a granted path outside it prompts (Claude Code's `acceptEdits` only covers the working directory and `additionalDirectories`). It defers instead in `open` mode, in plan mode, for a path that isn't absolute or isn't ASCII, for the per-user temp dir and (on Linux) the scratchpad root, for paths sandboxed commands can't write (the config's deny lists, the lite-sandbox binary, ...), and for Claude Code's own [protected paths](https://code.claude.com/docs/en/permission-modes) (`.vscode`, `.envrc`, `.gitconfig`, ...), which Claude Code prompts for itself. A `deny` or `ask` rule in settings still applies. See [Security](security.md#modes-and-what-they-defend-against);
- **judges a path as Claude Code opens it**: Claude Code trims surrounding white space and expands a leading `~`, so the hook checks `~/.aws/credentials` as the file in your home directory, not as `<project>/~/.aws/credentials`;
- **defers** everything else in bounds (reads, searches) to Claude Code's normal permission flow;
- **defers `.claude`** paths (the project's or `~/.claude`, reads and writes alike, except `.claude/worktrees`) to Claude Code's normal permission flow too, inside the boundary or not. Only the resolved path counts, in both readings of a `..` in it (see [Static path validation](security.md)), so a symlink named `.claude` pointing elsewhere is checked like any other path, and the deny-listed files under it (`~/.claude/.credentials.json`) and writes into a `.git` keep their denial. Claude Code treats `.claude` as a [protected path](https://code.claude.com/docs/en/permission-modes) and prompts before writing it, so you decide on each change to the agent's own settings, skills, and instructions. The sandboxed bash tool can only read `.claude`.

The path boundaries are computed the same way as the bash tool's (see `cmd/serve.go`): the working directory, plus any paths granted in the config's `paths` list, plus the worktree parent when `git.allow_worktree_parent` is set. Writable paths are also readable. A denial tells the model the path is out of bounds and that the user can widen the boundary with `lite-sandbox config paths allow <path>` (`--write` for writes).

### Bash: hook vs. permission deny

`PreToolUse` hooks run *after* `permissions.deny`, and a matching deny rule blocks a call whatever the hook returns, so a `deny` rule and the hook can't both handle `Bash` (nor `Monitor`, which Claude Code checks against the same `Bash` rules). The install modes handle it differently:

- **`lite-sandbox install`** (default, the [plugins](#claude-code)) blocks `Bash` with the `lite-sandbox` plugin's hook, with the redirect message. A plugin can't add permission rules, so there is no `deny` rule behind it. The hook is registered with `"onFailure": "block"`, with the same Claude Code version caveat as `--with-tool-hook` below.
- **`lite-sandbox install --plugin=false`** hard-denies `Bash` with a `permissions.deny` rule. This is the strongest option, but the model only sees a terse rejection; the [`CLAUDE.md` directive](#settings-file-install---pluginfalse) is what points it to the MCP tool.
- **`lite-sandbox install --plugin=false --with-tool-hook`** leaves `Bash` out of `deny` (removing it if a previous install added it) and lets the hook block it with the redirect message. The hook is registered with `"onFailure": "block"`, so if it can't start, times out, or exits with an unexpected code, Claude Code (2.1.295 or later) blocks the call instead of letting it through, even in `bypassPermissions` mode. Older versions ignore the setting, and there a hook that fails to run leaves `Bash` to the normal permission flow: a prompt by default, but no check at all in `bypassPermissions` mode.

The hook itself is **fail-open**: on an internal error (unparseable event, missing working directory) it defers instead of blocking. `"onFailure": "block"` (on every plugin's `PreToolUse` hook, and with `--plugin=false` on the `PreToolUse` entry whenever the hook governs the built-in tools: `--with-tool-hook`, `--bash-ast-hook-mode`, and `launch` unless given `--with-tool-hook=false`) covers a hook that never answers, such as a `lite-sandbox` binary that was moved or deleted. The `--plugin=false` default install's hook, which only pre-approves the sandbox's own tools, and the `PermissionRequest` hooks fail open, falling back to the permission rules. It reads the config on every call, so boundary changes apply without reinstalling. To remove the plugins, delete `~/.claude/skills/lite-sandbox*` (or turn them off in `/plugin`); to remove a `--plugin=false` install's hooks, delete the `PreToolUse` and `PermissionRequest` entries for `lite-sandbox hook` from `settings.json`. Do that before deleting the `lite-sandbox` binary: a fail-closed entry whose binary is gone blocks every tool it matches. Moving the binary is fine as long as you rerun `install` from the new one, which replaces the entries any `lite-sandbox` binary registered, wherever it was. Claude Code runs the hook command through a shell, so the installer shell-quotes the binary path when it needs quoting (a directory with a space, say, is written as `'/Users/Jane Doe/bin/lite-sandbox' hook`); a reinstall also replaces the unquoted entries earlier versions wrote for such a path.

### AST-check mode (`--bash-ast-hook-mode`)

`--bash-ast-hook-mode` registers the hook as `lite-sandbox hook --validate-bash`, which **statically AST-checks** built-in `Bash` and `Monitor` commands instead of redirecting them. On each such call it parses the command and runs the sandbox's whitelist and path checks, then:

- **allows** the call, skipping the permission prompt, when it passes, so Claude keeps using its own `Bash` tool behind the static check;
- **denies** it with the validation error when it fails, so the model can fix the command.

This mode configures no MCP server, adds no `Bash` deny, and writes no `CLAUDE.md` directive. On its own it matches only `Bash` and `Monitor`; with `--with-tool-hook` it uses the full matcher, so both are AST-checked and `Read`/`Write`/`Edit` are confined to the sandbox's paths. Switching install modes is idempotent: a later `install`, `--with-tool-hook`, or `--bash-ast-hook-mode` replaces the previous lite-sandbox hook entry.

> **Trade-off: `Bash` runs unsandboxed.** The hook checks the command statically, then the real `Bash` tool runs it unsandboxed. Without runtime enforcement, it misses what the MCP tool's interpreter catches during execution: the `OpenHandler` and expansion checks (e.g. `cat $VAR`), and reads of paths that don't exist at validation time. The AST whitelist (no `curl`/`nc`/`exec`/shell escapes/etc.) and static checks on literal path arguments still apply in full, including inside a literal `bash -c` string or `eval` script; one known only after expansion (`eval "$cmd"`) is not checked, and an unquoted glob or brace, or `$'...'`/`$"..."` quoting, in a `bash -c` string, a script path, or an `eval` word (`bash -c 'cmd'*`, `source ./lib{a,b}.sh`, `bash -c $'cmd'`, `eval echo *`, `eval x=~+`) is refused. A path argument's, redirect target's, or script path's leading `~` or `~+` is read as the hook's `$HOME` or working directory (`cat ~/x`, `dd if=~/x`, `bash ~/x.sh`, `source ~+/x.sh`), and one the check can't resolve (`~-`, `~user`) is refused. For a path argument or redirect target, that holds even after a `HOME=` or `cd` earlier on the line. A command line that may change the working directory (`cd`, `pushd`, `popd`, `PWD=`) has its relative and `~+` script paths refused (`cd sub && bash ./x.sh`), and one that may set `HOME` (`HOME=`, `export HOME=`, `read HOME`) its `~` ones, since the check can't tell which file the shell runs; write the absolute path instead. A `cd` inside an `eval` or a sourced file counts, as does an `eval` whose text is known only at runtime (`eval cd $D`), a `cd` into the working directory itself (under `set -P` it may land elsewhere), and a `cd` anywhere on the line, even after the script, since a loop or function can run it again. A command or variable named only at runtime (`$c sub`, `export ${n}ME=x`) is not seen, like the dynamic names above. For the strongest enforcement, use the default or `--with-tool-hook` modes, which run commands through the sandbox.
