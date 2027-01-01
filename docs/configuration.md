# Configuration

The config file location depends on the platform (`lite-sandbox config path`
prints it):

- **Linux**: `~/.config/lite-sandbox/config.yaml`
- **macOS**: `~/Library/Application Support/lite-sandbox/config.yaml`

Changes are picked up automatically; the server doesn't need a restart.

Settings apply either everywhere (the **global config**) or to commands run
at or under one directory (a **scope**). `lite-sandbox config` changes the
scope for the current project by default; pass `--global` to change the
global config instead. See [Scopes](#scopes).

## Mode and audit

```yaml
mode: denylist      # open | denylist | allowlist   (default when unset: allowlist)
audit: true         # record validation findings (default: false)
```

`mode` sets what is enforced: `open` enforces nothing, `denylist` drops the
command whitelist but keeps the path boundary, validators, and
[deny lists](#denials-read-false-write-false-denylist-mode), and `allowlist`
(the default) enforces everything. See [Adoption](adoption.md#the-three-modes)
for what each mode blocks.

`audit: true` appends every validation finding, blocked or not and tagged with
the modes that would block it, to `lite-sandbox audit path` for
`lite-sandbox audit report`. CLI:

```bash
lite-sandbox config mode show                 # effective mode, audit, deny lists
lite-sandbox config mode set denylist --global              # every directory
lite-sandbox config mode set denylist                       # this repo only (its git root)
lite-sandbox config mode set denylist --dir ~/work/new-repo # that directory only
lite-sandbox config audit enable|disable|show
lite-sandbox audit report [--since 7d] [--cwd ~/work/new-repo] [--json]
lite-sandbox audit clear
```

`mode` and `audit` can be set per directory with
[scopes](#scopes), so one repo can run `allowlist` while
everything else runs `denylist`. `mode set` without `--global` writes to the project's scope, and
`audit report --cwd` limits the report to sessions started in that directory.

## Commands

The command whitelist decides what runs in `allowlist` mode, and a built-in
deny list refuses the sandbox's own policy-editing subcommands in every
enforcing mode. Everything else about commands goes in the `commands` list:
what is allowed beyond the whitelist, what runs on the host instead of inside
the OS sandbox, what waits for your approval each time, and what is always
refused. Each entry is a command plus a tri-state `allow` and/or `ask`:

```yaml
commands:
  - command: curl                  # allowed past the whitelist     (was extra_commands)
    allow: true
  - command: uv run pyright        # only invocations whose leading arguments match
    allow: true
  - command: docker                # allowed, and runs on the host  (was unsandboxed_commands)
    allow: true
    no_sandbox: true
  - command: sudo                  # refused however else it is allowed (was denied_commands)
    allow: false
  - command: gh auth               # only invocations starting with those arguments
    allow: false
  - command: lite-sandbox update   # an allow on a built-in denial lifts it (was "-lite-sandbox update")
    allow: true
  - command: rm                    # asks you before each invocation, then validates it as usual
    ask: true
  - command: git push              # asks you before each invocation, then allows it
    allow: true
    ask: true
```

`command` is a bare name, or a name followed by the leading non-flag arguments
the entry applies to; extra whitespace between words is ignored. Each command
has one entry, so `allow`, `ask` and `deny` on the CLI replace whatever
the config said about it before.

```bash
lite-sandbox config commands allow curl "uv run pyright"
lite-sandbox config commands allow docker --no-sandbox
lite-sandbox config commands deny sudo "gh auth"
lite-sandbox config commands ask rm curl                     # ask before each invocation
lite-sandbox config commands allow "git push" --ask          # ask, then allow
lite-sandbox config commands allow "lite-sandbox update"     # lifts the built-in denial
lite-sandbox config commands list                            # built-in denials included
lite-sandbox config commands remove curl
```

### Allowed commands

`allow: true` admits a command the whitelist doesn't list, and lifts the
command's own argument checks (`git push`, `find -delete`, ...) for the
invocations it admits. The whitelist matters in `allowlist` mode; in
`denylist` and `open` mode every command can already run, so there an allow
mostly lifts those argument checks. A **bare** entry (a single token) allows
the command with any arguments. An entry with arguments (e.g.
`uv run pyright`) allows only invocations whose leading non-flag arguments
match; the command's other invocations keep its argument checks.

Either way the command line is still parsed and validated as usual. `bash`
and `sh` always run in the sandbox's interpreter, which checks the commands of
their `-c` string or script, so an allow of them (`no_sandbox` included) adds
nothing; allow the script instead. The allow
covers that command's invocations, not the rest of the line: with `fvm`
allowed, `fvm flutter test && curl example.com` is still refused for `curl`,
and redirects and the paths the line names are still held to the boundary.
The command runs where any other would: in the
[OS sandbox](security.md#os-level-sandboxing-optional) worker when that is
enabled, or the worker of a [grant scoped to it](#grants-for-one-command-commands).

#### Allowed scripts

A shell script runs one of three ways, by its entry:

| Entry | Runs with | Checks on what it runs | Where |
| --- | --- | --- | --- |
| none | the sandbox's interpreter | all | the OS sandbox worker, when enabled |
| bare `allow: true` | the sandbox's interpreter | lifted (below) | the OS sandbox's shared worker, when enabled |
| bare `allow: true` + `no_sandbox: true` | natively: its shebang's program (`bash` without one) | none | the host |

A bare entry that names a script by path (any word with a `/`:
`./scripts/build.sh`, `scripts/build.sh`, or an absolute path) also **trusts
the script**. It runs through the sandbox's interpreter like any other script
(unless it is [allowed with `no_sandbox`](#unsandboxed-commands)), whether
it's called directly, as `bash scripts/build.sh`, or after a `cd`. A
script that is sourced (`source scripts/build.sh`) isn't trusted: it runs in
the caller's shell, and is checked like the rest of the command line. The entry matches the
file it names, wherever the invocation is written from: `cd sub && ./build.sh`
runs `sub/build.sh`, which the entry for `./build.sh` doesn't trust. What
changes is what the commands it runs, at any depth, are held to:

- **Not checked:** the command whitelist, the local-binary gate, each
  command's argument checks, the shell-construct rules (the script may set
  `PATH`), and the [deny list](#denied-commands).
- **Still checked:** [`ask` entries](#commands-that-ask-first), and the
  path boundary, which is what confines the interpreter's own redirects and
  file opens. Those are made by lite-sandbox itself, on the host, outside
  the OS sandbox. An `ask` entry is only seen for commands the interpreter
  runs: a native program the script starts (`/bin/sh -c ...`) runs its own
  children unseen.

Everything the script runs is routed the way the script is, not the way each
command would be: to the OS sandbox's shared worker, since only `no_sandbox`
takes anything out of the sandbox. Another command's `no_sandbox` entry
doesn't apply inside the script, and neither does a
[grant scoped to a command](#grants-for-one-command-commands) (nor the
[ssh agent](ssh.md), so a `git push` over ssh inside it fails), so a script
can't reach the host or a credential by running, with its checks lifted, a
command that would. It can still write what the working directory holds, as
any program in the worker can, including files that programs on the host act
on later: `.git/config` (whose `core.fsmonitor` or hooks your own `git` would
run) or a build file. A script allowed with `no_sandbox` doesn't go through
the interpreter at all: it runs natively on the host, as the program its
shebang names (`bash` for a script without one), so nothing it runs is
checked, `ask` entries and the path boundary included. It gets the variables
the agent exported earlier on the command line (`GIT_CONFIG_*`, ...), so it
should not trust its environment. Every `no_sandbox` command gets your own
values (the server's environment's) for the variables a native shell acts on
before the script's first line (`BASH_ENV`, `ENV`, `SHELLOPTS`, `BASHOPTS`,
`PS4`, `BASH_XTRACEFD`, `ZDOTDIR`, exported `BASH_FUNC_*` functions) and for
`CDPATH`, whatever the agent set, and assigning them is refused. Run directly
or as `bash <script>`, the script also gets the server's `PATH` and `HOME`,
and runs as the file the entry names by its resolved path. Run by a script allowed without
`no_sandbox`, it stays where that script runs: in the interpreter, in the
shared worker.

The command line that runs the script is validated as usual, the deny list
included. Under `timeout`, `env`, `nice`, `nohup`, `setsid`, or `stdbuf`, a
shell script still runs through the interpreter: the sandbox applies the
wrapper itself (a deadline, an environment) instead of letting it start a
native shell. Under `xargs` or `xcrun`, and under any wrapper when it is
allowed with `no_sandbox`, the script runs as a native program, routed as its
own entry says (the worker, or the host for `no_sandbox`), as any wrapped
command is; under `find -exec` or `fd -x` it runs in the worker. A wrapped path with a
`..` element must name the same file as the path it cleans to. A script whose shebang names another interpreter
(`#!/usr/bin/env python3`), and a compiled binary, run as the native program
instead, since the sandbox has nothing of theirs to interpret. The interpreter
implements most of bash but isn't GNU bash; see
[interpreter differences](security.md#general-limitations).

Allow only scripts whose contents you control: the agent can edit a script
in the working directory, and an edited script can run any command. With the
OS sandbox on, those commands are still confined: the sandbox's own config is
read-only in the worker (hidden, in `allowlist` mode), so even a
`lite-sandbox config` the script runs fails, and the path boundary refuses the
script's own redirects to it. Without the OS sandbox nothing stops a program
the script runs from rewriting the config, as with any native program (see
[security](security.md#general-limitations)).

### Unsandboxed commands

`no_sandbox: true` on an allow works the same way (same bare and restricted
forms, same checks lifted), except matching invocations always run
**directly on the host**, outside the
[OS sandbox](security.md#os-level-sandboxing-optional) worker
(bwrap/sandbox-exec) even when it is enabled. It's an escape hatch for trusted
commands that can't run confined. A bare `no_sandbox` entry for a script
also takes it out of the sandbox's interpreter: the host's own bash runs it,
with nothing it runs checked (see [allowed scripts](#allowed-scripts)).

```yaml
commands:
  - command: docker            # talk to the real docker daemon, not the filtering proxy
    allow: true
    no_sandbox: true
  - command: ./scripts/deploy.sh
    allow: true
    no_sandbox: true
```

These commands also bypass the docker filtering proxy: the proxy's
`DOCKER_HOST` override isn't applied, so `docker` reaches the real daemon (or
whatever `DOCKER_HOST` the host environment sets), and the incus proxy's
`INCUS_SOCKET`/`LXD_SOCKET`, so `incus` and `lxc` reach the real daemon. A restricted entry
unsandboxes only matching invocations; e.g. `git push` leaves other `git`
subcommands confined. They start from the same environment as every other
command: with the OS sandbox on, variables named like credentials are left
out unless [`os_sandbox_env_passthrough`](#credentials-in-the-environment-os_sandbox_env_passthrough) names them.

### Commands that ask first

`ask: true` makes each matching invocation wait for your approval: the
agent shows its permission prompt with the whole command, and the command runs
only if you approve. Use it for commands you want to see before they run
rather than allow or refuse outright.

- **On its own**, an approved invocation counts as whitelisted. A command off
  the whitelist (`curl`) runs once you approve it, and a whitelisted one
  (`rm`) now asks first; either way its argument validators and path checks
  still apply, so an approved `rm` outside the project is still refused.
- **With `allow: true`**, the allow takes effect once you approve: the
  invocation gets everything the allow gives (the lifted argument checks, a
  bare script's trust, `no_sandbox`). `git push` with
  `allow: true` and `ask: true` asks before every push, which `git`'s
  argument validator would otherwise refuse. An asking allow of a built-in
  denial's text (`lite-sandbox update`) lifts it the same way, asking each
  time.
- **A denial can't ask**: a denied command never runs.

Entries match like [denials](#denied-commands): by base name, and a restricted
entry (`gh pr`) wherever the subcommand could start. Asks are enforced in
`denylist` and `allowlist` mode; in `open` mode, like every rule, a match is
only recorded to the audit log.

The approval is given for **one bash tool call**, the command line you were
shown, and it works the way [config requests](#config-requests-the-agent-runs-lite-sandbox-config-with-your-approval)
do. The PreToolUse hook finds the prompted commands in the call, checks the
call would pass validation once approved (a call the sandbox would refuse
anyway is denied with that error instead of being put to you), records a
single-use ticket for the exact command in lite-sandbox's cache directory, and
answers `ask`. The MCP server takes the ticket before running the call; with
no ticket it refuses every prompted invocation in it. So a prompted command is
refused when the hook can't see it in the command line:

- a command named through a variable or substitution (`$CMD`), or inside a
  `bash -c` string or `eval` script the hook doesn't read;
- a command run by a script file (`./build.sh`, `bash build.sh`): the approval
  covers the command line, not the commands of a file you weren't shown;
- a command run by a wrapper (`find -exec`, `fd -x`, `xargs`, `env`, `timeout`,
  `nice`, `nohup`, `setsid`, `stdbuf`, `xcrun`), which is refused even in an approved call: run it on its own.

Claude Code, pi and opencode v2 put the `ask` to you. Through the sandbox's
bash tool they rely on the `--config-requests` flags that `install` and
`launch` set for those agents (an opencode v2 install made before the plugin
existed needs `install opencode` re-run to get them), and in
`--bash-ast-hook-mode` the hook answers `ask`
for the built-in Bash tool directly (which runs the command once you approve,
so no ticket is needed). pi's lite-sandbox extension asks in a confirmation
dialog, and blocks the call in print (`-p`) and JSON mode, which have no UI.
lite-sandbox's opencode plugin asks through opencode's permission prompt,
which a non-interactive `opencode run` rejects unless it runs with `--auto`.
Codex, opencode v1, Crush, Grok Build and Antigravity CLI can't ask, so for them a
prompted command is refused, as if denied. Codex in particular parses an
`ask` but doesn't support it, running the tool call anyway, so the hook tells
its events apart by the `turn_id` field Codex adds and never
answers `ask` to them. In a non-interactive `claude -p` run nobody can answer the prompt, so
Claude Code denies the call.

### Denied commands

`allow: false` entries form a deny list. It is
checked before every command gate (static, runtime, and wrapped: `env`,
`xargs`, `timeout`, `nice`, `nohup`, `setsid`, `stdbuf`, `find -exec`, `fd -x`). In `denylist` and `allowlist` mode a match
is refused regardless of any allow, `no_sandbox` entries included: with
`git push` denied and `git` allowed, only pushes are refused. The one place
it doesn't apply is inside a script a bare allow names (see
[allowed scripts](#allowed-scripts)); the command line that runs the script is
still checked. In `open` mode a
match is only recorded to the audit log, like every rule.

Denials use the same entry format as allows, with three differences:

- **Matching is by base name**, so an entry also covers the same binary
  invoked by path (`/usr/local/bin/lite-sandbox`, `./lite-sandbox`).
- **A restricted entry matches wherever the subcommand could start**, not only
  at the first argument, because the deny list doesn't know which flags take a
  value: `lite-sandbox --log-level debug config mode set open` matches
  `lite-sandbox config`. Tokens that appear later as data don't match: with
  `git push` denied, `git log --grep push` still runs.

### Built-in entries

By default, the sandbox's own policy-editing subcommands (`config`, `install`,
`update`, and `hook`) are denied, both for the canonical binary name and for
the name it was installed under:

```
lite-sandbox config commands list
lite-sandbox config    deny   (built-in)
lite-sandbox install   deny   (built-in)
lite-sandbox update    deny   (built-in)
lite-sandbox hook      deny   (built-in)
```

They keep an agent in `denylist` mode from rewriting the policy it runs under
(see [Security](security.md#modes-and-what-they-defend-against)).
The entries are subcommand-scoped, so read-only subcommands an agent might use
to explain its own constraints (`version`, `config show`, `audit report`) still
work. As with [lifting a built-in path denial](#lifting-a-built-in-denial), an allow whose text
**equals** the built-in entry lifts it. A bare `lite-sandbox` allow does not:
allowing a command never drops the deny list underneath it.

```bash
lite-sandbox config commands allow "lite-sandbox update"   # lifts it
lite-sandbox config commands deny "lite-sandbox update"    # drops the lift; the built-in is back in force
```

### Config requests: the agent runs `lite-sandbox config` with your approval

With Claude Code set up by `install` or `launch`, the agent can make a config
change itself, with your approval each time, instead of telling you which
command to run. When a sandbox error names a `lite-sandbox config ...` fix,
the error says so and the agent runs that command with the bash tool. The
PreToolUse hook answers `ask` for it, so Claude Code shows a permission
prompt with the exact command. If you approve, the MCP server runs it on the
host, outside the sandbox, and the next command runs under the new config.

Only a bash command made up of a **single `lite-sandbox config` invocation
with literal arguments** counts as a config request. With a pipe, `&&`, `;`, a
redirection, an assignment, a variable, a substitution, or a glob, the
command goes to the sandbox like any other, and the built-in deny entry
refuses it. That keeps the command you approve the only thing that runs. The
server always runs its own binary, whatever path the command names.
`lite-sandbox config edit` is refused, because it needs a terminal, and so is
a config command run in the background.

A request that only reads runs without a prompt: a request for help, such as
`lite-sandbox config --help` or `lite-sandbox config paths allow -h`, and the
subcommands that print a setting, such as `lite-sandbox config show`,
`config paths list` and `config mode show`. The server runs it as written,
with no ticket. `--global` and `--dir`
are allowed here, since they only choose what it shows. Whether a request only
reads is decided by the config command's own parser, the same one that runs
it. So when another flag takes `--help` as its value (`--log-level --help`),
or `--help=false` turns help off, the request is an ordinary one that asks.

Like any config command, a config request lands in
[the scope](#writing-scopes-from-the-cli) for the
agent's project unless it passes `--global`. `--dir` is refused, so a request
can land in only two places, and the prompt's last line says which, along
with what a `paths allow` grants:

```
lite-sandbox config paths allow ~/tmp/claude-home --write
✓ read  ✓ write  ✗ internal  ✓ this project (~/src/app)  ✗ global
```

lite-sandbox reads the request with the config command's own argument parser,
so that line matches what runs however the flags are spelled. The commands
that work on the config file as a whole (`config edit`, `config path`,
`config scopes list|remove`, `config paths migrate`, ...) and the
deprecated path and command list aliases (`writable-paths add`, ...) are refused; run those
yourself.

The server runs a config request only if the hook asked you about that exact
command. When the hook asks, it records a ticket in lite-sandbox's cache
directory, naming the command's arguments and the working directory (with
symlinks resolved, so the hook and the server agree on it however each spells
it). The server takes that ticket (each ticket works once and expires after
15 minutes) before it runs the change, and refuses the command when no ticket
matches. The hook and the server read the bash tool's input the same way, so
no spelling of the input can make the hook see a different command from the
one the server runs. Without the hook there is no prompt and so no ticket, and the
change never runs unapproved. It needs both halves, the hook registered with
`--config-requests` and the server started with `serve-mcp --config-requests`.
`install` and `launch` set both for Claude Code, pi, and opencode v2 (pi's
extension puts the `ask` to you in a confirmation dialog, and lite-sandbox's
opencode plugin in opencode's own permission prompt, titled with the request
and its scope). Codex, opencode v1, Crush,
Grok Build, and Antigravity CLI don't get either flag, so for them the built-in deny holds exactly
as before. In a non-interactive `claude -p` run, nobody can answer the
prompt, so Claude Code denies the call. A non-interactive `opencode run`
rejects the prompt too, unless it runs with `--auto` (or `--yolo` /
`--dangerously-skip-permissions`), which allows every prompt unattended,
config requests included.

The hint pointing the agent at config requests is added to errors about a
command or path that isn't allowed yet. It isn't added to a
[command deny list](#denied-commands) error: lifting a denial you or
lite-sandbox made on purpose is not a change to steer the agent toward. An
approved request takes effect immediately, including starting or stopping the
[AWS credential server](aws-and-docker.md) when it changes `aws`.

`commands` can be set per directory with
[scopes](#scopes). The built-in entries still apply in
a scope, since they aren't part of the section it replaces. A
`merge: true` scope combines the list with the global one
[entry by entry](#scopes), so one directory can deny a
command the global config allows without restating the rest.

### Deprecated keys

The three old lists still load and are combined with `commands`:
`extra_commands` (as `allow: true`), `unsandboxed_commands` (as `allow: true`
with `no_sandbox: true`), and `denied_commands` (as `allow: false`, and its `-`
entries as `allow: true`). The old CLI commands (`extra-commands`,
`unsandboxed-commands`, `denied-commands`) still work as hidden aliases that
write the new form.

`lite-sandbox config commands migrate` rewrites the old keys everywhere in the
file. The semantics differ in scopes: an old key in a scope replaced
only the one list it set and inherited the others, while a `commands` list
replaces the whole section (or merges entry by entry under `merge: true`). So
migrate gives each scope that set any command list the full set of entries
in effect for its directory; on a `merge: true` scope it writes only that
scope's own entries. Two conversions aren't one-to-one: if a config both
allowed and denied the same command, the denial is kept (it won at every gate
anyway), and a `-` lift becomes an allow, which lifts the same built-in and,
in `allowlist` mode, also admits the command past the whitelist.

## CLI config management

```bash
lite-sandbox config path    # print the config file path
lite-sandbox config show    # show the current configuration
lite-sandbox config edit    # open the config file in $VISUAL / $EDITOR (default vi)
```

`config edit` works on a temporary copy and writes it back — verbatim, comments
included — only if it is a valid config. On top of the checks every load applies
(an unknown mode, profile, or profile option; a malformed `paths` or `commands`
entry), it rejects keys the config does not define, which are almost always typos
(`os_sandbx`, `git.remote_wirte`), a second YAML document, and scopes that could
never apply (no `path`, two scopes for the same path, nested `scopes`). A
rejected edit reopens with the error at the top of the file; decline and the config
is left untouched, with your edit kept in the temporary file it names. It also
refuses to overwrite the config if something else changed it while the editor was
open.

Each section has its own subcommand, shown with the section below
([`commands`](#commands), [`paths`](#paths), [`git`](#git-support), …).

## Paths

By default the sandbox confines reads and writes to the working directory. The
`paths` list holds everything else about paths: what commands may read or
write outside the working directory, and what the OS sandbox hides or keeps
read-only in `denylist` mode. Each entry names a path and sets `read` and/or
`write` (`true` grants, `false` denies, unset says nothing), plus an optional
`internal` for grants that apply only at the OS sandbox layer (and `commands` to
scope one to a single CLI, see [below](#grants-for-one-command-commands)):

```yaml
paths:
  - path: ~/reference-data                        # readable: this dir and everything under it
    read: true
  - path: ~/.superconductor/worktrees/haystack/*  # readable: only paths NESTED below it
    read: true
  - path: ~/scratch                               # writable, which implies readable
    write: true
  - path: ~/.cache/some-tool                      # writable for spawned programs only (see below)
    write: true
    internal: true
  - path: ~/company-secrets                       # hidden entirely (denylist mode, OS sandbox)
    read: false
  - path: ~/.local/bin                            # readable but not writable (denylist mode, OS sandbox)
    write: false
```

The CLI writes the same entries:

```bash
lite-sandbox config paths allow ~/reference-data
lite-sandbox config paths allow "~/.superconductor/worktrees/haystack/*"
lite-sandbox config paths allow ~/scratch --write
lite-sandbox config paths allow ~/.cache/some-tool --write --internal
lite-sandbox config paths deny ~/company-secrets
lite-sandbox config paths deny ~/.local/bin --write
lite-sandbox config paths list
lite-sandbox config paths remove ~/scratch
```

Each path has one entry. `allow` and `deny` replace whatever the config said
about that path before (so `allow ~/x --write` after `allow ~/x` upgrades it),
and `remove` deletes the entry. `~` is expanded. An entry that sets neither
key, grants `write` while denying `read`, or marks a denial `internal` is
rejected when the config loads. `read: true` with `write: false` is valid:
readable, and kept read-only under the OS sandbox. `paths` can be set per
directory with [`--dir`](#writing-scopes-from-the-cli); in a
`merge: true` [scope](#scopes) the list is combined with
the global one entry by entry, so a directory lists only the paths it changes.

When the bash tool refuses a path for being outside the boundary (a command
argument, a redirection target, or a file a sandboxed Python program opens),
the error names the entry that would let it through. For a read it is
`lite-sandbox config paths allow <path>`, for the real path the argument
resolves to. For a path checked as a write (one the command writes, or any
operand of a command that writes, such as `cp`'s source) it is `lite-sandbox
config paths allow <dir> --write` for the directory that holds the path,
unless the path is itself an existing directory: the OS sandbox creates a
missing write grant as a directory, so granting the file itself would turn
it into one. With [config
requests](#config-requests-the-agent-runs-lite-sandbox-config-with-your-approval)
the agent can ask you to approve that command.

The error names no entry where the sandbox refuses on purpose: when the
grant would be the home directory or above it; would be, contain, or sit
inside a deny-list entry (credentials, shell startup files, lite-sandbox's
own config, audit log and approval tickets, agent settings), a credential the
hidden home masks, the user's runtime directory, an `internal` grant, the
lite-sandbox binary or a `PATH` directory ahead of it, a coding agent's
configuration directory (installed or not) or control socket, or docker's
state (buildx builders, the daemon socket); or would be in a system directory
or `/run` outside the home directory. So
`echo x > ~/.config/newfile` names nothing, since `~/.config` holds
lite-sandbox's config. Nor does it name one for a path inside `.git` or a
write to a coding agent's configuration, which no paths entry lifts.

### Grants: `read: true`, `write: true`

A grant widens what the agent may touch at every layer: static and runtime
path validation, the file-tool hook, the OS sandbox, and Deno's injected
`--allow-read`/`--allow-write`. `write: true` implies read.

A bare path grants the directory **and** everything in it. A trailing `/*`
grants only paths **nested below** the directory; the directory itself can't
be read or searched. This is useful for a directory holding many siblings,
such as a worktree parent: `worktrees/haystack/*` lets the sandbox read one
peer worktree while stopping a single `grep`/`ls` from sweeping all of them.

The Claude Code per-user scratchpad root (`/tmp/claude-<uid>`, which macOS
resolves to `/private/tmp/claude-<uid>`) is always readable and writable
without a config entry, so agents can use it for temporary files. It is
uid-scoped and was already writable at the OS sandbox layer.

The per-user system temp directory (`$TMPDIR`, e.g. macOS's
`/var/folders/.../T`) is also always readable and writable, since many tools
put scratch files there. It is granted only when it is a private, per-user
location. When `$TMPDIR` is unset and the temp dir is the shared `/tmp` (the
usual Linux default), `/tmp` is **not** granted; the scratchpad above still
covers `/tmp/claude-<uid>`.

### Internal grants: `internal: true` (OS sandbox only)

`internal: true` limits a grant to the **OS sandbox layer** (see
[Security](security.md)). Programs a command spawns can reach the path, but the
agent still can't read or write it directly: AST/runtime path validation, the
file-tool hook, and Deno's injected `--allow-read`/`--allow-write` keep
denying it.

```yaml
paths:
  - path: ~/.cache/some-tool   # the tool can update its cache; `cat`/`sed` there still fail
    write: true
    internal: true
  - path: /opt/reference-data
    read: true
    internal: true
```

Use this when a tool needs its own state directory under the OS sandbox but
you don't want to widen what the agent can touch. It only has an effect when
`os_sandbox` is enabled. Outside `$HOME` the OS sandbox's filesystem is
broadly readable, so there an internal read grant mainly matters for host paths
hidden by the sandbox's `/tmp` overlay on Linux. Inside `$HOME`, which the OS
sandbox [hides](#hidden-home-os_sandbox_hide_home), it is how a tool gets to
read its own configuration (`paths allow ~/.npmrc --internal`).

### Grants for one command: `commands`

An internal grant reaches every program in the OS sandbox: a program the
agent writes and runs (`go run`, a script) can read it just as well as the
tool it was meant for. For a credential that only one CLI should hold, scope
the grant to that command:

```yaml
paths:
  - path: ~/.config/gh   # gh's token, for gh alone
    read: true
    internal: true
    commands: [gh]
```

```bash
lite-sandbox config paths allow ~/.config/gh --commands gh   # implies --internal
```

The [gh profile](profiles.md#github-cli-gh) sets up exactly this for gh, with
the keyring and a validator that keeps gh from running project code.

The named commands then run in an OS sandbox worker of their own that has the
path, while the shared worker every other command runs in hides it, in
**every** mode (like the credential masks). So a program the agent writes
can't read the file, and if that program launches `gh` itself, that `gh` runs
in the shared worker, without the token. A grant on a built-in deny-list path
(`~/.config/gh` is one) lifts it in the command's own worker only; for every
other command it stays masked, and `config mode show` lists the scope.

What gets routed to the command's worker, and how:

- Only a direct invocation by the bare name: `gh pr list`, but not `./gh`,
  `/usr/bin/gh`, `timeout 60 gh`, or `xargs gh`. Those run in the shared
  worker, without the grant.
- The binary is looked up on the server's `PATH`, and refused when it lies
  somewhere sandboxed commands can write: the working directory, a writable
  grant or internal write grant (a profile's cache, such as `~/go/bin`), or in
  denylist mode anywhere in `$HOME` outside the write-denied paths. Otherwise
  the agent could replace it.
- Variables the agent sets (`export GH_CONFIG_DIR=...`, `GIT_*`, a pager or
  editor) are not passed to it.
- It runs with the server's environment. `PATH` keeps only the directories
  sandboxed commands can't write, so the programs it starts can't be ones the
  agent planted.
- It still has to be allowed and pass validation like any command, and when
  it runs here it keeps its argument checks even under a bare allow, since it
  runs with the grant (a `no_sandbox` allow runs it on the host instead, and
  under the [ssh agent's grant](ssh.md) only a `git` that contacts a remote
  runs here): with `gh` bare-allowed, `gh auth token` and `gh extension exec` are
  still refused. An allow naming a subcommand
  (`lite-sandbox config commands allow "gh pr merge"`) opens exactly that
  subcommand here, with the grant, so open only subcommands that never run
  code. `no_sandbox` runs the command on the host, where nothing is hidden;
  `paths allow --commands` and `config mode show` warn about it. A
  [trusted script](#allowed-scripts) never runs it here.

The path should lie outside what the agent may read itself (the working
directory and the agent-facing grants). The OS sandbox only covers the
programs commands start, not the agent's own redirects or the embedded Python,
which the path boundary governs.

Commands naming the same entries share one worker. Each worker starts on the
first command that needs it and closes after five minutes without one, so
it only costs anything while the CLI is in use. Like `internal`, the scoping
only takes effect when `os_sandbox` is enabled.

Only scope a grant to a CLI that never runs code from the project. Once the
CLI has the credential it can do whatever the credential allows, limited only
by the argument validators. `git`, for example, is a bad candidate: it runs
hooks, filters, and credential helpers configured in `.git`, which sandboxed
commands can write, and a git holding a token would hand it to that code.
The same goes for a CLI that starts git. The scoped worker runs in the working
directory, so a `git status` or `git checkout` that the CLI runs reads the
project's `.git/config` and hooks. gh does this in `pr create`, `pr checkout`,
`pr merge`, and the `repo` and `issue develop` commands that clone, sync, or
check out, so allow only subcommands that don't (`gh pr view`, `gh pr list`,
`gh issue view`, `gh api`), never `gh pr` or `gh issue` as a whole.
The git a scoped command starts runs with hooks, `core.fsmonitor`, credential
helpers, signing, and transports other than https and ssh switched off from
the environment, but git has no switch for filter, merge, and diff drivers,
so that only narrows the risk (see the gh profile's
[`allow_git`](profiles.md#what-gh-may-run)).
Note also that `gh auth login` keeps the token in the system keyring by
default; the file grant protects a token stored in `hosts.yml` (`gh auth login
--insecure-storage`, or a host without a keyring).

### Denials: `read: false`, `write: false` (denylist mode)

In `denylist` mode the OS sandbox binds `$HOME` writable, because developer
tools write caches and state all over it, and masks a built-in deny list
instead. There are two kinds:

- **Read-denied** paths are hidden (replaced by an unreadable empty directory
  or file; a non-root process gets `EACCES`): `~/.aws` (unless
  `aws.allow_raw_credentials`), `~/.gnupg`, `~/.netrc`, `~/.kube`, `~/.pypirc`,
  `~/.config/gh`, `~/Library/Keychains`, and the agents' own credentials
  (`~/.claude.json`, `~/.claude/.credentials.json`, `~/.codex/auth.json`,
  `~/.grok/auth.json`, `~/.grok/mcp_credentials.json`, `~/.pi/agent/auth.json`,
  `~/.pi/agent/mcp-auth.json`, `~/.gemini/antigravity-cli/mcp_oauth_tokens.json`). The
  SSH private keys in `~/.ssh` (every file there except `known_hosts[2]`,
  `config`, `authorized_keys[2]`, and `*.pub`, detected by name) are also on this
  list, one entry per key. The two credential masks (the SSH keys, and `~/.aws`
  under `aws.force_profile`) apply in **every** mode, not only `denylist`.
- **Write-denied** paths stay readable but can't be modified: shell startup
  files (`~/.bashrc`, `~/.zshrc`, `~/.profile`, `~/.config/fish/config.fish`, …),
  `~/.gitconfig` and `~/.config/git/config`, `~/.ssh`, `~/.popt` (rsync's
  option aliases), `~/.npmrc`,
  `~/.docker/config.json`, persistence locations (`~/.local/bin`, user systemd
  units, `~/.config/autostart`, `~/.config/environment.d`, LaunchAgents), and
  the files that could loosen the policy or erase evidence: lite-sandbox's own
  config file, audit log, and mask cache, plus the settings and instruction
  files of each *installed* agent (`~/.claude/settings.json`,
  `~/.claude/{skills,agents,commands,plugins}`, `~/.codex/config.toml`,
  `~/.codex/hooks.json`, `~/.codex/prompts`, opencode's config, `AGENTS.md`,
  and agent, plugin, and custom-tool directories (also under `~/.opencode`,
  which opencode loads as a config directory too, and `$OPENCODE_CONFIG_DIR`,
  which opencode v2 reads in place of `~/.config/opencode`), Crush's configs (in
  `~/.config/crush`, and in `$CRUSH_GLOBAL_CONFIG` too when it is set), and Grok Build's
  `config.toml`, `hooks/`, `disabled-hooks`, `rules/`, and the other files in
  `~/.grok` that decide what it loads, and pi's whole agent directory,
  `~/.pi/agent` or `$PI_CODING_AGENT_DIR`, which holds its settings,
  extensions, MCP servers, and packages, and Antigravity's whole
  `~/.gemini/config` (MCP servers, hooks, rules, skills, plugins, shared by its
  App, IDE and CLI), the CLI's `~/.gemini/antigravity-cli/settings.json`,
  `~/.gemini/AGENTS.md` and `GEMINI.md`, and, where they exist, the CLI's
  `skills/`, `~/.gemini/skills`, and `~/.gemini/bin`, agy's updater state). Agent entries are listed only when that
  agent's config directory exists.

On Linux, a missing deny-listed directory is created (mode 0700) so it can be
masked. A missing deny-listed file can't be masked without creating an empty
file on the host, so it is skipped until it exists; `config mode show` marks
such entries. See [Security](security.md#os-level-sandboxing-optional).

Add your own with a denying entry (`read: false` hides the path, `write: false`
keeps it readable but not writable). Missing paths are skipped:

```yaml
paths:
  - path: ~/company-secrets
    read: false
  - path: ~/.local/bin
    write: false
```

```bash
lite-sandbox config paths deny ~/company-secrets
lite-sandbox config paths deny ~/.local/bin --write
lite-sandbox config mode show          # prints the effective lists, built-in entries included
```

Denials only take effect under the OS sandbox (`os_sandbox: true`). The AST
layer already keeps the agent's own commands inside the project; the masks are
for the programs those commands start. In `allowlist` mode the OS sandbox
keeps its cwd-confined layout and denials are unused, except for the two
credential masks above, which apply in every mode.

### Hidden home: `os_sandbox_hide_home`

A dependency's install script, a test, or a local binary runs inside the OS
sandbox worker and can open any file the worker can, without the AST layer
ever seeing the path. A credential stealer reads everything it can find under
`$HOME` (browser profiles, wallets, `~/.config/*`, token files) and asks the
keyring for the rest. So by default the OS sandbox hides that state from every
command it runs:

- **`$HOME`** (`allowlist` mode) is empty and read-only, except for:
  - the working directory, and the main worktree with `git.allow_worktree_parent`;
  - every `paths` grant: read, write, and internal ones, including the
    toolchain directories enabled [profiles](profiles.md) grant (`~/go`,
    `~/.cargo`, the pnpm store, the uv cache, ...);
  - git's configuration (`~/.gitconfig`, `~/.config/git`), but not its
    credential store (`~/.git-credentials`, `~/.config/git/credentials`);
  - `~/.aws` when `aws.allow_raw_credentials` is set;
  - the files in `~/.ssh` that are not private keys (`known_hosts`, `config`,
    `*.pub`, ...), so `git push` over ssh can verify the host and use the
    ssh agent's keys;
  - the docker CLI's config directory (`~/.docker`, or `$DOCKER_CONFIG`)
    when `docker.enabled` is set, read-only but for the buildx state (see
    [Docker access](aws-and-docker.md#docker-access));
  - the toolchains on the `PATH` that are installed under `$HOME`: each such
    `PATH` directory, the installation a `bin`/`shims` directory belongs to
    (`~/.nvm/versions/node/v22`, `~/.cargo`, `~/.bun`, `~/.pyenv`), and the
    installations the links in it point to (`~/.local/bin/ruff` →
    `~/.local/share/uv/tools/ruff`, and that venv's interpreter). Directories
    shared by many tools (`~`, `~/.local`, `~/.local/share`, `~/.config`,
    `~/.cache`, `~/Library`) are never exposed whole;
  - cargo's registry token (`~/.cargo/credentials.toml`) stays hidden even
    though `~/.cargo` is shown.

  `denylist` mode keeps `$HOME` writable and relies on its deny lists.
- **The user's runtime directory** (`$XDG_RUNTIME_DIR`, Linux) is hidden in
  `denylist` mode too: it holds the session D-Bus (the Secret Service: gnome-keyring,
  KWallet), the keyring's own sockets, and the gpg and ssh agents.
- **The macOS keychain** is out of reach in both modes: `~/Library/Keychains`
  is hidden (or read-denied), and the keychain daemon behind `SecItem`
  (`com.apple.securityd.xpc`) can't be looked up.

`open` mode, which only audits, hides nothing. A hidden path reads as missing (`No such file or directory`) on Linux and as
`Operation not permitted` on macOS. To show one again, grant it, scoped to the
commands that need it where you can:

```bash
lite-sandbox config paths allow ~/.npmrc --internal                 # every command
lite-sandbox config paths allow ~/.config/gh --commands gh          # only gh, in its own worker
lite-sandbox config paths allow ~/Library/Keychains --commands gh   # gh may use the keychain too
```

A grant on `~/Library/Keychains` also lets the commands that see it reach the
keychain daemon. `lite-sandbox config os-sandbox show` lists what is hidden
and the built-in visible paths. To turn hiding off:

```yaml
os_sandbox_hide_home: false
```

Or use `lite-sandbox config os-sandbox hide-home enable|disable`. It can be
set per directory with [scopes](#scopes).

### Credentials in the environment: `os_sandbox_env_passthrough`

The commands the OS sandbox worker runs inherit the MCP server's environment,
which is the agent's: next to `PATH` and `HOME` it carries the agent's own
token (`ANTHROPIC_AUTH_TOKEN`, `CLAUDE_CODE_OAUTH_TOKEN`) and whatever you
exported (`GITHUB_TOKEN`, `AWS_SECRET_ACCESS_KEY`, `NPM_TOKEN`). With the OS
sandbox on, every variable named like a credential is left out (see
[security](security.md#common-isolation-both-platforms) for the rule), so a
dependency or test cannot read it. To keep one that a build needs, name it:

```yaml
os_sandbox_env_passthrough:
  - NPM_TOKEN
```

The agent's own credentials should never be passed through. It can be set per
directory with [scopes](#scopes).

### Lifting a built-in denial

Your `paths` entries are merged over the built-in deny lists, and a grant on
the **same path** as a built-in entry replaces it. A `read: true` (or
`write: true`, which implies read) grant lifts a read denial; a `write: true`
grant lifts a write denial. Only the exact path counts: a grant on `~`, or a
nested-only `~/.ssh/*` grant, lifts nothing beneath it, so widening the
boundary never drops the deny lists. The SSH private keys are grouped under
`~/.ssh`: a grant on the directory lifts every key, and a grant on one key
file lifts only that key.

The common case is `git` over SSH, where the `ssh` a command spawns needs the
keys but the agent shouldn't read them. An `internal` grant does that:

```bash
lite-sandbox config paths allow ~/.ssh --internal          # ssh can use every key; `cat ~/.ssh/id_ed25519` still fails
lite-sandbox config paths allow ~/.ssh/deploy_key --internal   # one key only
lite-sandbox config paths allow ~/.aws --internal          # the same for the AWS credential files (or `config aws allow-raw-credentials`)
lite-sandbox config paths allow ~/.bashrc --write          # a write denial, lifted the same way
```

```yaml
paths:
  - path: ~/.ssh
    read: true
    internal: true   # keys readable by spawned programs; ~/.ssh stays write-denied
```

`allow` prints the built-in entry it lifted, and `lite-sandbox config mode
show` keeps listing lifted entries, marked with the grant that lifts them. A
grant without `internal` also widens the agent-facing boundary to the path,
like any grant. Lifting applies per directory like the rest of `paths`: a
[scope](#scopes) that grants `~/.ssh` lifts the masks only
for commands run under that directory.

### Deprecated: one list per kind

Before `paths`, each kind had its own key (`readable_paths`,
`writable_paths`, `internal_readable_paths`, `internal_writable_paths`,
`denied_read_paths`, `denied_write_paths`) and CLI command. The keys still load
and are combined with `paths`, and the old commands still run (hidden, with a
deprecation notice, writing `paths` entries). `paths list` marks entries that
still come from an old key, and `paths allow`/`deny` convert a path to the new
form when they touch it. To rewrite the whole file at once:

```bash
lite-sandbox config paths migrate
```

The two forms behave differently in [scopes](#scopes):
an old key in a scope replaced only that one list and inherited the other
five, while `paths` in a scope replaces the whole section (or merges entry
by entry under `merge: true`). `migrate` preserves what every directory
resolves to by giving such a scope the full set of entries in effect for
its directory, so use it instead of renaming keys by hand. On a `merge: true`
scope it writes only that scope's own entries, since the global ones are
inherited per path. That is the one case where the result is wider than
before, because a deprecated list there replaced the global one outright.

## Profiles

```yaml
profiles:
  - go
  - name: deno
    options:
      allow_network: true
```

A profile is a built-in preset of `commands` and `paths` entries for one
toolchain (`go`, `pnpm`, `rust`, `deno`, `flutter`, `xcode`, `uv`, `gh`, `agent-browser`, and the default-on
`montypython`), merged into the lists described above before the sandbox sees
them. Its entries mean what yours do, except that a profile's allow of a
command name whitelists it (its validators still run) instead of skipping
validation; its toolchain directories are agent-readable and writable only at
the OS sandbox layer. `lite-sandbox config profiles show <name>` prints what a
profile contributes.
See [Toolchain profiles](profiles.md).

## Redundant `cd` rejection

Agents often prefix commands with `cd /abs/path/to/repo && ...` even though
the sandbox already runs in that directory. By default the sandbox rejects the
prefix so the agent drops it:

```
unneeded cd: cwd is already /abs/path/to/repo (drop the leading "cd /abs/path/to/repo")
```

Only a **leading `cd` with a single literal absolute-path argument that
resolves exactly to the working directory** is rejected. A `cd` into a
subdirectory, a relative `cd`, `cd .`, a dynamic target like `cd "$PWD"`, and
a `cd` with flags are all allowed.

To allow the redundant `cd`:

```yaml
reject_redundant_cd: false
```

Or use `lite-sandbox config redundant-cd enable|disable|show`. It can be set
per directory with [scopes](#scopes).

## Background long tasks

An agent that runs a slow command (a full test suite, a build, a dev server)
in the foreground blocks on it, and the bash tool's timeout allows up to 10
minutes. To make the agent background anything slow instead:

```yaml
background_long_tasks: true   # default: false
```

It applies only to agents whose client runs background commands as
[MCP tasks](background-processes.md), which wakes the agent when a background
command finishes: today that is Claude Code, in the sessions where it uses
them. Any other agent would not be woken by the command's exit, so an agent
that ended its turn after backgrounding a command would never come back to
it. Those agents keep the usual timeouts and are unaffected, which keeps the
option safe to turn on in the config every agent shares.

For an agent it applies to, a foreground `bash` call gets at most a
**10-second** timeout:

- A call without `timeout` gets 10 seconds instead of the usual 2 minutes.
- A call with `timeout` over 10000 ms is refused before it runs.
- A command that runs past the limit is stopped, as with any timeout.
- Calls with `run_in_background: true` are not affected.

The refusal and the timeout error both tell the agent to rerun the command
with `run_in_background: true`, and how to follow it without blocking:

1. **Wake up on an interval**: if the agent can schedule a wakeup, use it to
   read the command's output file at an interval that fits the command.
2. **Rely on the command's exit**: the agent is woken when the command
   finishes, so it can carry on with other work or end its turn.
3. **Wait for a condition**: start a second background command that exits
   once the condition of interest holds, e.g.
   `until grep -q 'listening on' <output file>; do sleep 2; done; echo ready`,
   so its exit wakes the agent without waiting for the main command to finish.
   If the condition may never hold, bound the loop and give up with a
   non-zero exit, so the exit code says which happened.

The `bash` tool's description in `tools/list` carries the same guidance while
the option applies, so an agent that lists its tools with the option on knows
the limit before its first call. Turning it on mid-session doesn't notify the
agent; it learns of the limit from the first refusal or timeout instead.
The timeout hint only follows a command the 10-second limit stopped, not one
stopped by a shorter `timeout` the agent chose. `lite-sandbox config`
[config requests](#config-requests-the-agent-runs-lite-sandbox-config-with-your-approval)
are not held to the limit.

Or use `lite-sandbox config background-long-tasks enable|disable|show`. It can
be set per directory with [scopes](#scopes). It applies to the sandbox's
`bash` MCP tool, not to an agent's built-in shell under `--bash-ast-hook-mode`.

## Agent skills

lite-sandbox's Claude Code plugin ships a `sandbox-guide` skill: how to work
within the sandbox's boundaries, what to do when a command is blocked, and
how to ask for a config change. Its `SKILL.md` is only a stub, the skill's
description and an instruction to run this with the sandbox bash tool:

```bash
lite-sandbox skills sandbox-guide
```

That prints the skill's text as the config sets it up for the project, so
the options below take effect the next time the agent loads the skill, with
no reinstall. The MCP server answers the command itself, on the host and
without a prompt, like a
[read-only config request](#config-requests-the-agent-runs-lite-sandbox-config-with-your-approval),
when it is a single `lite-sandbox skills` invocation with literal arguments.
Run it yourself to see what the agent is told. It is left out of
`lite-sandbox --help`, being meant for agents. Claude Code's usage directive
(from the plugin, CLAUDE.md, or `launch`, with or without the skill installed)
has the agent run that command before it asks for a config change, and when a
program fails on a file outside the project that may be one the OS sandbox
hides.

```yaml
skills:
  prefer_no_sandbox: true   # default: false
```

When a program is refused or fails inside the OS sandbox, the skill points
the agent at a ladder of config requests, as guidance: start low, and move up
when the rung below didn't fix the failure (warnings in its output don't
count), skipping rungs that clearly won't help. For a path the command line
names itself, it starts at the read or write grant the error suggests, since
nothing lower can fix that; when the error names no fix, the path is refused
on purpose and the agent tells you instead. A refused flag or subcommand isn't
a ladder case: the agent asks for the change the error names, and when it
names none tells you what was refused, never asking for an allow the error
doesn't name, which would lift the checks on the program's arguments. The
rungs:

1. Depends on `prefer_no_sandbox`. On: allow the program with
   [`--no-sandbox`](#unsandboxed-commands), so it runs on the host, outside the
   OS sandbox, but not for a program the sandbox already allows or a profile
   covers and checks the arguments of (it asks for the profile, or goes to
   rung 2). Off (the default): allow the program confined,
   and when it fails inside the OS sandbox, grant the path to that program alone
   ([`paths allow <path> --commands <cmd>`](#grants-for-one-command-commands)),
   when the path is that program's own, the agent runs it by its bare name,
   and it runs no project or dependency code (not a build tool, package
   manager, test runner, `git`, or a tool such as `terraform` or `kubectl`
   that runs what the project defines); `--no-sandbox` only for a program that
   cannot run confined at all and that the sandbox doesn't already allow.
2. `paths allow <path>`: read, for every command and the agent.
3. `paths allow <path> --internal --write`: the programs commands start may
   read and write it (as much as at rung 4); the agent's own command lines may
   not name it.
4. `paths allow <path> --write`.

Each grant replaces an earlier entry on the same path. For
a write the agent grants the directory the program writes in rather than one
file, since programs create and replace files there. At no rung does it ask
for the home directory or one above it, a shared directory such as
`~/.config` as a whole, agent configuration, shell startup or other autostart
files, system directories, a path you denied, or a path holding credentials
(`~/.ssh`, `~/.aws`, a socket) other than for the one program that uses them,
at rung 1.

Each change is a config request you approve. The options change only what the
agent is told, never what the sandbox enforces.

Or use `lite-sandbox config skills prefer-no-sandbox enable|disable` and
`lite-sandbox config skills show`. It can be set per directory with
[scopes](#scopes).

## Local binary execution

In `allowlist` mode, running a program by path (`./binary`, `../tool`,
`/path/to/script`, or any name containing a `/`, like `web/build.sh`, which
bash runs as a path too) is blocked by default. To allow it:

```yaml
local_binary_execution:
  enabled: true   # Allow ./binary, /path/to/binary (default: false)
```

```bash
lite-sandbox config local-binary-execution enable|disable|show
```

A compiled binary (ELF/Mach-O) then runs directly. A script is run the way
the kernel would run it, as its `#!` interpreter plus the script path, so the
interpreter goes through the same whitelist and argument checks as a direct
call. A bare [`commands`](#commands) allow for a script path also lets it run,
without validating its contents. It matches the script by the path it
resolves to, so `web/build.sh` and `./web/build.sh` are the same entry. A
restricted one (`./gradlew build`) does not lift this gate.

## Scopes

Most settings live in a **scope**: an entry of the top-level `scopes` list
that pairs a `path` with config sections for commands run **at or under** that
path. Everything outside `scopes` is the **global config**, which applies
everywhere. A scope can set any section (`aws`, `docker`, `incus`, `profiles`,
`paths`, `os_sandbox`, and the rest), and `lite-sandbox config` writes to the scope for
the current project unless you pass `--global` (see
[Writing scopes from the CLI](#writing-scopes-from-the-cli)).

```yaml
os_sandbox: true
paths:
  - path: ~/scratch
    write: true
aws:
  force_profile: "default"        # global: everything else uses this

scopes:
  - path: ~/work/trusted          # what `lite-sandbox config ... --dir ~/work/trusted` writes
    merge: true                   # deep-merge into the global config (see below)
    docker:
      allow_privileged: true      # only this flag changes; docker.enabled etc. kept
    paths:                        # merged entry by entry: the global grants still
      - path: ~/work/trusted/out  # apply here, this one is added
        write: true
    commands:
      - command: curl             # restates the global entry for curl, here only
        allow: false
  - path: ~/work/acme             # ~ is expanded
    aws:
      force_profile: "acme-dev"   # broker a different AWS profile here
    paths:                        # no merge: replaces (not extends) the global
      - path: ~/work/acme/artifacts   # paths list here
        write: true
  - path: ~/work/acme/prod
    aws:
      force_profile: "acme-prod"  # more specific path wins under prod/
  - path: ~/scratch
    os_sandbox: false             # any section can be set in a scope
```

The `scopes` key used to be called `overrides` (and `lite-sandbox config
scopes` was `config overrides`). A config that still says `overrides` loads
the same, and the next change `lite-sandbox config` writes saves it as
`scopes`. The old command names still work.

Resolution rules:

- **Most specific wins.** When a directory is under more than one scope
  `path`, the longest matching path applies and the others are ignored
  (scopes don't stack).
- **Merge vs. replace.** With `merge: true`, which is what the CLI writes, a
  scope is **deep-merged** into the global config: only the fields it sets
  change, and the rest are inherited (the `~/work/trusted` example above
  changes only `docker.allow_privileged` and keeps the global
  `docker.enabled`). Without it, a scope **replaces** each section it sets: a
  scope with an `aws:` block defines the *entire* AWS config for its
  directory, dropping global `aws:` fields it doesn't restate. Either way,
  sections the scope doesn't mention are inherited unchanged, and leaf values
  it does set (scalars, flags, and the deprecated one-list-per-kind path and
  command keys) come from the scope.
- **`paths`, `commands`, and `ssh.hosts` merge entry by entry.** Under
  `merge: true` these lists are combined per path, command, or host rather
  than taken whole: the global entries carry over, a scope entry for the
  same path, command, or host **replaces** that entry, and new ones are added.
  Paths and commands are matched the way the sandbox matches them (`~/x` and
  its expanded form are the same path; `uv  run` and `uv run` are the same
  command). A scope can restate an inherited entry (grant less, or deny
  what the global config allowed) but can't remove one; to drop an entry
  everywhere, remove it from the global config. In replace mode the whole
  list comes from the scope, which is how a directory starts from an empty
  list.
- **Paths support `~`** and are resolved to absolute paths, so relative inputs
  match the directory they refer to.
- **Linked git worktrees inherit their repository's scope.** A worktree
  created with `git worktree add` usually lives away from its checkout, often
  in a shared directory like `~/.superconductor/worktrees/<repo>/`, so it
  matches no scope of its own. When nothing matches the working directory,
  resolution retries from the repository's **main worktree**, so the repo's
  scope applies there too:

  ```yaml
  scopes:
    - path: ~/workspace/github.com/acme/haystack   # the checkout
      profiles:
        - go
  ```

  ```console
  $ git worktree list
  /Users/alex/workspace/github.com/acme/haystack                  5c65658 [master]
  /Users/alex/.superconductor/worktrees/haystack/sc-vortex-d091   85bf9a8 [feature]
  ```

  Commands run in `sc-vortex-d091` get the same `go` profile as the
  checkout. A scope matching the worktree itself (or a directory above it)
  still wins; inheritance only applies when nothing matches directly, so a
  worktree can always be configured separately. This shares *settings*, not
  path grants: a `paths` entry naming a directory inside the repo still points
  there, and access to the main worktree from a linked one is the separate
  [`git.allow_worktree_parent`](#git-support) flag.

### Writing scopes from the CLI

Every `lite-sandbox config` setting is written to a scope by default: the one
for the root of the git repository the working directory is in, so a change
made from a subdirectory covers the whole repository — or, in a linked git
worktree (`git worktree add`, or a tool that creates one per task), the
repository's main worktree, whose scope every one of its worktrees inherits.
Outside a git repository it is the scope for the working directory. `--dir
<path>` writes to the scope for another directory instead. Pass `--global` to
change the global config, which applies everywhere (`--global` and `--dir`
cannot be combined):

```bash
lite-sandbox config commands allow npm                    # only in this repo (its git root)
lite-sandbox config commands allow npm --global           # everywhere
lite-sandbox config paths allow ~/work/acme/out --write --dir ~/work/acme
lite-sandbox config mode set denylist --dir ~/work/new    # only under that path
lite-sandbox config profiles enable go --dir ~/work/acme
lite-sandbox config docker disable --dir ~/work/untrusted
lite-sandbox config aws force-profile acme-dev --dir ~/work/acme
```

A scoped edit starts from **what that directory currently resolves to** (the
global config plus anything already in its scope) and records only the
sections the command changed. So an `add` extends the list the directory
already has instead of replacing it, and settings the command didn't touch keep
inheriting from the global config. Setting a directory to the value it
already resolves to stores nothing, and a scope left setting nothing is
removed.

A scope the CLI creates has **`merge: true`**: it is deep-merged into the
global config, and its `paths` and `commands` hold only the entries the
command added or changed, so later edits to the global config still reach the
directory. A deep merge cannot clear a setting (one the scope leaves unset is
inherited from the global config), so when the change does clear one — `aws
disable`, or `aws force-profile` dropping the global `allow_raw_credentials`
— the new scope is written replace-style instead. A scope that already exists
for the directory keeps its `merge` setting; to make one replace-style, set
`merge: false` (or drop the key) by editing the config file — its `paths` and
`commands` then replace the global ones, so restate the global entries
(denials included) it should keep.

A directory resolves through a single scope: its own, or else the nearest
parent's (or, for a linked git worktree, its main worktree's). A scope the CLI
creates merges into the global config, not into the scope the directory was
inheriting, so the settings that parent scope made (a stricter `mode`, a
denial, ...) stop applying to the directory unless the command restated them.
The same goes the other way: a subdirectory with a scope of its own does not
see a change made for the repository root, which is where a change made from
that subdirectory lands unless `--dir` names the subdirectory.

Reads are scoped the same way: `lite-sandbox config show` prints the
configuration in effect at the project root (`--dir <path>` for another
directory), as does any section's `show`/`list` (`config docker show`, `config
commands list`), and `--global` prints the global config.

The commands that aren't settings of one scope (`config path`, `config edit`,
`config os-sandbox check`, `config paths|commands migrate`, `config scopes
list|remove`, `config aws unset`) work on the whole file without `--global`,
and `config path`, `edit`, `migrate`, `os-sandbox check` and `scopes list`
reject `--dir`.

To see or undo what was written to a scope:

```bash
lite-sandbox config scopes list               # every scope and its settings
lite-sandbox config scopes remove <dir>       # drop everything in that directory's scope
lite-sandbox config aws unset <dir>           # drop only its aws section (was `aws remove-override`)
```

On a replace-style scope (`merge` unset or false, written by hand), the CLI
stores each section the command changed whole, since it replaces the global
one.

In both cases, a `remove` of an entry the directory would still inherit is
reported as such rather than as a removal. On a `merge: true` scope, the
global entry is inherited per path. On a replace-style scope, a section
emptied of its last entry isn't recorded at all, so the global list applies
again:

```console
$ lite-sandbox config paths remove /base/data --dir ~/work/acme
/base/data: "read" in the global config still applies to /home/you/work/acme — a scope can restate an entry, not drop it
  remove it everywhere with `lite-sandbox config paths remove /base/data --global`, or state something else here with `lite-sandbox config paths allow|deny /base/data --dir /home/you/work/acme`
```

## SSH

The `ssh` section lists the hosts `ssh` and `sshpass` may connect to (and
`scp` and `rsync`, for the hosts that allow writes), and gives your ssh agent,
through a filter, to them and git's remote commands alone. See
[SSH access](ssh.md).

```yaml
ssh:
  hosts:
    - build-box              # the remote command is held to read-only commands
    - host: deploy-box       # ...and may also run these, with any arguments
      commands: [systemctl restart]
    - host: scratch-vm       # the remote command is not checked, and
      write: true            # scp and rsync may copy to and from it
  agent: true                # default true
  unrestricted_agent: false  # default false
  git_signing: false         # default false
```

## Incus / LXD

The `incus` section lets the `incus` and `lxc` CLIs reach the daemon through a
filtering proxy confined to one project and, by default, to the instances the
sandbox created. See [Incus / LXD access](incus.md).

```yaml
incus:
  enabled: true
  project: default           # default "default"
  tagged_only: true          # default true
  allow_privileged: false    # default false
  allow_nesting: false       # default false
```

## Git Support

Git commands are enabled by default, with separate permission levels:

```yaml
git:
  local_read: true             # git status, log, diff, show, grep, for-each-ref (default: true)
  local_write: true            # git add, commit, branch -d, tag -a, update-ref, gc (default: true)
  remote_read: true            # git fetch, pull, clone (default: true)
  remote_write: false          # git push (default: false)
  allow_worktree_parent: false # if cwd is a linked worktree, also allow read+write to the main worktree (default: false)
```

Remotes reached over ssh authenticate through your ssh agent, which git's
remote commands get once the config has an [`ssh` section](ssh.md#the-agent)
(your private keys are masked from every command).

`git push` is disabled by default since it changes shared state. To allow the
agent to push:

```bash
lite-sandbox config git show
lite-sandbox config git set remote_write true
```

Every git subcommand is classified under one of these levels, and a
subcommand that isn't (including your own aliases, whose expansion would run
unvalidated) is refused:

| Level | Subcommands |
| --- | --- |
| `local_read` | `status`, `log`, `diff`, `show`, `blame`, `annotate`, `grep`, `shortlog`, `describe`, `whatchanged`, `range-diff`, `show-branch`, `cherry`, `last-modified`, `rev-parse`, `rev-list`, `name-rev`, `merge-base`, `merge-tree`, `ls-files`, `ls-tree`, `cat-file`, `diff-files`, `diff-index`, `diff-tree`, `diff-pairs`, `for-each-ref`, `show-ref`, `format-rev`, `count-objects`, `fsck`, `verify-commit`, `verify-tag`, `verify-pack`, `show-index`, `pack-redundant`, `repo`, `var`, `check-attr`, `check-ignore`, `check-mailmap`, `check-ref-format`, `url-parse`, `hash-object`, `symbolic-ref`, `column`, `stripspace`, `patch-id`, `mailinfo`, `mailsplit`, `fmt-merge-msg`, `interpret-trailers`, `get-tar-commit-id`; and, writing the output files they're told to, `format-patch`, `archive`, `fast-export`, `pack-objects`, `unpack-file`, `bugreport`, `diagnose` |
| `local_write` | `add`, `commit`, `checkout`, `switch`, `restore`, `reset`, `merge`, `rebase`, `cherry-pick`, `revert`, `rm`, `mv`, `init`, `bisect`, `clean`, `apply`, `am`, `quiltimport`, `stash`, `worktree`, `notes`, `history`, `replay`, `replace`, `rerere`, `sparse-checkout`, `refs`, `gc`, `maintenance run`, `prune`, `prune-packed`, `repack`, `pack-refs`, `commit-graph`, `multi-pack-index`, `bundle`, `update-index`, `update-ref`, `update-server-info`, `checkout-index`, `read-tree`, `write-tree`, `commit-tree`, `mktag`, `mktree`, `merge-file`, `index-pack`, `unpack-objects`, `fast-import` |
| `remote_read` | `fetch`, `pull`, `clone`, `ls-remote`, `backfill`, `request-pull`, `fetch-pack`, `remote` (listing and `show`), `submodule status`/`summary` |
| `remote_write` | `push`, `send-pack` |
| always allowed | `help`, `version` |

Some subcommands mix levels, and are checked by what the invocation does:

- `branch`, `tag`, and `config` are reads; their mutating flags (`branch -d`,
  `tag -a`, setting a `config` value, ...) need `local_write`. So do
  `hash-object -w`, `fsck --lost-found`, `interpret-trailers --in-place`, and
  `symbolic-ref` with a target or `-d`.
- The listing actions of write subcommands need only `local_read`: `stash
  list`/`show`, `worktree list`, `notes` (`list`, `show`), `refs`
  `list`/`exists`/`verify`, `rerere status`/`diff`/`remaining`,
  `sparse-checkout list`/`check-rules`, `commit-graph verify`,
  `multi-pack-index verify`, `bundle create`/`verify`/`list-heads`, and
  `maintenance is-needed`. `reflog` is the other way round: a read, except
  `reflog expire`/`delete`/`drop`/`write`.
- `remote add`/`remove`/`rename`/`set-url`/... and every `submodule` action but
  the ones above are `local_write`.
- `archive --remote` and `maintenance run --task=prefetch` also need
  `remote_read`.
- The global `-c` and `--config-env` options (`git -c core.pager=cat log`)
  need `local_write`: a config value can name a program for git to run, and
  setting one is a local write, as with `git config`.

A few subcommands and flags are always blocked, whatever the levels, because
they run a command given on the command line, start something outside the
repository, or handle credentials:

- `hook`, `filter-branch`, `difftool`, `mergetool`, `merge-index`,
  `for-each-repo`, `submodule foreach`;
- `credential`, `credential-cache`, `credential-store`, `send-email`,
  `imap-send`;
- servers and transport internals (`daemon`, `http-backend`, `instaweb`,
  `upload-pack`, `receive-pack`, `upload-archive`, `shell`, `http-fetch`,
  `http-push`, ...), GUIs (`gui`, `gitk`, `citool`), `scalar`,
  `maintenance start`/`stop`/`register`/`unregister` (which install a cron,
  systemd, or launchd schedule or edit the global config), and the bridges
  to other version control systems (`svn`, `p4`, `cvsimport`, ...);
- `grep -O`/`--open-files-in-pager` (runs a pager command on the matching
  files), `archive --exec`, `--upload-pack` of `fetch`/`pull`/`clone`/`ls-remote`/`fetch-pack`,
  `--receive-pack` of `push`/`send-pack`, `help --web`, `hash-object --stdin-paths` and `fast-import
  --allow-unsafe-features` (which read or write files named on stdin or in the
  import stream, out of reach of the path checks).

Setting a config value can't plant a program, whatever the levels. git writes
`.git/config` itself, past the sandbox's block on `.git`, and the git you run
later outside the sandbox reads it: a hook path or filter driver set from inside
would run on the host, with or without the OS sandbox (the program it names can
live in the working directory or `/tmp`). So `git config` and `git clone
-c`/`--config` refuse to set the keys that name a program for git to run, a
file to include, or a place to write: `core.hooksPath`, `core.fsmonitor`,
`core.pager`, `core.editor`, `core.sshCommand`, `core.askPass`, `core.gitProxy`,
`core.alternateRefsCommand`, `core.worktree`, `diff.external`,
`diff.<driver>.textconv`/`command`, `merge.<driver>.driver`,
`remote.<name>.uploadpack`/`receivepack`/`vcs`, `submodule.<name>.update`,
`tar.<format>.command`, `sequence.editor`, `interactive.diffFilter`,
`web.browser`, `help.browser`, `init.templateDir`,
`uploadpack.packObjectsHook`, `http.cookieFile`/`saveCookies`, and every key of
`alias`, `include`, `includeIf`, `filter`, `credential`, `pager`, `hook`,
`gpg`, `sendemail`, `imap`, `difftool`, `mergetool`, `guitool`, `browser`,
`man`, `instaweb`, `trace2`, and `protocol` (`git config rename-section` to or
from those sections too). Reading and unsetting them is allowed. `git config
edit` (`-e`) is refused, since the editor's changes can't be checked. For the
same reason `init`/`clone --template` and `GIT_TEMPLATE_DIR`, which copy a
template's hooks into `.git` (also when `git init` re-runs in an existing
repository), are refused, as are a global `-C` or `--work-tree` inside a `.git`
directory and `GIT_WORK_TREE`, with which a checkout writes hooks there. The
global `-c` is not limited this way: it sets a value for that one command,
which runs in the sandbox.

Long flags are matched by the abbreviations git accepts, so `git branch --del`
counts as `--delete`, and short flags inside a bundle, so `git branch -qd`
counts as `-d`.

Git's repository paths are checked at runtime like any other path, including
after variable expansion (e.g. `git -C $REPO_DIR status` validates the
expanded path).
