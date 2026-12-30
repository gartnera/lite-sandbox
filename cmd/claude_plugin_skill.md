---
name: blocked-command
description: What to do when lite-sandbox blocks or rejects a shell command (a "not allowed", "outside the sandbox's readable/writable paths", "did not pass sandbox validation" or "Blocked by lite-sandbox" error), or when the user asks to allow a command, path, toolchain or host in the sandbox, or to see the sandbox config.
---

# Working with lite-sandbox when a command is blocked

Every shell command runs through the `mcp__plugin_lite-sandbox_sandbox__bash`
tool. lite-sandbox parses each command and checks the programs, flags and paths
in it against its config before anything runs, and may also run it inside an OS
sandbox. A rejection is the sandbox working as intended, not a bug to route
around.

## Read the error first

The error names what was refused and, usually, the config change that would
allow it, as a `lite-sandbox config ...` command. Typical reasons:

- `command "X" is not allowed`: the program isn't on the allowlist. A toolchain
  profile (`lite-sandbox config profiles ...`) or a `commands` entry may cover it.
- `outside the sandbox's readable paths` / `writable paths`: the path needs a
  grant (`lite-sandbox config paths allow <path> [--write]`).
- a flag or subcommand refused for a known program (for example a `git` or `gh`
  operation): the error says which setting governs it.

## Never work around a rejection

Do not retry the same thing in another form to get past the check: no other
interpreter, no `eval` or `sh -c` of the same command, no copying a binary or
script somewhere else, no writing a file elsewhere to dodge a path rule, and no
other tool (Write, Edit, an MCP server) to do what the shell was refused. If
the task can be done in a way the sandbox already allows, do that. Otherwise
ask for the change.

## Ask for a config change

When the error names a `lite-sandbox config ...` fix and the change is needed
for the task, run exactly that command with the sandbox bash tool, **as a
command of its own** (no `&&`, pipes, redirections, variables or globs, and not
in the background). The user gets a permission prompt showing the command and
where it applies, and the change runs only if they approve it. Then retry the
original command.

An approved change is temporary: it lasts until this agent session ends, and
the config file is not changed. If the change should last beyond the session,
ask the user, and if they agree run the same command again with `--save` as
its last argument (e.g. `lite-sandbox config commands allow make --save`).
That runs without another prompt, but only for a change approved in this
session: a `--save` for anything else is refused, so always make the request
without `--save` first.

- Prefer the narrowest change: a project-scoped change (the default) over
  `--global`, a specific path over a parent directory, read over `--write`.
- `--dir` is refused in a config request, and so are commands that work on the
  config file as a whole (`config edit`, `config path`, `config overrides ...`).
  Ask the user to run those themselves.
- If the user declines, don't ask again for the same change; explain what is
  blocked and offer alternatives.

## Inspect the config

Commands that only read run without a prompt, for example:

- `lite-sandbox config show` (what this project resolves to; `--global` for the
  base config)
- `lite-sandbox config paths list`, `lite-sandbox config mode show`
- `lite-sandbox config --help`, `lite-sandbox config paths allow --help`

Use `--help` to find the right subcommand before asking for a change rather
than guessing at flags.
