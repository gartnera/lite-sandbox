# Working within lite-sandbox

Every shell command runs through lite-sandbox's sandboxed bash tool, the one
that printed this guide. lite-sandbox parses each command and checks the
programs, flags and paths in it against its config before anything runs, and
may also run it inside an OS sandbox. A rejection is the sandbox working as
intended, not a bug to route around.

## The sandbox's boundaries

- **Commands**: a program runs only if it is on the sandbox's allowlist (the
  built-in whitelist, the enabled toolchain profiles, and the config's
  `commands` entries), and its flags and subcommands pass the checks the
  sandbox holds it to.
- **Paths**: commands read and write inside the project (the working
  directory) and the paths the config grants; everything else is outside the
  sandbox's readable or writable paths.
- **The OS sandbox**, when it is on, confines the programs commands start to
  the same paths, so a program can fail inside it (permission denied, a
  read-only file system, a missing file) even though the command passed the
  checks.

Keep work inside these boundaries where you can: write scratch files under the
project (or a scratch directory you were given) rather than elsewhere, and
prefer a command the sandbox already allows over one it doesn't.

## Read the error first

The error names what was refused and, usually, the config change that would
allow it, as a `lite-sandbox config ...` command. Rejections come in three
kinds:

- **A command refused**: `command "X" is not allowed`, or a flag or subcommand
  refused for a known program (for example a `git` or `gh` operation), with the
  setting that governs it. A toolchain profile (`lite-sandbox config profiles
  ...`) or a `commands` entry may cover it.
- **A path the command names**: `path "P" resolves to "R" which is outside
  allowed directories` (`redirect path ...` for a redirect), or, from a file
  tool, `outside the sandbox's readable paths` / `writable paths`. This is
  checked on the command line itself, before anything runs.
- **A failure inside the OS sandbox**: the command passed the checks, but a
  program it started fails on a path outside the project with permission
  denied, a read-only file system, or a missing file or socket.

## Never work around a rejection

Do not retry the same thing in another form to get past the check: no other
interpreter, no `eval` or `sh -c` of the same command, no copying a binary or
script somewhere else, no writing a file elsewhere to dodge a path rule, and no
other tool (Write, Edit, an MCP server) to do what the shell was refused. If
the task can be done in a way the sandbox already allows, do that. Otherwise
ask for the change.

## Ask for a config change

Run each change with the sandbox bash tool, **as a command of its own** (no
`&&`, pipes, redirections, variables or globs, and not in the background). The
user gets a permission prompt showing the command and where it applies, and
the change runs only if they approve it. Then retry the original command.

### Prefer the lowest rung of the access ladder

As a rule of thumb, start with the lowest rung likely to fix the refusal, and
move up when it didn't: the original command, retried, still fails on the same
access. A command that succeeds but prints warnings has worked, so that is no
reason to move up. Use your judgement: skip rungs that clearly won't help (a
read grant for a program that has to write its cache, say).

Below, `X` is the program your command runs by name, and `P` the path it
needs. When what fails is a program `X` starts (a tool a `make` target runs,
say), `X` is still the one you ran (`make`): a grant to it reaches the programs
it starts.
{{if .PreferNoSandbox}}
1. **Run the command on the host**:
   `lite-sandbox config commands allow X --no-sandbox`. The user
   prefers commands to run on the host, outside the OS sandbox, over confining
   them. When the error suggests a `commands allow`, add `--no-sandbox` to it.
{{- else}}
1. **Allow the command, with paths granted to it alone**: when `X` itself was
   refused, the confined allow the error suggests
   (`lite-sandbox config commands allow X`, or a profile). When `X` fails
   inside the OS sandbox on `P`, `lite-sandbox config paths allow P --commands X`
   (with `--write` only if `X` writes `P`): `X` then runs in an OS sandbox
   worker of its own that can reach `P`, as can the programs `X` starts, while
   every other command still can't. This only works when the command invokes
   `X` by its bare name (`X ...`, not `./X`, `/usr/bin/X`, or through
   `timeout`, `xargs` or `env`); otherwise go to rung 2. Ask for `--no-sandbox`
   only when the command cannot work inside the OS sandbox at all.
{{- end}}
2. **Read**: `lite-sandbox config paths allow P`. Every command, and you, may
   read `P`.
3. **Internal write**: `lite-sandbox config paths allow P --internal --write`.
   Programs that commands start may write `P`; you may still only read it.
4. **Write**: `lite-sandbox config paths allow P --write`.

Where to start:

- **A command refused** or **a failure inside the OS sandbox**: rung 1. If the
  command still fails on a path, continue with rung 2 for that path.
- **A path the command names**: rung 2 if the command reads `P`, rung 4 if it
  writes `P`; the error's suggestion is already that rung (`paths allow P`, or
  `paths allow P --write`). Rung 1 can't fix it, since the path check holds
  whatever allows the command, and neither can rung 3, since an internal grant
  reaches only the programs a command starts.

Within a rung, keep the change narrow: project scope (the default) over
`--global`, and a specific path over a parent directory. For a write, though,
grant the directory the program writes in: programs create and replace files
there, which a grant on one file (especially one that doesn't exist yet)
doesn't cover.

- `--dir` is refused in a config request, and so are commands that work on the
  config file as a whole (`config edit`, `config path`, `config overrides ...`).
  Ask the user to run those themselves.
- If the user declines a change, don't ask for it again or for a higher rung;
  explain what is blocked and offer alternatives.

## Inspect the config

Commands that only read run without a prompt, for example:

- `lite-sandbox config show` (what this project resolves to; `--global` for the
  base config)
- `lite-sandbox config paths list`, `lite-sandbox config mode show`
- `lite-sandbox config --help`, `lite-sandbox config paths allow --help`

Use `--help` to find the right subcommand before asking for a change rather
than guessing at flags.
