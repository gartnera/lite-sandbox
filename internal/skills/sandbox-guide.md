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
allow it, as a `lite-sandbox config ...` command. Rejections come in four
kinds:

- **A program refused**: `command "X" is not allowed`: `X` isn't on the
  allowlist. A toolchain profile (`lite-sandbox config profiles ...`) or a
  `commands` entry may cover it.
- **A flag or subcommand refused** for an allowed program (a `git push`, say):
  the error names the setting that governs it, such as `(remote_write is
  disabled)` for `lite-sandbox config git set remote_write true`, or an allow
  naming just that subcommand. Ask for the change the error names, as it names
  it. An error that names none refuses on purpose (the operation could run
  code outside the sandbox, or reach credentials): tell the user what was
  refused. Never ask for an allow the error doesn't name, of the program
  (`commands allow X`, with or without `--no-sandbox`) or of a subcommand:
  that lifts the checks the sandbox makes on its arguments. The ladder below
  is not for this kind, nor for a command the deny list refuses (`is denied by
  the command deny list entry`): tell the user.
- **A path the command names**: `path "P" resolves to "R" which is outside
  allowed directories` (`redirect path ...` for a redirect), or, from a file
  tool, `outside the sandbox's readable paths` / `writable paths`. This is
  checked before anything runs. When the error names no `paths allow`, the
  sandbox refuses that path on purpose (your home directory, credentials,
  agent configuration): tell the user instead of asking for it.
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
needs. A grant replaces any earlier entry on the same path, so a higher rung
has to give what the lower one gave that is still needed. It would replace a
denial too: don't ask for a path the user denied (`paths deny`).
{{if .PreferNoSandbox}}
1. **Run the program on the host**:
   `lite-sandbox config commands allow X --no-sandbox`. The user
   prefers commands to run on the host, outside the OS sandbox, over confining
   them. When the error for a refused program suggests a `commands allow`, add
   `--no-sandbox` to it; when it suggests a profile, ask for the profile, which
   keeps its tools' checks. For a program the sandbox already allows, or one a
   profile covers, a `--no-sandbox` allow also lifts the checks it makes on the
   program's arguments, so ask for it only for a program you know has none (a
   tool of the project's, say, not `git`, `gh`, `go`, `find` or a shell);
   otherwise go to rung 2.
{{- else}}
1. **Allow the program, with paths granted to it alone**: for a refused
   program, the confined allow the error suggests
   (`lite-sandbox config commands allow X`, or a profile). When `X` then fails
   inside the OS sandbox on `P`,
   `lite-sandbox config paths allow P --commands X` (with `--write` only if `X`
   writes `P`): `X` runs in an OS sandbox worker of its own that can reach `P`,
   and `P` is hidden from every other command. Ask for it only when all of these
   hold, and otherwise go to rung 2:
   - `P` is what only `X` needs, such as its own config or cache under `$HOME`,
     not a path other commands use too (they would lose it);
   - your command runs `X` by its bare name (`X ...`, not `./X`, `/usr/bin/X`,
     or through `timeout`, `xargs` or `env`);
   - `X` doesn't run project or dependency code, which would get `P` too: not
     a build tool, package manager or test runner (`make`, `npm`, `cargo`,
     `go`, `pip`, `uv`), not `git`, which runs the project's hooks, not a tool
     that runs code or plugins the project defines (`terraform`, `pulumi`,
     `kubectl`, `helm`), and not a project script. When what fails is a program one of those starts, go to
     rung 2.

   The scoped `X` runs with lite-sandbox's own environment rather than
   variables you set, and is refused if its binary is somewhere sandboxed
   commands can write; then go to rung 2 too. Ask for `--no-sandbox` only when
   the command cannot work inside the OS sandbox at all, and not for a program
   the sandbox already allows: that would lift the checks it makes on its
   arguments.
{{- end}}
2. **Read**: `lite-sandbox config paths allow P`. Every command, and you, may
   read `P`.
3. **Internal write**: `lite-sandbox config paths allow P --internal --write`.
   The programs commands start may read and write `P`, but you can't: a path
   your command line names there is refused. Those programs get as much as at
   rung 4; this keeps only your own command lines off `P`.
4. **Write**: `lite-sandbox config paths allow P --write`. Every command, and
   you, may read and write `P`.

Where to start:

- **A program refused** or **a failure inside the OS sandbox**: rung 1. If the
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

At any rung, and whatever an error suggests, never ask for your home directory
or a directory above it; a directory many programs share (`~/.config`,
`~/.cache`, `~/.local`) as a whole (name the program's own directory under it);
an agent's configuration (`~/.claude`, `~/.claude.json`, `~/.codex`, ...);
shell startup files and other files that run code at login or startup
(`~/.bashrc`, `~/.profile`, `~/.config/git`, `~/.config/systemd`, autostart or
LaunchAgents entries); or system directories (`/etc`, `/usr`, `/run`). Ask for
a path that holds credentials or keys (`~/.ssh`, `~/.aws`, `~/.gnupg`,
`~/.kube`, `~/.netrc`, an agent or daemon socket) only for the program that
uses them, at rung 1, and only because the task needs that program; never as a
plain grant to every command because some program's output mentions it.
Otherwise tell the user what needs it.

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
