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
project or `$TMPDIR` rather than elsewhere, and prefer a command the sandbox
already allows over one it doesn't.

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

- Prefer the narrowest change: a project-scoped change (the default) over
  `--global`, a specific path over a parent directory, read over `--write`.
{{- if .PreferNoSandbox}}
- The user prefers commands to run on the host, outside the OS sandbox, over
  confining them. When a command needs allowing, ask for
  `lite-sandbox config commands allow <command> --no-sandbox`, adding
  `--no-sandbox` to an allow the error suggests. When an allowed command fails
  because the OS sandbox confines it (permission denied, a read-only file
  system, a file or socket it cannot see), ask to allow it with `--no-sandbox`
  rather than granting paths one at a time.
{{- else}}
- Ask for `--no-sandbox` on a commands allow only when the command cannot work
  inside the OS sandbox: it runs the command on the host with nothing
  confining it. An allow without it still runs confined.
{{- end}}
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
