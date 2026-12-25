# Mocked-server e2e

Drives the real Crush, Codex, Claude Code, opencode (v1 and v2), Grok Build, pi, and Antigravity CLI binaries through `lite-sandbox install <agent>` (and `lite-sandbox launch <agent>`, except Grok and Antigravity) and a non-interactive run, with an in-process mock standing in for the model. Run it with `LITE_SANDBOX_E2E=1 go test ./e2e/mockedserver/ -v`.

- `mockmodel/` serves the four wire protocols the agents speak (Gemini API, OpenAI chat completions, OpenAI Responses, Anthropic Messages), including Responses custom tools such as Codex's freeform `apply_patch`, and normalizes every request into a protocol-agnostic `Turn`, so the tests never see the protocol.
- The mock is scripted: it asks the agent to run a blocked command (`curl`), then an allowed one, and answers with the last tool result; the tests assert on the tools offered, the sandbox's rejection and output, and that the installer's directive reached the model.
- `TestMain` provisions the pinned agents (`versions.go`) as native release binaries into `.bin/agents/<agent>/<version>`, plus a fresh `lite-sandbox` build; nothing but Go is needed, and no API key. GitHub downloads use the authenticated API when `GITHUB_TOKEN` (or `GH_TOKEN`) is set, avoiding per-IP rate limits.
- Each test isolates its agent in temp directories via `CRUSH_GLOBAL_CONFIG`, `CODEX_HOME`, `CLAUDE_CONFIG_DIR`, `GROK_HOME`, `PI_CODING_AGENT_DIR`, the XDG variables (opencode), or `HOME` (Antigravity), and runs offline (`HTTPS_PROXY` points at a closed port).
- Every test and subtest calls `t.Parallel()`; that isolation is what makes it safe. New tests must too, so they can't use `t.Setenv`: put what they need in the subprocess environment.
- Install modes are covered per agent (default, `--with-tool-hook`, `--bash-ast-hook-mode` where the agent supports them). The sibling `e2e/claude` suite is the real-model counterpart.
