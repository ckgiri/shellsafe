# Changelog

## 0.0.1

First test version: check shell commands before an AI agent runs them.

- `check(command)`, `isSafe(command)` and `createGuard(options)`, with allow / ask / block verdicts and plain-English reasons.
- A shell parser that handles quotes, escapes, chains, pipes, subshells, `$(…)`, backticks, process substitution, `sh -c`, `eval`, `xargs`, `sudo`, `env` and variables.
- Rules for deletes, downloaded scripts, secrets, data leaks, git history, infrastructure, databases, publishing, disks and system commands.
- Allow and block policies, and a strict mode.
- `npx shellsafe "<command>"` CLI and a Claude Code PreToolUse hook.
