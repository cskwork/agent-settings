# agent-settings

Portable settings, permissions, and deterministic shell guardrails for **Antigravity CLI (`agy`)**, **Claude Code**, and **Codex CLI** in one repo.

- **Non-destructive sync:** merges only portable keys, preserves local `env`, plugins, MCP API keys, `[projects.*]`, `[hooks.state.*]`, and non-guard hooks (`rtk`, `paseo`, `impeccable`, `alc`, `orca-status`, `workmux-status`, `nodeterm-status`).
- **Timestamped backups:** every modified file is backed up as `<file>.bak-YYYYMMDD-HHMMSS`. Re-running `./install.sh` when up to date is a no-op (`SAME`).
- **Secret-safe export:** `./export.sh` only captures allowlisted portable keys and runs a secret scan before finishing.

## Quick start (on this machine or a new machine)

```bash
./install.sh --dry-run                 # preview changes across agy, claude, codex
./install.sh                           # apply all three targets
./install.sh --target agy              # apply Antigravity CLI only
./install.sh --target claude,codex     # apply Claude Code + Codex only
./verify.sh                            # validate JSON, Codex rules, and guard tests
```

> **Codex note:** After adding new entries to `~/.codex/hooks.json`, launch `codex` and run `/hooks` once to trust the new `PreToolUse` hooks.

## Cross-harness permission parity

| Policy | Antigravity CLI (`agy`) | Claude Code | Codex CLI |
|---|---|---|---|
| **Base autonomy** | `allowNonWorkspaceAccess: true`, `toolPermission: "always-proceed"`, `artifactReviewPolicy: "always-proceed"` | `permissions.defaultMode: "auto"`, `skipAutoPermissionPrompt: true` | `sandbox_mode = "workspace-write"`, `[sandbox_workspace_write] network_access = true`, `approval_policy = "on-request"`, `approvals_reviewer = "auto_review"` |
| **Allow reads, writes, web, MCP** | `read_file(*)`, `write_file(*)`, `read_url(*)`, `execute_url(*)`, `mcp(*)` | `Read`, `Edit`, `Write`, `Glob`, `Grep`, `Notebook`, `Skill`, `WebFetch`, `WebSearch` + read-only Bash allowlist | Workspace writes + network in sandbox; existing `~/.codex/rules/default.rules` kept |
| **Deny writes to `~/.ssh` & agent configs/hooks** | `permissions.deny` `write_file(...)` + `agy-destructive-guard.mjs` shell write guard | `permissions.deny` `Edit(...)` (Claude Code applies it to every file-writing tool) + `path-guard.py` shell write guard | OS Seatbelt (`workspace-write`) + `path-guard.py` shell write guard |
| **`rm` / `rmdir` / `unlink`** | `agy-destructive-guard.mjs`: allow named temp subpaths (`/tmp`, `/private/tmp`, `$TMPDIR`), **deny** outside temp; `settings.json` `ask` fallback on `command(rm -rf)` | `rm-guard.py`: allow named temp subpaths, **deny** outside temp | `rm-guard.py` (**deny** outside temp) + `50-guardrails.rules` (`prompt` on `rm -rf`/`-fr`/`-r`) |
| **`git push --force` / `-f` / `+main`** | `agy-destructive-guard.mjs`: **deny** unleased force push (allows `--force-with-lease`); `settings.json` `ask` fallback | `git-guard.py`: **deny** unleased force push (allows `--force-with-lease`) | `50-guardrails.rules` (`forbidden`) + `git-guard.py` (**deny** reordered flags & `+main`) |
| **`git reset --hard`, `clean -f`, `checkout .`, `restore .`, `branch -D`** | `agy-destructive-guard.mjs` (`force_ask`) + `settings.json` `ask` | `git-guard.py` (`ask`) + `permissions.ask` | `50-guardrails.rules` (`prompt`) + `git-guard.py` (`ask`) |
| **Code commit without a `pre-commit-gate` receipt** | not checked | `git-guard.py` (**deny**): runs `~/.agents/skills/pre-commit-gate/hooks/pre-commit` (or `$PRE_COMMIT_GATE_HOOK`) for the target repo. The commit must run as its own command; a path-limited commit is denied, and `-a`/`-i` only with a clean work tree. Docs-only changes pass. It asks when the repo folder is unclear. Opt out per repo with `git config pre-commit-gate.enforce false` | not checked: the Codex copy skips the commit gate |
| **`sudo`, `chmod 777`, `chown`, `dd`, `mkfs`, `fdisk`, `shutdown`, `reboot`** | `agy-destructive-guard.mjs`: **deny**; `settings.json` `ask` fallback on `command(sudo)` | `permissions.deny` + `path-guard.py`: **deny** | `50-guardrails.rules` (`forbidden`) + `path-guard.py`: **deny** |

## Updating from a configured machine

```bash
./export.sh            # capture sanitized portable settings back into the repo
./verify.sh            # confirm everything passes + zero secrets
git diff               # review before committing
```

## Publish to GitHub and enable GitHub Pages

```bash
gh repo create agent-settings --public --source=. --push
```

To enable GitHub Pages, open **Settings -> Pages** and choose either **GitHub Actions** (uses `.github/workflows/pages.yml`) or **Deploy from a branch -> `main` / `/docs`**.

On any new machine:

```bash
git clone https://github.com/cskwork/agent-settings.git ~/agent-settings
~/agent-settings/install.sh --dry-run
~/agent-settings/install.sh
```
