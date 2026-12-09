#!/usr/bin/env bash
# Capture sanitized portable settings from this machine back into this repo.
# Only allowlisted portable keys are exported; API keys, env blocks, local
# project trust lists, hook hashes, and /tmp one-offs are never exported.
#
# Usage:
#   ./export.sh [--target agy,claude,codex|all] [--home <dir>]
set -euo pipefail

usage() {
  cat <<'USAGE'
Usage: export.sh [options]
  -t, --target <list>    Comma-separated targets: agy, claude, codex, or all (default: all)
  --home <dir>           Override $HOME
  -h, --help             Show this help
USAGE
}

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
TARGET_HOME="$HOME"
TARGETS="all"

while [ $# -gt 0 ]; do
  case "$1" in
    -t | --target)
      [ $# -ge 2 ] || { usage >&2; exit 2; }
      TARGETS="$2"; shift 2 ;;
    --target=*) TARGETS="${1#--target=}"; shift ;;
    --home)
      [ $# -ge 2 ] || { usage >&2; exit 2; }
      TARGET_HOME="$2"; shift 2 ;;
    --home=*) TARGET_HOME="${1#--home=}"; shift ;;
    -h | --help) usage; exit 0 ;;
    *) echo "ERROR: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

PY_CMD="python3"
command -v python3 >/dev/null 2>&1 || PY_CMD="python"

want_target() {
  local name="$1"
  [ "$TARGETS" = "all" ] && return 0
  case ",$TARGETS," in
    *",$name,"*) return 0 ;;
    *) return 1 ;;
  esac
}

if want_target agy; then
  if [ -f "$TARGET_HOME/.gemini/antigravity-cli/settings.json" ]; then
    "$PY_CMD" - "$TARGET_HOME/.gemini/antigravity-cli/settings.json" "$ROOT/agy/settings.json" <<'PY'
import json, sys
src_path, dst_path = sys.argv[1:3]
with open(src_path, encoding="utf-8") as f:
    src = json.load(f)
keep = ["allowNonWorkspaceAccess", "toolPermission", "artifactReviewPolicy", "permissions"]
out = {k: src[k] for k in keep if k in src}
with open(dst_path, "w", encoding="utf-8") as f:
    json.dump(out, f, indent=2, ensure_ascii=False)
    f.write("\n")
print(f"EXPORTED {dst_path}")
PY
  else
    echo "SKIPPED  $TARGET_HOME/.gemini/antigravity-cli/settings.json (missing)"
  fi
fi

if want_target claude; then
  if [ -f "$TARGET_HOME/.claude/settings.json" ]; then
    "$PY_CMD" - "$TARGET_HOME/.claude/settings.json" "$ROOT/claude/settings.portable.json" <<'PY'
import json, re, sys
src_path, dst_path = sys.argv[1:3]
with open(src_path, encoding="utf-8") as f:
    src = json.load(f)

keep_scalars = [
    "includeCoAuthoredBy",
    "enableAllProjectMcpServers",
    "disableClaudeAiConnectors",
    "disableBundledSkills",
    "outputStyle",
    "language",
    "alwaysThinkingEnabled",
    "autoCompactEnabled",
    "skipAutoPermissionPrompt",
    "skipDangerousModePermissionPrompt",
]
out = {k: src[k] for k in keep_scalars if k in src}
secret_or_local = re.compile(r"(/tmp/|/private/tmp/|/Users/|ctx7sk-|sk-|ghp_|password|secret|token|api[_-]?key)", re.I)

if isinstance(src.get("permissions"), dict):
    p = {}
    if "defaultMode" in src["permissions"]:
        p["defaultMode"] = src["permissions"]["defaultMode"]
    for bucket in ("allow", "deny", "ask"):
        items = src["permissions"].get(bucket)
        if isinstance(items, list):
            p[bucket] = [x for x in items if isinstance(x, str) and not secret_or_local.search(x)]
    out["permissions"] = p

with open(dst_path, "w", encoding="utf-8") as f:
    json.dump(out, f, indent=2, ensure_ascii=False)
    f.write("\n")
print(f"EXPORTED {dst_path}")
PY
  else
    echo "SKIPPED  $TARGET_HOME/.claude/settings.json (missing)"
  fi
fi

if want_target codex; then
  if [ -f "$TARGET_HOME/.codex/config.toml" ]; then
    "$PY_CMD" - "$TARGET_HOME/.codex/config.toml" "$ROOT/codex/config.portable.toml" <<'PY'
import re, sys
src_path, dst_path = sys.argv[1:3]

TOP_KEYS = [
    "model",
    "personality",
    "sandbox_mode",
    "approval_policy",
    "approvals_reviewer",
    "model_reasoning_effort",
    "plan_mode_reasoning_effort",
    "service_tier",
    "model_context_window",
    "model_auto_compact_token_limit",
]
SWW_KEYS = ["network_access"]

SECTION_RE = re.compile(r"^\s*\[([^\]]+)\]\s*(?:#.*)?$")
KV_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*=\s*(.+?)\s*$")

top_found = {}
sww_found = {}
cur = None
with open(src_path, encoding="utf-8") as f:
    for raw in f:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        sm = SECTION_RE.match(line)
        if sm:
            cur = sm.group(1).strip()
            continue
        km = KV_RE.match(line)
        if not km:
            continue
        k, v = km.group(1), km.group(2)
        if cur is None and k in TOP_KEYS:
            top_found[k] = v
        elif cur == "sandbox_workspace_write" and k in SWW_KEYS:
            sww_found[k] = v

lines = [
    "# Portable Codex CLI defaults (merged into ~/.codex/config.toml without touching",
    "# machine-local [projects.*], [mcp_servers.*], [hooks.state.*], or [desktop] tables).",
    "",
]
for k in TOP_KEYS:
    if k in top_found:
        lines.append(f"{k} = {top_found[k]}")
if sww_found:
    lines.append("")
    lines.append("[sandbox_workspace_write]")
    for k in SWW_KEYS:
        if k in sww_found:
            lines.append(f"{k} = {sww_found[k]}")

with open(dst_path, "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")
print(f"EXPORTED {dst_path}")
PY
  else
    echo "SKIPPED  $TARGET_HOME/.codex/config.toml (missing)"
  fi
  if [ -f "$TARGET_HOME/.codex/rules/50-guardrails.rules" ]; then
    cp "$TARGET_HOME/.codex/rules/50-guardrails.rules" "$ROOT/codex/50-guardrails.rules"
    echo "EXPORTED $ROOT/codex/50-guardrails.rules"
  fi
fi

# Secret gate: refuse to leave credential-like patterns in tracked config directories.
if grep -RInE '(ctx7sk-|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{30,}|Bearer [A-Za-z0-9._-]{20,})' \
  "$ROOT/agy" "$ROOT/claude" "$ROOT/codex" "$ROOT/guards" "$ROOT/policy.json" 2>/dev/null; then
  echo "ERROR: credential-like text detected in exported files — aborting!" >&2
  exit 1
fi
echo "Export clean (secret scan passed). Review with: git diff"
