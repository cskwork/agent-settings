#!/usr/bin/env bash
# Apply portable settings, permissions, and deterministic shell guards across
# Antigravity CLI (agy), Claude Code, and Codex CLI.
#
# Usage:
#   ./install.sh [--dry-run|-n] [--target agy,claude,codex|all] [--home <dir>]
set -euo pipefail

usage() {
  cat <<'USAGE'
Usage: install.sh [options]
  -n, --dry-run          Print planned changes without modifying any files
  -t, --target <list>    Comma-separated targets: agy, claude, codex, or all (default: all)
  --home <dir>           Override $HOME (useful for sandboxed testing)
  -h, --help             Show this help
USAGE
}

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
TARGET_HOME="$HOME"
TARGETS="all"
DRY=0
STAMP="$(date +%Y%m%d-%H%M%S)"

while [ $# -gt 0 ]; do
  case "$1" in
    -n | --dry-run) DRY=1; shift ;;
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
if ! command -v python3 >/dev/null 2>&1; then
  if command -v python >/dev/null 2>&1; then
    PY_CMD="python"
  else
    echo "ERROR: python3 is required" >&2
    exit 1
  fi
fi

want_target() {
  local name="$1"
  [ "$TARGETS" = "all" ] && return 0
  case ",$TARGETS," in
    *",$name,"*) return 0 ;;
    *) return 1 ;;
  esac
}

validate_targets() {
  [ "$TARGETS" = "all" ] && return 0
  local old_ifs="$IFS" t
  IFS=','
  for t in $TARGETS; do
    case "$t" in
      agy | claude | codex | all) ;;
      *) IFS="$old_ifs"; echo "ERROR: unknown target '$t' (valid: agy, claude, codex, all)" >&2; exit 2 ;;
    esac
  done
  IFS="$old_ifs"
}
validate_targets

install_file() {
  # install_file <src> <dst> <chmod_mode>
  local src="$1" dst="$2" mode="${3:-644}"
  if [ -f "$dst" ] && cmp -s "$src" "$dst"; then
    echo "  SAME     $dst"
    return 0
  fi
  if [ "$DRY" = 1 ]; then
    if [ -f "$dst" ]; then
      echo "  WOULD    update $dst (backup -> $dst.bak-$STAMP)"
    else
      echo "  WOULD    install $dst"
    fi
    return 0
  fi
  mkdir -p "$(dirname "$dst")"
  if [ -f "$dst" ]; then
    cp -p "$dst" "$dst.bak-$STAMP"
    echo "  BACKUP   $dst -> $dst.bak-$STAMP"
  fi
  cp "$src" "$dst"
  chmod "$mode" "$dst"
  echo "  APPLIED  $dst"
}

merge_json_permissions() {
  # merge_json_permissions <src_fragment> <dst_json> <mode: agy|claude>
  local src="$1" dst="$2" mode="$3"
  "$PY_CMD" - "$src" "$dst" "$mode" "$DRY" "$STAMP" "$PY_CMD" <<'PY'
import json
import os
import shutil
import sys

src_path, dst_path, mode, dry_flag, stamp, py_cmd = sys.argv[1:7]
dry = dry_flag == "1"

with open(src_path, encoding="utf-8") as f:
    src = json.load(f)

if os.path.isfile(dst_path):
    with open(dst_path, encoding="utf-8") as f:
        cur = json.load(f)
else:
    cur = {}

merged = json.loads(json.dumps(cur))

def union_list(existing, additions):
    out = list(existing) if isinstance(existing, list) else []
    seen = set(out)
    for item in additions:
        if item not in seen:
            out.append(item)
            seen.add(item)
    return out

for k, v in src.items():
    if k == "permissions" and isinstance(v, dict):
        perm = merged.setdefault("permissions", {})
        if not isinstance(perm, dict):
            perm = {}
            merged["permissions"] = perm
        for pk, pv in v.items():
            if pk in ("allow", "deny", "ask") and isinstance(pv, list):
                perm[pk] = union_list(perm.get(pk, []), pv)
            else:
                perm[pk] = pv
    else:
        merged[k] = v

if mode == "claude":
    # Claude Code matches path rules only as Edit(path), which covers every file-writing tool, and
    # warns on each start about a Write(path) deny rule. Drop a Write(path) whose Edit(path) twin exists.
    perm = merged.get("permissions")
    if isinstance(perm, dict) and isinstance(perm.get("deny"), list):
        deny = perm["deny"]
        perm["deny"] = [x for x in deny if not (isinstance(x, str) and x.startswith("Write(") and "Edit(" + x[len("Write("):] in deny)]
    hooks = merged.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        hooks = {}
        merged["hooks"] = hooks
    pre = hooks.setdefault("PreToolUse", [])
    if not isinstance(pre, list):
        pre = []
        hooks["PreToolUse"] = pre

    existing_cmds = []
    for entry in pre:
        if isinstance(entry, dict):
            for h in entry.get("hooks") or []:
                if isinstance(h, dict) and isinstance(h.get("command"), str):
                    existing_cmds.append(h["command"])

    for guard_file in ("rm-guard.py", "git-guard.py", "path-guard.py"):
        if any(guard_file in c for c in existing_cmds):
            continue
        pre.append({
            "matcher": "Bash",
            "hooks": [{
                "type": "command",
                "command": f"{py_cmd} ~/.claude/hooks/{guard_file}",
                "timeout": 5,
            }],
        })

if merged == cur and os.path.isfile(dst_path):
    print(f"  SAME     {dst_path}")
    sys.exit(0)

if dry:
    action = "update" if os.path.isfile(dst_path) else "create"
    print(f"  WOULD    {action} {dst_path}")
    sys.exit(0)

os.makedirs(os.path.dirname(dst_path), exist_ok=True)
if os.path.isfile(dst_path):
    backup = f"{dst_path}.bak-{stamp}"
    shutil.copy2(dst_path, backup)
    print(f"  BACKUP   {dst_path} -> {backup}")

with open(dst_path, "w", encoding="utf-8") as f:
    json.dump(merged, f, indent=2, ensure_ascii=False)
    f.write("\n")
print(f"  MERGED   {dst_path}")
PY
}

merge_agy_hooks() {
  local src="$1" dst="$2"
  "$PY_CMD" - "$src" "$dst" "$DRY" "$STAMP" <<'PY'
import json
import os
import shutil
import sys

src_path, dst_path, dry_flag, stamp = sys.argv[1:5]
dry = dry_flag == "1"

with open(src_path, encoding="utf-8") as f:
    src = json.load(f)

if os.path.isfile(dst_path):
    with open(dst_path, encoding="utf-8") as f:
        cur = json.load(f)
else:
    cur = {}

merged = json.loads(json.dumps(cur))
for name, block in src.items():
    merged[name] = block

if merged == cur and os.path.isfile(dst_path):
    print(f"  SAME     {dst_path}")
    sys.exit(0)

if dry:
    action = "update" if os.path.isfile(dst_path) else "create"
    print(f"  WOULD    {action} {dst_path} (named hook(s): {', '.join(src.keys())})")
    sys.exit(0)

os.makedirs(os.path.dirname(dst_path), exist_ok=True)
if os.path.isfile(dst_path):
    backup = f"{dst_path}.bak-{stamp}"
    shutil.copy2(dst_path, backup)
    print(f"  BACKUP   {dst_path} -> {backup}")

with open(dst_path, "w", encoding="utf-8") as f:
    json.dump(merged, f, indent=2, ensure_ascii=False)
    f.write("\n")
print(f"  MERGED   {dst_path}")
PY
}

merge_codex_hooks() {
  local src="$1" dst="$2"
  "$PY_CMD" - "$src" "$dst" "$DRY" "$STAMP" "$PY_CMD" <<'PY'
import json
import os
import shutil
import sys

src_path, dst_path, dry_flag, stamp, py_cmd = sys.argv[1:6]
dry = dry_flag == "1"

with open(src_path, encoding="utf-8") as f:
    src = json.load(f)

if os.path.isfile(dst_path):
    with open(dst_path, encoding="utf-8") as f:
        cur = json.load(f)
else:
    cur = {"hooks": {}}

merged = json.loads(json.dumps(cur))
hooks = merged.setdefault("hooks", {})
if not isinstance(hooks, dict):
    hooks = {}
    merged["hooks"] = hooks

pre = hooks.setdefault("PreToolUse", [])
if not isinstance(pre, list):
    pre = []
    hooks["PreToolUse"] = pre

existing_cmds = []
for entry in pre:
    if isinstance(entry, dict):
        for h in entry.get("hooks") or []:
            if isinstance(h, dict) and isinstance(h.get("command"), str):
                existing_cmds.append(h["command"])

added = []
for entry in src.get("PreToolUse", []):
    entry_copy = json.loads(json.dumps(entry))
    for h in entry_copy.get("hooks") or []:
        if isinstance(h, dict) and isinstance(h.get("command"), str):
            h["command"] = h["command"].replace("python3 ", f"{py_cmd} ", 1)
    cmds = [h.get("command", "") for h in entry_copy.get("hooks") or [] if isinstance(h, dict)]
    key = os.path.basename(cmds[0].split()[-1]) if cmds else ""
    if key and any(key in c for c in existing_cmds):
        continue
    pre.append(entry_copy)
    added.append(key or "hook")

if merged == cur and os.path.isfile(dst_path):
    print(f"  SAME     {dst_path}")
    sys.exit(0)

if dry:
    action = "update" if os.path.isfile(dst_path) else "create"
    print(f"  WOULD    {action} {dst_path} (add: {', '.join(added)})")
    sys.exit(0)

os.makedirs(os.path.dirname(dst_path), exist_ok=True)
if os.path.isfile(dst_path):
    backup = f"{dst_path}.bak-{stamp}"
    shutil.copy2(dst_path, backup)
    print(f"  BACKUP   {dst_path} -> {backup}")

with open(dst_path, "w", encoding="utf-8") as f:
    json.dump(merged, f, indent=2, ensure_ascii=False)
    f.write("\n")
print(f"  MERGED   {dst_path} (added: {', '.join(added)})")
print("  NOTE     Open Codex and run /hooks to trust newly added PreToolUse hooks.")
PY
}

patch_codex_toml() {
  # Line-preserving TOML merge for top-level keys and simple [table] keys.
  # Keeps all machine-local [projects.*], [mcp_servers.*], [hooks.state.*], [desktop] intact.
  local src="$1" dst="$2"
  "$PY_CMD" - "$src" "$dst" "$DRY" "$STAMP" <<'PY'
import os
import re
import shutil
import sys

src_path, dst_path, dry_flag, stamp = sys.argv[1:5]
dry = dry_flag == "1"

SECTION_RE = re.compile(r"^\s*\[([^\]]+)\]\s*(?:#.*)?$")
KV_RE = re.compile(r"^(\s*)([A-Za-z0-9_.-]+)(\s*=\s*)(.+?)\s*$")

def parse_portable(path):
    top = []
    tables = {}
    cur_table = None
    with open(path, encoding="utf-8") as f:
        for raw in f:
            line = raw.rstrip("\n")
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            sm = SECTION_RE.match(line)
            if sm:
                cur_table = sm.group(1).strip()
                tables.setdefault(cur_table, [])
                continue
            km = KV_RE.match(line)
            if km:
                k, v = km.group(2), km.group(4)
                if cur_table is None:
                    top.append((k, v))
                else:
                    tables.setdefault(cur_table, []).append((k, v))
    return top, tables

top_kv, table_kv = parse_portable(src_path)

if os.path.isfile(dst_path):
    with open(dst_path, encoding="utf-8") as f:
        orig_text = f.read()
    lines = orig_text.splitlines(keepends=True)
else:
    orig_text = ""
    lines = []

def split_sections(lines_list):
    """Return list of (section_name_or_None, [lines])."""
    blocks = []
    cur_name = None
    cur_lines = []
    for ln in lines_list:
        sm = SECTION_RE.match(ln.rstrip("\n"))
        if sm:
            blocks.append((cur_name, cur_lines))
            cur_name = sm.group(1).strip()
            cur_lines = [ln]
        else:
            cur_lines.append(ln)
    blocks.append((cur_name, cur_lines))
    return blocks

def upsert_block(block_lines, kvs, is_table):
    out = list(block_lines)
    start_idx = 1 if is_table and out else 0
    seen = set()
    for idx in range(start_idx, len(out)):
        raw = out[idx].rstrip("\n")
        if raw.lstrip().startswith("#"):
            continue
        km = KV_RE.match(raw)
        if not km:
            continue
        key = km.group(2)
        for tk, tv in kvs:
            if key == tk:
                out[idx] = f"{key} = {tv}\n"
                seen.add(tk)
                break
    missing = [f"{tk} = {tv}\n" for tk, tv in kvs if tk not in seen]
    if missing:
        insert_at = len(out)
        while insert_at > start_idx and out[insert_at - 1].strip() == "":
            insert_at -= 1
        out[insert_at:insert_at] = missing
    return out

blocks = split_sections(lines)
new_blocks = []
seen_tables = set()

for name, blines in blocks:
    if name is None:
        new_blocks.append((None, upsert_block(blines, top_kv, is_table=False)))
    elif name in table_kv:
        seen_tables.add(name)
        new_blocks.append((name, upsert_block(blines, table_kv[name], is_table=True)))
    else:
        new_blocks.append((name, blines))

for tname, kvs in table_kv.items():
    if tname not in seen_tables:
        prefix = ["\n"] if new_blocks and new_blocks[-1][1] and not new_blocks[-1][1][-1].endswith("\n\n") else []
        tbl_lines = prefix + [f"[{tname}]\n"] + [f"{k} = {v}\n" for k, v in kvs]
        new_blocks.append((tname, tbl_lines))

new_text = "".join("".join(blines) for _, blines in new_blocks)
if new_text and not new_text.endswith("\n"):
    new_text += "\n"

if new_text == orig_text and os.path.isfile(dst_path):
    print(f"  SAME     {dst_path}")
    sys.exit(0)

if dry:
    action = "update" if os.path.isfile(dst_path) else "create"
    print(f"  WOULD    {action} {dst_path}")
    sys.exit(0)

os.makedirs(os.path.dirname(dst_path), exist_ok=True)
if os.path.isfile(dst_path):
    backup = f"{dst_path}.bak-{stamp}"
    shutil.copy2(dst_path, backup)
    print(f"  BACKUP   {dst_path} -> {backup}")

with open(dst_path, "w", encoding="utf-8") as f:
    f.write(new_text)
print(f"  MERGED   {dst_path}")
PY
}

if want_target agy; then
  echo "== Antigravity CLI (agy)"
  install_file "$ROOT/guards/agy-destructive-guard.mjs" "$TARGET_HOME/.gemini/config/hooks/agy-destructive-guard.mjs" 755
  merge_json_permissions "$ROOT/agy/settings.json" "$TARGET_HOME/.gemini/antigravity-cli/settings.json" agy
  merge_agy_hooks "$ROOT/agy/hooks-entry.json" "$TARGET_HOME/.gemini/config/hooks.json"
fi

if want_target claude; then
  echo "== Claude Code"
  install_file "$ROOT/guards/rm-guard.py" "$TARGET_HOME/.claude/hooks/rm-guard.py" 755
  install_file "$ROOT/guards/git-guard.py" "$TARGET_HOME/.claude/hooks/git-guard.py" 755
  install_file "$ROOT/guards/path-guard.py" "$TARGET_HOME/.claude/hooks/path-guard.py" 755
  merge_json_permissions "$ROOT/claude/settings.portable.json" "$TARGET_HOME/.claude/settings.json" claude
fi

if want_target codex; then
  echo "== Codex CLI"
  install_file "$ROOT/guards/rm-guard.py" "$TARGET_HOME/.codex/hooks/rm-guard.py" 755
  install_file "$ROOT/guards/git-guard.py" "$TARGET_HOME/.codex/hooks/git-guard.py" 755
  install_file "$ROOT/guards/path-guard.py" "$TARGET_HOME/.codex/hooks/path-guard.py" 755
  install_file "$ROOT/codex/50-guardrails.rules" "$TARGET_HOME/.codex/rules/50-guardrails.rules" 644
  patch_codex_toml "$ROOT/codex/config.portable.toml" "$TARGET_HOME/.codex/config.toml"
  merge_codex_hooks "$ROOT/codex/hooks-entry.json" "$TARGET_HOME/.codex/hooks.json"
fi

if [ "$DRY" = 1 ]; then
  echo "Dry run complete (no files changed)."
else
  echo "Sync complete. Restart active agy / claude / codex sessions to load changes."
fi
