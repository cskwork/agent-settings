#!/usr/bin/env bash
# Run full verification for agent-settings:
# 1. JSON validation of all config files
# 2. Codex Starlark rules validation via `codex execpolicy check` (when codex is installed)
# 3. Unit tests for Python guards, Node agy guard, and temp-HOME install/export/idempotency
# 4. Secret scan across the entire repo
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
PY_CMD="python3"
command -v python3 >/dev/null 2>&1 || PY_CMD="python"

echo "== 1. Validate JSON configs"
"$PY_CMD" - "$ROOT" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
files = [
    root / "policy.json",
    root / "agy/settings.json",
    root / "agy/hooks-entry.json",
    root / "claude/settings.portable.json",
    root / "codex/hooks-entry.json",
]
for p in files:
    with open(p, encoding="utf-8") as f:
        json.load(f)
    print(f"  OK  {p.relative_to(root)}")
PY

echo "== 2. Validate Codex execpolicy rules"
if command -v codex >/dev/null 2>&1; then
  RULES="$ROOT/codex/50-guardrails.rules"
  check_rule() {
    local expected="$1"; shift
    local out decision
    out=$(codex execpolicy check --rules "$RULES" -- "$@")
    decision=$("$PY_CMD" -c 'import json,sys; print(json.loads(sys.argv[1]).get("decision","none"))' "$out")
    if [ "$decision" != "$expected" ]; then
      echo "  FAIL  $* -> got '$decision', expected '$expected'" >&2
      exit 1
    fi
    echo "  OK    $* -> $decision"
  }
  check_rule forbidden sudo ls
  check_rule forbidden chmod 777 foo.sh
  check_rule forbidden chown root file
  check_rule forbidden dd if=/dev/zero of=/dev/null
  check_rule forbidden git push --force origin main
  check_rule forbidden git push -f origin dev
  check_rule prompt rm -rf build
  check_rule prompt git reset --hard HEAD~1
  check_rule prompt git clean -fd
  check_rule prompt git checkout .
  check_rule prompt git restore .
  check_rule prompt git branch -D old-branch
  check_rule none git push --force-with-lease origin feature
  check_rule none git status
else
  echo "  SKIP  codex CLI not installed"
fi

echo "== 3. Run guard unit tests + temp-HOME install/export/idempotency tests"
"$PY_CMD" -m unittest discover -s "$ROOT/tests" -p "test_*.py" -v

echo "== 4. Secret scan"
if grep -RInE '(ctx7sk-|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{30,}|Bearer [A-Za-z0-9._-]{20,})' \
  "$ROOT/agy" "$ROOT/claude" "$ROOT/codex" "$ROOT/guards" "$ROOT/policy.json" 2>/dev/null; then
  echo "  FAIL  secret-like string found" >&2
  exit 1
fi
echo "  OK    no secrets found"

echo "== 5. Model floor check"
if grep -RInE 'gpt-6\.2' "$ROOT/codex/config.portable.toml" "$ROOT/policy.json" 2>/dev/null; then
  echo "  FAIL  stale gpt-6.2 model reference found (floor is gpt-6.3-astra)" >&2
  exit 1
fi
echo "  OK    model floor satisfied (no gpt-6.2)"
echo "ALL CHECKS PASSED."
