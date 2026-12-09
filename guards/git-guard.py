#!/usr/bin/env python3
"""PreToolUse(Bash) guard: block unleased force pushes and ask before destructive git resets.

Shared between Claude Code (~/.claude/hooks/git-guard.py) and Codex CLI
(~/.codex/hooks/git-guard.py).
"""
import json
import os
import re
import shlex
import sys

WRAPPERS = {"sudo", "command", "builtin", "env", "nice", "nohup", "time", "rtk"}
GIT_OPTS_WITH_ARG = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path"}


def split_segments(command):
    """Split a shell command on &&, ||, ;, |, or newline outside quotes."""
    segs = []
    buf = []
    quote = None
    escaped = False
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if escaped:
            buf.append(ch)
            escaped = False
            i += 1
            continue
        if quote == "'":
            buf.append(ch)
            if ch == "'":
                quote = None
            i += 1
            continue
        if quote == '"':
            if ch == "\\":
                buf.append(ch)
                escaped = True
            elif ch == '"':
                buf.append(ch)
                quote = None
            else:
                buf.append(ch)
            i += 1
            continue
        if ch == "\\":
            buf.append(ch)
            escaped = True
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch in (";", "\n"):
            segs.append("".join(buf))
            buf = []
            i += 1
            continue
        if ch in ("&", "|") and i + 1 < n and command[i + 1] == ch:
            segs.append("".join(buf))
            buf = []
            i += 2
            continue
        if ch == "|":
            segs.append("".join(buf))
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    if buf:
        segs.append("".join(buf))
    return segs


def strip_git_global_opts(tokens):
    """Return tokens starting at the git subcommand, skipping git global flags."""
    i = 1
    while i < len(tokens):
        tok = tokens[i]
        if tok in GIT_OPTS_WITH_ARG:
            i += 2
            continue
        if any(tok.startswith(opt + "=") for opt in GIT_OPTS_WITH_ARG):
            i += 1
            continue
        if tok.startswith("-") and tok != "--":
            i += 1
            continue
        return tokens[i:]
    return []


def has_short_flag(flags, char):
    return any(tok.startswith("-") and not tok.startswith("--") and char in tok[1:] for tok in flags)


def decide_git(args):
    if not args:
        return None, ""
    sub, rest = args[0], args[1:]

    if sub == "push":
        has_lease = any(tok == "--force-with-lease" or tok.startswith("--force-with-lease=") for tok in rest)
        has_force = ("--force" in rest) or has_short_flag(rest, "f")
        plus_refs = [tok for tok in rest if not tok.startswith("-") and tok.startswith("+")]
        if (has_force or plus_refs) and not has_lease:
            protected = [
                tok for tok in rest
                if re.search(r"(?:^|:|\+)(main|master)$", tok) or tok in ("main", "master")
            ]
            if protected or has_force:
                return (
                    "deny",
                    "git-guard: unleased force push is blocked; use `--force-with-lease` on a feature branch or push explicitly after confirming.",
                )
        return None, ""

    if sub == "reset":
        if "--hard" in rest:
            return "ask", "git-guard: `git reset --hard` discards uncommitted changes; confirm before running."
        return None, ""

    if sub == "clean":
        if "--force" in rest or has_short_flag(rest, "f"):
            return "ask", "git-guard: `git clean -f` deletes untracked files permanently; confirm before running."
        return None, ""

    if sub == "checkout":
        if "." in rest or ("--" in rest and rest[rest.index("--") + 1:] == ["."]):
            return "ask", "git-guard: `git checkout .` overwrites working-tree changes; confirm before running."
        return None, ""

    if sub == "restore":
        if "." in rest:
            return "ask", "git-guard: `git restore .` discards working-tree changes; confirm before running."
        return None, ""

    if sub == "branch":
        if has_short_flag(rest, "D"):
            return "ask", "git-guard: `git branch -D` force-deletes an unmerged branch; confirm before running."
        return None, ""

    return None, ""


def decide(command, cwd=""):
    """Return (decision, reason); decision is 'deny', 'ask', or None."""
    if not re.search(r"\bgit\b", command):
        return None, ""
    rank = {"deny": 2, "ask": 1, None: 0}
    best = (None, "")
    for seg in split_segments(command):
        if not seg.strip():
            continue
        try:
            tokens = shlex.split(seg, comments=True)
        except ValueError:
            continue
        while tokens and (tokens[0] in WRAPPERS or re.match(r"^\w+=", tokens[0])):
            tokens = tokens[1:]
        if not tokens or os.path.basename(tokens[0]) != "git":
            continue
        decision, reason = decide_git(strip_git_global_opts(tokens))
        if rank[decision] > rank[best[0]]:
            best = (decision, reason)
    return best


def main():
    raw = sys.stdin.read().strip()
    if not raw:
        return
    data = json.loads(raw)
    if data.get("tool_name") != "Bash":
        return
    command = (data.get("tool_input") or {}).get("command", "")
    decision, reason = decide(command, data.get("cwd") or os.getcwd())
    if decision:
        print(json.dumps({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": decision,
                "permissionDecisionReason": reason,
            }
        }))


if __name__ == "__main__":
    main()
