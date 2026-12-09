#!/usr/bin/env python3
"""PreToolUse(Bash) guard: allow rm/rmdir/unlink only inside temp dirs.

Shared between Claude Code (~/.claude/hooks/rm-guard.py) and Codex CLI
(~/.codex/hooks/rm-guard.py). Temp cleanup under /tmp, /private/tmp, or
$TMPDIR is allowed; anything outside temp roots is denied.
"""
import json
import os
import re
import shlex
import sys

RM_CMDS = {"rm", "rmdir", "unlink"}
WRAPPERS = {"sudo", "command", "builtin", "env", "nice", "nohup", "time", "rtk"}
TMPDIR = os.environ.get("TMPDIR", "/tmp")
TMP_ROOTS = [os.path.realpath(p) for p in ("/tmp", "/private/tmp", TMPDIR)]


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


def under_tmp(path):
    """True when path sits in a named subpath of a temp root (never root or root-level glob)."""
    real = os.path.realpath(path)
    for root in TMP_ROOTS:
        prefix = root.rstrip("/") + "/"
        if real.startswith(prefix):
            first = real[len(prefix):].split("/")[0]
            return bool(first) and not re.search(r"[*?\[]", first)
    return False


def expand(arg, cwd):
    arg = arg.replace("${TMPDIR}", TMPDIR).replace("$TMPDIR", TMPDIR)
    arg = os.path.expanduser(arg)
    return os.path.normpath(arg if os.path.isabs(arg) else os.path.join(cwd, arg))


def decide(command, cwd):
    """Return (decision, reason); decision is 'allow', 'deny', or None (fall through)."""
    if not re.search(r"\b(rm|rmdir|unlink)\b", command):
        return None, ""
    only_rm, saw_rm = True, False
    for seg in split_segments(command):
        if not seg.strip():
            continue
        try:
            tokens = shlex.split(seg, comments=True)
        except ValueError:
            if re.search(r"(^|\s)(rm|rmdir|unlink)\s", seg):
                return "deny", "rm-guard: could not parse the rm command; run a plain `rm <temp path>`."
            only_rm = False
            continue
        while tokens and (tokens[0] in WRAPPERS or re.match(r"^\w+=", tokens[0])):
            tokens = tokens[1:]
        if not tokens:
            continue
        cmd = os.path.basename(tokens[0])
        if cmd == "cd" and len(tokens) > 1:
            cwd = expand(tokens[1], cwd)
            continue
        if cmd not in RM_CMDS:
            only_rm = False
            continue
        saw_rm = True
        targets = [t for t in tokens[1:] if not t.startswith("-")]
        if not targets:
            return "deny", "rm-guard: rm without a target."
        for t in targets:
            if re.search(r"[`$]", t.replace("${TMPDIR}", "").replace("$TMPDIR", "")):
                return "deny", f"rm-guard: {t!r} uses shell expansion; spell out the temp path."
            if not under_tmp(expand(t, cwd)):
                return "deny", (
                    f"rm-guard: {t!r} is outside /tmp, /private/tmp and $TMPDIR. "
                    "rm is allowed only for temp scratch; use `git rm` for tracked files or ask the user."
                )
    if saw_rm and only_rm:
        return "allow", "rm-guard: temp-dir cleanup"
    return None, ""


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
