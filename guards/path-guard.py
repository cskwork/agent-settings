#!/usr/bin/env python3
"""PreToolUse(Bash) guard: deny sudo, catastrophic OS commands, and shell writes to protected paths.

Shared between Claude Code (~/.claude/hooks/path-guard.py) and Codex CLI
(~/.codex/hooks/path-guard.py). Complements native file-write denies by catching
shell redirects, cp/mv/tee/sed -i, and privilege escalation.
"""
import json
import os
import re
import shlex
import sys

WRAPPERS = {"command", "builtin", "env", "nice", "nohup", "time", "rtk"}
PRIV_ESCALATION = {"sudo", "doas"}
CATASTROPHIC_CMDS = {"chown", "dd", "fdisk", "shutdown", "reboot", "halt", "poweroff"}

PROTECTED_REL_PATHS = (
    ".ssh",
    ".gemini/config/hooks.json",
    ".gemini/config/hooks",
    ".gemini/antigravity-cli/settings.json",
    ".claude/settings.json",
    ".claude/hooks",
    ".codex/config.toml",
    ".codex/hooks.json",
    ".codex/hooks",
    ".codex/rules",
)

REDIRECT_OP_RE = re.compile(r"^(?:\d?>>|\d?>\||\d?>|&>>|&>|<>)\s*")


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


def expand_path(raw_arg, cwd, home):
    arg = raw_arg.strip().strip("'\"")
    if not arg:
        return ""
    arg = arg.replace("${HOME}", home).replace("$HOME", home)
    if arg == "~":
        arg = home
    elif arg.startswith("~/"):
        arg = os.path.join(home, arg[2:])
    if not os.path.isabs(arg):
        arg = os.path.join(cwd, arg)
    return os.path.normpath(os.path.realpath(arg))


def protected_roots(home):
    real_home = os.path.realpath(home)
    return [os.path.normpath(os.path.join(real_home, rel)) for rel in PROTECTED_REL_PATHS]


def is_protected(path, roots):
    if not path:
        return False
    for root in roots:
        if path == root or path.startswith(root + os.sep):
            return True
    return False


def find_redirection_targets(seg):
    """Find redirection targets outside quotes so `echo "x > ~/.ssh/id"` is not flagged."""
    targets = []
    quote = None
    escaped = False
    i = 0
    n = len(seg)
    while i < n:
        ch = seg[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if quote == "'":
            if ch == "'":
                quote = None
            i += 1
            continue
        if quote == '"':
            if ch == "\\":
                escaped = True
            elif ch == '"':
                quote = None
            i += 1
            continue
        if ch == "\\":
            escaped = True
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            continue
        m = REDIRECT_OP_RE.match(seg[i:])
        if m:
            i += m.end()
            tok = []
            tq = None
            tesc = False
            while i < n:
                c = seg[i]
                if tesc:
                    tok.append(c)
                    tesc = False
                    i += 1
                    continue
                if tq == "'":
                    if c == "'":
                        tq = None
                    else:
                        tok.append(c)
                    i += 1
                    continue
                if tq == '"':
                    if c == "\\":
                        tesc = True
                    elif c == '"':
                        tq = None
                    else:
                        tok.append(c)
                    i += 1
                    continue
                if c == "\\":
                    tesc = True
                    i += 1
                    continue
                if c in ("'", '"'):
                    tq = c
                    i += 1
                    continue
                if c.isspace() or c in ";&|<>":
                    break
                tok.append(c)
                i += 1
            if tok:
                targets.append("".join(tok))
            continue
        i += 1
    return targets


def strip_redirections_and_check(seg, cwd, home, roots):
    """Check shell redirection targets in seg; return error reason or None."""
    for target in find_redirection_targets(seg):
        resolved = expand_path(target, cwd, home)
        if is_protected(resolved, roots):
            return f"path-guard: shell redirection to protected path {target!r} is blocked."
    return None


def dest_targets_for_cmd(cmd, args):
    """Return candidate file arguments that a mutating command writes to."""
    if cmd in ("cp", "mv", "install", "ln"):
        targets = []
        positionals = []
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-t", "--target-directory") and i + 1 < len(args):
                targets.append(args[i + 1])
                i += 2
                continue
            if a.startswith("--target-directory="):
                targets.append(a.split("=", 1)[1])
                i += 1
                continue
            if a.startswith("-"):
                i += 1
                continue
            positionals.append(a)
            i += 1
        if targets:
            return targets
        return [positionals[-1]] if positionals else []

    if cmd in ("tee", "touch", "truncate", "chmod"):
        return [a for a in args if not a.startswith("-")]

    if cmd == "sed":
        has_inplace = any(a == "-i" or a.startswith("-i") or a.startswith("--in-place") for a in args)
        if not has_inplace:
            return []
        positionals = []
        skip_next = False
        for a in args:
            if skip_next:
                skip_next = False
                continue
            if a in ("-e", "-f"):
                skip_next = True
                continue
            if a.startswith("-"):
                continue
            positionals.append(a)
        return positionals[1:] if len(positionals) > 1 else positionals

    if cmd == "perl":
        has_inplace = any(a == "-i" or a.startswith("-i") or (a.startswith("-") and not a.startswith("--") and "i" in a[1:]) for a in args)
        if not has_inplace:
            return []
        return [a for a in args if not a.startswith("-")]

    return []


def decide(command, cwd="", home=None):
    """Return (decision, reason); decision is 'deny' or None."""
    home = home or os.path.expanduser("~")
    cwd = cwd or os.getcwd()
    roots = protected_roots(home)

    for seg in split_segments(command):
        if not seg.strip():
            continue

        redir_err = strip_redirections_and_check(seg, cwd, home, roots)
        if redir_err:
            return "deny", redir_err

        try:
            tokens = shlex.split(seg, comments=True)
        except ValueError:
            continue

        while tokens and (tokens[0] in WRAPPERS or re.match(r"^\w+=", tokens[0])):
            tokens = tokens[1:]
        if not tokens:
            continue

        cmd = os.path.basename(tokens[0])
        rest = tokens[1:]

        if cmd == "cd" and rest:
            cwd = expand_path(rest[0], cwd, home)
            continue

        if cmd in PRIV_ESCALATION:
            return "deny", f"path-guard: `{cmd}` is blocked by portable security policy."

        if cmd in CATASTROPHIC_CMDS or cmd.startswith("mkfs"):
            return "deny", f"path-guard: catastrophic OS command `{cmd}` is blocked by portable policy."

        if cmd == "chmod" and any(a == "777" or a == "0777" for a in rest):
            return "deny", "path-guard: `chmod 777` is blocked by portable security policy."

        for target in dest_targets_for_cmd(cmd, rest):
            resolved = expand_path(target, cwd, home)
            if is_protected(resolved, roots):
                return "deny", f"path-guard: `{cmd}` targeting protected path {target!r} is blocked."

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
