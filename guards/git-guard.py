#!/usr/bin/env python3
"""PreToolUse(Bash) guard: block unleased force pushes, ask before destructive git resets,
and in Claude Code block a code commit that has no pre-commit-gate receipt.

One file, shipped from two repos: cskwork/skills setup/hooks/git-guard.py (Claude Code) and
cskwork/agent-settings guards/git-guard.py (Claude Code and Codex CLI). Keep both copies identical.
"""
import bisect
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time

# Programs that run the rest of the line as another command; their own options are skipped.
WRAPPERS = {"sudo", "command", "builtin", "env", "nice", "nohup", "time", "rtk", "exec", "doas", "xargs", "timeout", "watch"}
KEYWORDS = {"do", "then", "else", "elif", "if", "while", "until", "!", "{"}
CLOSERS = {"}", "fi", "done", "esac", ")"}
SHELLS = {"sh", "bash", "zsh", "dash"}
# Wrapper options whose value is the next word.
WRAPPER_OPTS_WITH_ARG = {
    "sudo": {"-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U", "-D"},
    "doas": {"-u", "-C"},
    "env": {"-u", "-C", "-S", "--unset", "--chdir", "--split-string"},
    "timeout": {"-s", "-k", "--signal", "--kill-after"},
    "nice": {"-n", "--adjustment"},
    "xargs": {"-I", "-L", "-n", "-P", "-s", "-d", "-E", "-a"},
    "watch": {"-n", "--interval"},
}
# Wrapper options that run the command in another folder.
WRAPPER_CHDIR_OPTS = {"env": {"-C", "--chdir"}, "sudo": {"-D", "--chdir"}}
# Programs that cannot change files or the index unless their output is redirected.
READ_ONLY_PROGRAMS = {"true", ":", "pwd", "test", "[", "[[", "sleep", "echo", "printf", "ls", "cat", "head",
                      "tail", "wc", "grep", "rg", "date", "which", "type", "popd", "pushd", "cd",
                      "man", "tldr", "info", "less", "more", "whatis", "apropos"}
GIT_OPTS_WITH_ARG = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path"}
# A here-document opener at a known command position: <<TAG, <<-TAG, <<'TAG', <<"TAG", <<\\TAG.
HEREDOC_TAG = re.compile(r"<<(-?)[ \t]*(?:'([^'\n]*)'|\"([^\"\n]*)\"|\\?([A-Za-z_][\w-]*))")
# Programs that run a here-document body as commands; ssh runs it on another machine.
SHELL_PROGRAMS = {"sh", "bash", "zsh", "dash", "ksh", "mksh", "fish", "csh", "tcsh", "source", ".", "eval"}
GIT_RISKY_WORD = re.compile(r"\b(?:commit|--continue|--resolved)\b")
FORCE_FLAG = re.compile(r"--force\b|\s-\w*f|\s\+")
REDIRECT = re.compile(r"^(?:\d*|&)(?:>>?|<<<|<<-?|<|>&|<&|>\|)")

# The pre-commit-gate skill's git hook decides whether the staged change has a receipt.
# The Codex copy (~/.codex/hooks) skips the commit gate until Codex workers write receipts too.
COMMIT_GATE = os.path.basename(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))) != ".codex"
GATE_HOOK_ENV = "PRE_COMMIT_GATE_HOOK"
DEFAULT_GATE_HOOK = "~/.agents/skills/pre-commit-gate/hooks/pre-commit"
# Same docs-only rule as the gate hook: these paths alone never need a receipt.
DOCS_PATH = re.compile(r"\.(md|rst|adoc)$|(^|/)LICENSE$")
# Environment variables that move the repository, work tree, or index away from the cwd.
GIT_LAYOUT_ENV = ("GIT_DIR=", "GIT_WORK_TREE=", "GIT_INDEX_FILE=", "GIT_COMMON_DIR=")
# git subcommands that leave the index and the work tree alone; they may run before a commit.
READ_ONLY_GIT = {"status", "diff", "log", "show", "rev-parse", "ls-files", "describe", "cat-file", "remote"}
# Subcommands that end in a commit of the staged index.
CONTINUE_COMMITS = {"merge", "cherry-pick", "revert", "rebase", "am"}
# git commit options whose value is the next token when it is not attached.
COMMIT_LONG_WITH_ARG = {
    "--message", "--file", "--reuse-message", "--reedit-message", "--template", "--author",
    "--date", "--cleanup", "--fixup", "--squash", "--trailer",
}
COMMIT_SHORT_WITH_ARG = set("mFCct")
# Short options whose optional value can only be attached (-S<keyid>, -u<mode>).
COMMIT_SHORT_ATTACHED = set("Su")
# The hook timeout is 5 s; finish the commit checks well inside it.
CHECK_SECONDS = 4.0


def heredoc_reader(line):
    """'ssh' or 'shell' when a program on this here-document line runs the body as commands, else None."""
    reader = None
    for piece in re.split(r"[;&|]", line):
        try:
            words = shlex.split(piece)
        except ValueError:
            continue
        words, _ = program_words(without_redirections(words))
        prog = os.path.basename(words[0]) if words else ""
        if prog == "ssh":
            return "ssh"
        if prog in SHELL_PROGRAMS:
            reader = "shell"
    return reader


def without_heredoc_text(command, depth=0):
    """Drop here-document bodies, which are data, unless the command hands them to a shell.
    An ssh body stays, inside a subshell whose folder is unknown, since it runs remotely.
    Openers count only outside quotes, comments and $((...)); $(...) inside double quotes counts.
    Past 20 nested shell bodies the text stays as it is, so it is judged as commands."""
    if depth > 20:
        return command
    out, stack, pending, seps = [], [["cmd", 0]], [], []
    line_start, i, n = 0, 0, len(command)
    while i < n:
        ch, kind = command[i], stack[-1][0]
        if kind == "sq":
            if ch == "'":
                stack.pop()
            out.append(ch)
            i += 1
            continue
        if ch == "\\":
            out.append(command[i:i + 2])
            i += 2
            continue
        if kind == "dq":
            if ch == '"':
                stack.pop()
            elif command.startswith("$(", i) and not command.startswith("$((", i):
                stack.append(["subst", 0])
                out.append("$(")
                i += 2
                continue
            out.append(ch)
            i += 1
            continue
        if ch == "'":
            stack.append(["sq", 0])
        elif ch == '"':
            stack.append(["dq", 0])
        elif command.startswith("$((", i) or command.startswith("((", i):
            end = command.find("))", i)
            end = n if end < 0 else end + 2
            out.append(command[i:end])
            i = end
            continue
        elif command.startswith("$(", i):
            stack.append(["subst", 0])
            out.append("$(")
            i += 2
            continue
        elif ch == "(":
            stack[-1][1] += 1
        elif ch == ")":
            if stack[-1][1] > 0:
                stack[-1][1] -= 1
            elif kind == "subst":
                stack.pop()
        elif ch == "#" and (i == 0 or command[i - 1] in " \t\n;&|()"):
            end = command.find("\n", i)
            end = n if end < 0 else end
            out.append(command[i:end])
            i = end
            continue
        elif command.startswith("<<<", i):
            out.append("<<<")
            i += 3
            continue
        elif command.startswith("<<", i):
            m = HEREDOC_TAG.match(command, i)
            if m:
                pending.append((i, m))
                out.append(command[i:m.end()])
                i = m.end()
                continue
        elif ch == ";" or command.startswith("||", i) or (
                ch == "&" and not command.startswith("&>", i) and (i == 0 or command[i - 1] not in "<>")):
            seps.append(i)
        elif ch == "\n":
            out.append(ch)
            line_end = i
            i += 1
            for at, m in pending:
                k = bisect.bisect_left(seps, at)
                start = seps[k - 1] + 1 if k > 0 else line_start
                end = seps[k] if k < len(seps) else line_end
                piece = command[start:at] + " " + command[m.end():end]
                tag = next(g for g in m.groups()[1:] if g is not None)
                body, i = heredoc_body(command, i, tag, m.group(1) == "-")
                reader = heredoc_reader(piece)
                if reader == "ssh":
                    out.append('(cd "$SSH_REMOTE_DIR"\n' + without_heredoc_text(body, depth + 1) + "\n)\n")
                elif reader:
                    out.append(without_heredoc_text(body, depth + 1) + "\n")
            pending, seps, line_start = [], [], i
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def heredoc_body(command, i, tag, strip_tabs):
    """Return (body, index after the terminator line); an unterminated body runs to the end."""
    j, n = i, len(command)
    while j < n:
        k = command.find("\n", j)
        k = n if k < 0 else k
        line = command[j:k]
        if (line.lstrip("\t") if strip_tabs else line) == tag:
            return command[i:max(i, j - 1)], min(n, k + 1)
        j = k + 1
    return command[i:], n


def unparsed_git_risk(seg):
    """True when an unparsable segment runs git commit, --continue, or a force push: a git word after
    keywords, assignments, wrappers and their options, or anywhere after a program that is not read-only."""
    for piece in re.split(r"[;&|\n]", seg):
        words = [w.lstrip("({!") for w in piece.split()]
        i = 0
        while i < len(words) and (not words[i] or words[i] in KEYWORDS
                                  or re.match(r"^[A-Za-z_]\w*=", words[i]) or os.path.basename(words[i]) in WRAPPERS
                                  or words[i].startswith("-") or re.fullmatch(r"\d+(\.\d+)?[smhd]?", words[i])):
            i += 1
        if i >= len(words):
            continue
        if os.path.basename(words[i]) != "git":
            if os.path.basename(words[i]) in READ_ONLY_PROGRAMS:
                continue
            later = [j for j in range(i + 1, len(words)) if os.path.basename(words[j]) == "git"]
            if not later:
                continue
            i = later[0]
        rest = " " + " ".join(words[i + 1:])
        if GIT_RISKY_WORD.search(rest) or (re.search(r"\bpush\b", rest) and FORCE_FLAG.search(rest)):
            return True
    return False

def without_comments(command):
    """Drop `# ...` up to the newline when `#` starts a word outside quotes."""
    out, quote, escaped, i = [], None, False, 0
    while i < len(command):
        ch = command[i]
        prev = out[-1] if out else "\n"
        if escaped:
            escaped = False
        elif quote == "'":
            quote = None if ch == "'" else quote
        elif quote == '"':
            if ch == "\\":
                escaped = True
            elif ch == '"':
                quote = None
        elif ch == "\\":
            escaped = True
        elif ch in ("'", '"'):
            quote = ch
        elif ch == "#" and (prev.isspace() or prev in ";&|()"):
            end = command.find("\n", i)
            i = len(command) if end < 0 else end
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def split_segments(command):
    """Split a shell command on &&, ||, ;, |, &, or newline outside quotes, after dropping
    here-document bodies and comments."""
    command = without_comments(without_heredoc_text(command))
    segs, buf, quote, escaped, i, n = [], [], None, False, 0, len(command)
    while i < n:
        ch = command[i]
        if escaped:
            buf.append(ch)
            escaped = False
        elif quote == "'":
            buf.append(ch)
            quote = None if ch == "'" else quote
        elif quote == '"':
            buf.append(ch)
            if ch == "\\":
                escaped = True
            elif ch == '"':
                quote = None
        elif ch == "\\":
            buf.append(ch)
            escaped = True
        elif ch in ("'", '"'):
            quote = ch
            buf.append(ch)
        elif ch in (";", "\n"):
            segs.append("".join(buf))
            buf = []
        elif ch in ("&", "|") and i + 1 < n and command[i + 1] == ch:
            segs.append("".join(buf))
            buf = []
            i += 1
        elif ch == "|" or (ch == "&" and not (buf and buf[-1] in "<>") and not (i + 1 < n and command[i + 1] == ">")):
            segs.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
        i += 1
    if buf:
        segs.append("".join(buf))
    return segs


def without_redirections(tokens):
    """Drop redirection operators and their targets, and blank tokens from line continuations."""
    out, skip = [], False
    for tok in tokens:
        if skip:
            skip = False
            continue
        if not tok.strip():
            continue
        m = REDIRECT.match(tok)
        if m:
            skip = m.end() == len(tok)
            continue
        out.append(tok)
    return out


def program_words(tokens):
    """Drop shell keywords, opening parens, VAR=value, and wrappers with their options so the
    first word is the program. Return (words, layout_env); layout_env is True when an assignment
    or a wrapper option moves the repository, so the commit target is unclear."""
    words, layout_env = list(tokens), False
    while words:
        tok = words[0]
        if tok in KEYWORDS:
            words.pop(0)
        elif tok.startswith("("):
            words[0] = tok.lstrip("(")
            if not words[0]:
                words.pop(0)
        elif re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tok):
            layout_env = layout_env or tok.startswith(GIT_LAYOUT_ENV)
            words.pop(0)
        elif os.path.basename(tok) in WRAPPERS:
            name = os.path.basename(tok)
            takes_value = WRAPPER_OPTS_WITH_ARG.get(name, set())
            chdir = WRAPPER_CHDIR_OPTS.get(name, set())
            words.pop(0)
            while words and (words[0].startswith("-") or re.match(r"^\d+(\.\d+)?[smhd]?$", words[0]) or words[0] == "{}"):
                opt = words.pop(0)
                split_value = None
                if opt.startswith("--"):
                    key = opt.split("=", 1)[0]
                    layout_env = layout_env or key in chdir
                    if name == "env" and key == "--split-string":
                        split_value = opt.split("=", 1)[1] if "=" in opt else (words.pop(0) if words else "")
                    elif "=" not in opt and key in takes_value and words:
                        words.pop(0)
                elif opt.startswith("-"):
                    letters = opt[1:]
                    for j, ch in enumerate(letters):
                        layout_env = layout_env or "-" + ch in chdir
                        if name == "env" and ch == "S":
                            split_value = letters[j + 1:] or (words.pop(0) if words else "")
                            break
                        if "-" + ch in takes_value:
                            if j == len(letters) - 1 and words:
                                words.pop(0)
                            break
                if split_value is not None:
                    try:
                        words = shlex.split(split_value) + words
                    except ValueError:
                        words = (["git"] if re.search(r"\bgit\b", split_value) else []) + words
                    break
        else:
            break
    while words and words[-1] in CLOSERS:
        words.pop()
    if words and words[-1].endswith((")", "}")) and not words[-1].startswith("$"):
        words[-1] = words[-1].rstrip(")}")
        if not words[-1]:
            words.pop()
    return words, layout_env


def resolve_dir(here, target):
    """Return the folder a cd/-C target names, or None when it cannot be known without running the shell."""
    if target is None or target.startswith("-") or "$" in target or "`" in target or re.match(r"^~[^/]", target):
        return None
    if os.name == "nt":
        m = re.match(r"^/([A-Za-z])(/.*)?$", target)
        if m:
            target = m.group(1) + ":" + (m.group(2) or "/")
    target = os.path.expanduser(target)
    if not os.path.isabs(target) and here is None:
        return None
    return os.path.normpath(os.path.join(here or "", target))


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


def git_run_dir(tokens, here):
    """Return the directory git runs in, or None when -C, --git-dir, or --work-tree make it unclear."""
    i = 1
    while i < len(tokens):
        tok = tokens[i]
        if tok in ("--git-dir", "--work-tree") or tok.startswith(("--git-dir=", "--work-tree=")):
            return None
        if tok == "-C" and i + 1 < len(tokens):
            here = resolve_dir(here, tokens[i + 1])
            i += 2
            continue
        if tok in GIT_OPTS_WITH_ARG:
            i += 2
            continue
        if tok.startswith("-") and tok != "--":
            i += 1
            continue
        break
    return here


def commit_mode(rest):
    """How `git commit` builds what it commits: 'index', 'all' (-a), 'include' (-i paths), or 'only' (paths, -o)."""
    flags, paths, i = set(), False, 0
    while i < len(rest):
        tok = rest[i]
        if tok == "--":
            paths = paths or i + 1 < len(rest)
            break
        if tok.startswith("--"):
            name = tok.split("=", 1)[0]
            if name == "--all":
                flags.add("a")
            elif name == "--include":
                flags.add("i")
            elif name == "--only":
                flags.add("o")
            elif name == "--pathspec-from-file":
                paths = True
            i += 2 if (name in COMMIT_LONG_WITH_ARG or name == "--pathspec-from-file") and "=" not in tok else 1
            continue
        if tok.startswith("-") and len(tok) > 1:
            body = tok[1:]
            for j, ch in enumerate(body):
                if ch in "aio":
                    flags.add(ch)
                if ch in COMMIT_SHORT_ATTACHED:
                    break
                if ch in COMMIT_SHORT_WITH_ARG:
                    if j == len(body) - 1:
                        i += 1
                    break
            i += 1
            continue
        paths = True
        i += 1
    if "a" in flags:
        return "all"
    if paths or "o" in flags:
        return "include" if "i" in flags else "only"
    return "include" if "i" in flags else "index"


def changed_paths(git):
    """Paths with staged, unstaged, or untracked changes, from `git status --porcelain -z`."""
    out = git("status", "--porcelain=v1", "-z", "--untracked-files=all").stdout
    items, paths, i = out.split("\0"), [], 0
    while i < len(items):
        entry = items[i]
        if len(entry) > 3:
            paths.append(entry[3:])
            if entry[0] in "RC":
                i += 1
                if i < len(items) and items[i]:
                    paths.append(items[i])
        i += 1
    return paths


def check_commit(rest, where, after_change):
    """Decide a commit: deny a code commit whose HEAD and staged tree have no pre-commit-gate receipt.

    where: directory git runs in, or None when it is unclear. after_change: an earlier part of the
    same command may change the index or files before this commit runs.
    """
    if any(tok in ("-h", "--help", "--dry-run") for tok in rest):
        return None, ""
    hook = os.path.expanduser(os.environ.get(GATE_HOOK_ENV) or DEFAULT_GATE_HOOK)
    sh = shutil.which("sh")
    if not (sh and os.path.isfile(hook)):
        return None, ""
    if where is None or not os.path.isdir(where):
        return "ask", "git-guard: cannot tell which repository this commit uses, so its pre-commit-gate receipt is unchecked; confirm before running."
    deadline = time.monotonic() + CHECK_SECONDS

    env = dict(os.environ, GIT_OPTIONAL_LOCKS="0")  # read-only: no index refresh in the user's repo

    def run(argv, **kw):
        return subprocess.run(argv, capture_output=True, text=True, env=env,
                              timeout=max(0.1, deadline - time.monotonic()), **kw)

    def git(*args):
        return run(["git", "-C", where, *args])

    try:
        if git("rev-parse", "--git-dir").returncode != 0:
            return None, ""
        if git("config", "--bool", "pre-commit-gate.enforce").stdout.strip() == "false":
            return None, ""
        if not any(not DOCS_PATH.search(p) for p in changed_paths(git)):
            return None, ""
        if after_change:
            return "deny", (
                "git-guard: run `git commit` as its own command. An earlier part of this command can change "
                "what gets committed after the pre-commit-gate receipt is checked. Stage first, run the gate, then commit."
            )
        mode = commit_mode(rest)
        if mode == "only":
            return "deny", (
                "git-guard: a commit limited to paths (`git commit <paths>` or `-o`) skips part of the staged change "
                "that the pre-commit-gate judged. Stage exactly the change, then run plain `git commit`."
            )
        if mode in ("all", "include") and git("diff", "--quiet", "--ignore-submodules=none").returncode != 0:
            return "deny", (
                "git-guard: this commit would take working-tree edits that the pre-commit-gate did not judge. "
                "Stage the change with `git add <paths>`, run the pre-commit-gate skill on it, then run plain `git commit`."
            )
        gate = run([sh, hook], cwd=where)
    except (OSError, subprocess.SubprocessError):
        return "ask", "git-guard: the pre-commit-gate receipt check did not finish; confirm before committing."
    if gate.returncode == 0:
        return None, ""
    detail = " ".join(gate.stderr.split()) or "pre-commit-gate: no gate receipt for this staged change."
    return "deny", "git-guard: " + detail


SHELL_OPTS_WITH_ARG = {"-o", "+o", "-O", "+O", "--rcfile", "--init-file"}


def shell_script(tokens):
    """Return the script of `sh -c SCRIPT` (also -lc, `-o pipefail -c`, `-c -- SCRIPT`), or None."""
    has_c, i = False, 1
    while i < len(tokens):
        tok = tokens[i]
        if tok in SHELL_OPTS_WITH_ARG:
            i += 2
            continue
        if tok == "--" or tok.startswith("--"):
            i += 1
            if tok == "--":
                return tokens[i] if has_c and i < len(tokens) else None
            continue
        if re.fullmatch(r"[-+][a-zA-Z]+", tok):
            has_c = has_c or (tok[0] == "-" and "c" in tok)
            i += 1
            continue
        return tok if has_c else None
    return None


def decide(command, cwd=""):
    """Return (decision, reason); decision is 'deny', 'ask', or None."""
    if not re.search(r"\bgit\b", command):
        return None, ""
    return judge(command, cwd)[0]


def judge(command, cwd="", unknown_dir=False, changed_before=False):
    """Return ((decision, reason), changed): changed is True when the command may change files or the index."""
    rank = {"deny": 2, "ask": 1, None: 0}
    best = (None, "")
    here = None if unknown_dir else (cwd or os.getcwd())
    subshells, pushed = [], []
    after_change = changed_before
    for seg in split_segments(command):
        if not seg.strip():
            continue
        decision, reason = None, ""
        try:
            raw = shlex.split(seg)
        except ValueError:
            raw = None
            if unparsed_git_risk(seg):
                decision, reason = "ask", "git-guard: cannot parse this git command to check it; confirm before running."
            after_change = True
        if raw:
            opens = len(raw[0]) - len(raw[0].lstrip("("))
            closes = len(raw[-1]) - len(raw[-1].rstrip(")")) if not raw[-1].startswith("$") else 0
            subshells.extend([here] * opens)
            tokens, layout_env = program_words(without_redirections(raw))
            redirects_out = any(re.match(r"^(?:\d*|&)>", t) for t in raw)
            prog = os.path.basename(tokens[0]) if tokens else ""
            if prog == "cd":
                here = resolve_dir(here, tokens[1]) if len(tokens) > 1 else os.path.expanduser("~")
            elif prog == "pushd":
                pushed.append(here)
                here = resolve_dir(here, tokens[1] if len(tokens) > 1 else None)
            elif prog == "popd":
                here = pushed.pop() if pushed else None
            elif prog in SHELLS and shell_script(tokens) is not None:
                (decision, reason), inner_changed = judge(shell_script(tokens), here or "", here is None, after_change)
                after_change = after_change or inner_changed or redirects_out
            elif prog != "git" and prog not in READ_ONLY_PROGRAMS and "git" in [os.path.basename(t) for t in tokens[1:]]:
                # An unknown program or wrapper shape hands the rest to git: judge it as git in an unknown folder.
                at = [os.path.basename(t) for t in tokens].index("git", 1)
                decision, reason = judge_git(tokens[at:], None, True, after_change)
                after_change = True
            elif prog == "git":
                decision, reason = judge_git(tokens, here, layout_env, after_change)
                sub = (strip_git_global_opts(tokens) or [""])[0]
                if sub not in READ_ONLY_GIT or redirects_out:
                    after_change = True
            elif tokens and (prog not in READ_ONLY_PROGRAMS or redirects_out):
                after_change = True
            for _ in range(closes):
                if subshells:
                    here = subshells.pop()
        if rank[decision] > rank[best[0]]:
            best = (decision, reason)
    return best, after_change


def judge_git(tokens, here, layout_env, after_change):
    """Decide one git command; tokens[0] is git."""
    args = strip_git_global_opts(tokens)
    sub = args[0] if args else ""
    rest = args[1:]
    resumes = sub in CONTINUE_COMMITS and ("--continue" in rest or (sub == "am" and ("--resolved" in rest or "-r" in rest)))
    if COMMIT_GATE and (sub == "commit" or resumes):
        where = None if layout_env else git_run_dir(tokens, here)
        return check_commit(rest if sub == "commit" else [], where, after_change)
    return decide_git(args)


def main():
    raw = sys.stdin.read().strip()
    if not raw:
        return
    data = json.loads(raw)
    if data.get("tool_name") != "Bash":
        return
    command = (data.get("tool_input") or {}).get("command", "")
    try:
        decision, reason = decide(command, data.get("cwd") or os.getcwd())
    except Exception as exc:  # a parser failure must not let a git command run unchecked
        if not re.search(r"\bgit\b", command):
            return
        decision, reason = "ask", f"git-guard: could not check this git command ({type(exc).__name__}); confirm before running."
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
