#!/usr/bin/env node
/**
 * Antigravity CLI (agy) PreToolUse guard for `run_command`.
 * Installed to ~/.gemini/config/hooks/agy-destructive-guard.mjs and wired in
 * ~/.gemini/config/hooks.json.
 *
 * Brings full Claude Code guardrail parity to Antigravity:
 * - rm / rmdir / unlink outside /tmp, /private/tmp, $TMPDIR -> deny (temp-only -> allow)
 * - git push --force / -f / +protected without --force-with-lease -> deny
 * - git reset --hard, git clean -f, git checkout ., git restore ., git branch -D -> force_ask
 * - sudo / doas & catastrophic OS commands (chmod 777, chown, dd, mkfs*, fdisk, shutdown, reboot) -> deny
 * - shell writes / redirects targeting ~/.ssh or agy/claude/codex settings/hooks/rules -> deny
 *
 * Output adheres strictly to Antigravity's protojson PreToolUse schema:
 *   {"decision": "allow"|"deny"|"ask"|"force_ask", "reason": "..."}
 * Note: Antigravity requires an explicit `decision` on PreToolUse; `{}` is treated as a deny.
 * Emitting `{"decision": "ask"}` defers to normal permission evaluation (honoring
 * `toolPermission: "always-proceed"` and settings.json rules), while `"force_ask"` always prompts.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const RM_CMDS = new Set(["rm", "rmdir", "unlink"]);
const WRAPPERS = new Set(["command", "builtin", "env", "nice", "nohup", "time", "rtk"]);
const PRIV_ESCALATION = new Set(["sudo", "doas"]);
const CATASTROPHIC_CMDS = new Set(["chown", "dd", "fdisk", "shutdown", "reboot", "halt", "poweroff"]);
const GIT_OPTS_WITH_ARG = new Set(["-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path"]);

const PROTECTED_REL_PATHS = [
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
];

function safeRealpath(p) {
  try {
    return fs.realpathSync(p);
  } catch {
    const parent = path.dirname(p);
    if (parent && parent !== p) {
      return path.join(safeRealpath(parent), path.basename(p));
    }
    return path.resolve(p);
  }
}

export function splitSegments(command) {
  const segs = [];
  let buf = "";
  let quote = null;
  let escaped = false;
  for (let i = 0; i < command.length; i++) {
    const ch = command[i];
    if (escaped) {
      buf += ch;
      escaped = false;
      continue;
    }
    if (quote === "'") {
      buf += ch;
      if (ch === "'") quote = null;
      continue;
    }
    if (quote === '"') {
      buf += ch;
      if (ch === "\\") escaped = true;
      else if (ch === '"') quote = null;
      continue;
    }
    if (ch === "\\") {
      buf += ch;
      escaped = true;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      buf += ch;
      continue;
    }
    if (ch === ";" || ch === "\n") {
      segs.push(buf);
      buf = "";
      continue;
    }
    if ((ch === "&" || ch === "|") && command[i + 1] === ch) {
      segs.push(buf);
      buf = "";
      i++;
      continue;
    }
    if (ch === "|") {
      segs.push(buf);
      buf = "";
      continue;
    }
    buf += ch;
  }
  if (buf) segs.push(buf);
  return segs;
}

export function tokenize(seg) {
  const tokens = [];
  let cur = "";
  let inToken = false;
  let quote = null;
  let escaped = false;
  for (let i = 0; i < seg.length; i++) {
    const ch = seg[i];
    if (escaped) {
      cur += ch;
      inToken = true;
      escaped = false;
      continue;
    }
    if (quote === "'") {
      if (ch === "'") quote = null;
      else cur += ch;
      inToken = true;
      continue;
    }
    if (quote === '"') {
      if (ch === "\\") escaped = true;
      else if (ch === '"') quote = null;
      else cur += ch;
      inToken = true;
      continue;
    }
    if (ch === "\\") {
      escaped = true;
      inToken = true;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      inToken = true;
      continue;
    }
    if (ch === "#" && !inToken) {
      break;
    }
    if (/\s/.test(ch)) {
      if (inToken) {
        tokens.push(cur);
        cur = "";
        inToken = false;
      }
      continue;
    }
    cur += ch;
    inToken = true;
  }
  if (quote !== null) {
    throw new Error("unterminated quote");
  }
  if (inToken) tokens.push(cur);
  return tokens;
}

function expandPath(rawArg, cwd, home, tmpdir) {
  let arg = rawArg.trim().replace(/^['"]|['"]$/g, "");
  if (!arg) return "";
  arg = arg
    .replaceAll("${TMPDIR}", tmpdir)
    .replaceAll("$TMPDIR", tmpdir)
    .replaceAll("${HOME}", home)
    .replaceAll("$HOME", home);
  if (arg === "~") arg = home;
  else if (arg.startsWith("~/")) arg = path.join(home, arg.slice(2));
  const abs = path.isAbsolute(arg) ? arg : path.join(cwd, arg);
  return path.normalize(abs);
}

function getTmpRoots(tmpdir) {
  return ["/tmp", "/private/tmp", tmpdir].map((p) => safeRealpath(p));
}

function underTmp(targetPath, tmpRoots) {
  const real = safeRealpath(targetPath);
  for (const root of tmpRoots) {
    const prefix = root.replace(/\/+$/, "") + "/";
    if (real.startsWith(prefix)) {
      const first = real.slice(prefix.length).split("/")[0];
      return Boolean(first) && !/[*?\[]/.test(first);
    }
  }
  return false;
}

function getProtectedRoots(home) {
  const realHome = safeRealpath(home);
  return PROTECTED_REL_PATHS.map((rel) => path.normalize(path.join(realHome, rel)));
}

function isProtected(targetPath, roots) {
  if (!targetPath) return false;
  const real = safeRealpath(targetPath);
  return roots.some((root) => real === root || real.startsWith(root + path.sep));
}

function destTargetsForCmd(cmd, args) {
  if (cmd === "cp" || cmd === "mv" || cmd === "install" || cmd === "ln") {
    const targets = [];
    const positionals = [];
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      if ((a === "-t" || a === "--target-directory") && i + 1 < args.length) {
        targets.push(args[++i]);
        continue;
      }
      if (a.startsWith("--target-directory=")) {
        targets.push(a.slice("--target-directory=".length));
        continue;
      }
      if (a.startsWith("-")) continue;
      positionals.push(a);
    }
    if (targets.length) return targets;
    return positionals.length ? [positionals[positionals.length - 1]] : [];
  }
  if (cmd === "tee" || cmd === "touch" || cmd === "truncate" || cmd === "chmod") {
    return args.filter((a) => !a.startsWith("-"));
  }
  if (cmd === "sed") {
    const hasInplace = args.some((a) => a === "-i" || a.startsWith("-i") || a.startsWith("--in-place"));
    if (!hasInplace) return [];
    const positionals = [];
    let skipNext = false;
    for (const a of args) {
      if (skipNext) {
        skipNext = false;
        continue;
      }
      if (a === "-e" || a === "-f") {
        skipNext = true;
        continue;
      }
      if (a.startsWith("-")) continue;
      positionals.push(a);
    }
    return positionals.length > 1 ? positionals.slice(1) : positionals;
  }
  if (cmd === "perl") {
    const hasInplace = args.some(
      (a) => a === "-i" || a.startsWith("-i") || (a.startsWith("-") && !a.startsWith("--") && a.slice(1).includes("i")),
    );
    if (!hasInplace) return [];
    return args.filter((a) => !a.startsWith("-"));
  }
  return [];
}

function stripGitGlobalOpts(tokens) {
  let i = 1;
  while (i < tokens.length) {
    const tok = tokens[i];
    if (GIT_OPTS_WITH_ARG.has(tok)) {
      i += 2;
      continue;
    }
    let matchedPrefix = false;
    for (const opt of GIT_OPTS_WITH_ARG) {
      if (tok.startsWith(opt + "=")) {
        matchedPrefix = true;
        break;
      }
    }
    if (matchedPrefix) {
      i += 1;
      continue;
    }
    if (tok.startsWith("-") && tok !== "--") {
      i += 1;
      continue;
    }
    return tokens.slice(i);
  }
  return [];
}

function hasShortFlag(flags, ch) {
  return flags.some((tok) => tok.startsWith("-") && !tok.startsWith("--") && tok.slice(1).includes(ch));
}

function decideGit(args) {
  if (!args.length) return null;
  const [sub, ...rest] = args;

  if (sub === "push") {
    const hasLease = rest.some((t) => t === "--force-with-lease" || t.startsWith("--force-with-lease="));
    const hasForce = rest.includes("--force") || hasShortFlag(rest, "f");
    const plusRefs = rest.filter((t) => !t.startsWith("-") && t.startsWith("+"));
    if ((hasForce || plusRefs.length > 0) && !hasLease) {
      const protectedRef = rest.some((t) => /(?:^|:|\+)(main|master)$/.test(t) || t === "main" || t === "master");
      if (protectedRef || hasForce) {
        return {
          decision: "deny",
          reason:
            "git-guard: unleased force push is blocked; use `--force-with-lease` on a feature branch or confirm explicitly.",
        };
      }
    }
    return null;
  }

  if (sub === "reset" && rest.includes("--hard")) {
    return {
      decision: "force_ask",
      reason: "git-guard: `git reset --hard` discards uncommitted changes; confirm before running.",
    };
  }
  if (sub === "clean" && (rest.includes("--force") || hasShortFlag(rest, "f"))) {
    return {
      decision: "force_ask",
      reason: "git-guard: `git clean -f` deletes untracked files permanently; confirm before running.",
    };
  }
  if (sub === "checkout") {
    const ddIdx = rest.indexOf("--");
    const afterDd = ddIdx >= 0 ? rest.slice(ddIdx + 1) : [];
    if (rest.includes(".") || (afterDd.length === 1 && afterDd[0] === ".")) {
      return {
        decision: "force_ask",
        reason: "git-guard: `git checkout .` overwrites working-tree changes; confirm before running.",
      };
    }
  }
  if (sub === "restore" && rest.includes(".")) {
    return {
      decision: "force_ask",
      reason: "git-guard: `git restore .` discards working-tree changes; confirm before running.",
    };
  }
  if (sub === "branch" && hasShortFlag(rest, "D")) {
    return {
      decision: "force_ask",
      reason: "git-guard: `git branch -D` force-deletes an unmerged branch; confirm before running.",
    };
  }
  return null;
}

const RANK = { deny: 3, force_ask: 2, ask: 2, allow: 1 };

function findRedirectionTargets(seg) {
  // Scan redirection operators only outside quotes so `echo "x > ~/.ssh/id"` does not trigger.
  const targets = [];
  let quote = null;
  let escaped = false;
  let i = 0;
  const n = seg.length;
  while (i < n) {
    const ch = seg[i];
    if (escaped) {
      escaped = false;
      i++;
      continue;
    }
    if (quote === "'") {
      if (ch === "'") quote = null;
      i++;
      continue;
    }
    if (quote === '"') {
      if (ch === "\\") escaped = true;
      else if (ch === '"') quote = null;
      i++;
      continue;
    }
    if (ch === "\\") {
      escaped = true;
      i++;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      i++;
      continue;
    }
    const rest = seg.slice(i);
    const m = rest.match(/^(?:\d?>>|\d?>\||\d?>|&>>|&>|<>)\s*/);
    if (m) {
      i += m[0].length;
      let tok = "";
      let tq = null;
      let tesc = false;
      while (i < n) {
        const c = seg[i];
        if (tesc) {
          tok += c;
          tesc = false;
          i++;
          continue;
        }
        if (tq === "'") {
          if (c === "'") tq = null;
          else tok += c;
          i++;
          continue;
        }
        if (tq === '"') {
          if (c === "\\") tesc = true;
          else if (c === '"') tq = null;
          else tok += c;
          i++;
          continue;
        }
        if (c === "\\") {
          tesc = true;
          i++;
          continue;
        }
        if (c === "'" || c === '"') {
          tq = c;
          i++;
          continue;
        }
        if (/[\s;&|<>]/.test(c)) break;
        tok += c;
        i++;
      }
      if (tok) targets.push(tok);
      continue;
    }
    i++;
  }
  return targets;
}

const SAFE_REDIR_RE = /^(?:\d*(?:>>?|>\||&>>?|<>|<)\s*\/dev\/null|\d*>&\d+|\d*[<>]&-)(?=$|[\s;&|])/;

function stripSafeRedirections(seg) {
  let out = "";
  let quote = null;
  let escaped = false;
  for (let i = 0; i < seg.length; i++) {
    const ch = seg[i];
    if (escaped) {
      out += ch;
      escaped = false;
      continue;
    }
    if (quote === "'") {
      out += ch;
      if (ch === "'") quote = null;
      continue;
    }
    if (quote === '"') {
      out += ch;
      if (ch === "\\") escaped = true;
      else if (ch === '"') quote = null;
      continue;
    }
    if (ch === "\\") {
      out += ch;
      escaped = true;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      out += ch;
      continue;
    }
    if (i === 0 || /\s/.test(seg[i - 1])) {
      const m = seg.slice(i).match(SAFE_REDIR_RE);
      if (m) {
        i += m[0].length - 1;
        continue;
      }
    }
    out += ch;
  }
  return out;
}

function extractRmTargets(args) {
  const targets = [];
  let afterDd = false;
  for (const tok of args) {
    if (!afterDd && tok === "--") {
      afterDd = true;
      continue;
    }
    if (!afterDd && tok.startsWith("-")) {
      continue;
    }
    targets.push(tok);
  }
  return targets;
}

export function decide(command, opts = {}) {
  const home = opts.home || os.homedir();
  const tmpdir = opts.tmpdir || process.env.TMPDIR || "/tmp";
  let cwd = opts.cwd || process.cwd();
  const tmpRoots = getTmpRoots(tmpdir);
  const protectedRoots = getProtectedRoots(home);

  let best = null;
  const pick = (cand) => {
    if (!cand) return;
    if (!best || RANK[cand.decision] > RANK[best.decision]) best = cand;
  };

  let onlyRm = true;
  let sawRm = false;

  for (const seg of splitSegments(command)) {
    if (!seg.trim()) continue;

    for (const target of findRedirectionTargets(seg)) {
      const resolved = expandPath(target, cwd, home, tmpdir);
      if (isProtected(resolved, protectedRoots)) {
        return {
          decision: "deny",
          reason: `agy-destructive-guard: shell redirection to protected path '${target}' is blocked.`,
        };
      }
    }

    let tokens;
    try {
      tokens = tokenize(seg);
    } catch {
      if (/(^|\s)(rm|rmdir|unlink)\s/.test(seg)) {
        return {
          decision: "deny",
          reason: "rm-guard: could not parse the rm command; run a plain `rm <temp path>`.",
        };
      }
      onlyRm = false;
      continue;
    }

    while (tokens.length && (WRAPPERS.has(tokens[0]) || /^\w+=/.test(tokens[0]))) {
      tokens.shift();
    }
    if (!tokens.length) continue;

    const cmd = path.basename(tokens[0]);
    const rest = tokens.slice(1);

    if (cmd === "cd" && rest.length) {
      cwd = expandPath(rest[0], cwd, home, tmpdir);
      continue;
    }

    if (PRIV_ESCALATION.has(cmd)) {
      return {
        decision: "deny",
        reason: `agy-destructive-guard: '${cmd}' is blocked by portable security policy.`,
      };
    }

    if (CATASTROPHIC_CMDS.has(cmd) || cmd.startsWith("mkfs")) {
      return {
        decision: "deny",
        reason: `agy-destructive-guard: catastrophic OS command '${cmd}' is blocked by portable policy.`,
      };
    }

    if (cmd === "chmod" && rest.some((a) => a === "777" || a === "0777")) {
      return {
        decision: "deny",
        reason: "agy-destructive-guard: 'chmod 777' is blocked by portable security policy.",
      };
    }

    for (const target of destTargetsForCmd(cmd, rest)) {
      const resolved = expandPath(target, cwd, home, tmpdir);
      if (isProtected(resolved, protectedRoots)) {
        return {
          decision: "deny",
          reason: `agy-destructive-guard: '${cmd}' targeting protected path '${target}' is blocked.`,
        };
      }
    }

    if (RM_CMDS.has(cmd)) {
      sawRm = true;
      let rmTokens;
      try {
        rmTokens = tokenize(stripSafeRedirections(seg));
      } catch {
        return {
          decision: "deny",
          reason: "rm-guard: could not parse the rm command; run a plain `rm <temp path>`.",
        };
      }
      while (rmTokens.length && (WRAPPERS.has(rmTokens[0]) || /^\w+=/.test(rmTokens[0]))) {
        rmTokens.shift();
      }
      const targets = extractRmTargets(rmTokens.slice(1));
      if (!targets.length) {
        return { decision: "deny", reason: "rm-guard: rm without a target." };
      }
      for (const t of targets) {
        const cleaned = t.replaceAll("${TMPDIR}", "").replaceAll("$TMPDIR", "");
        if (/[`$]/.test(cleaned)) {
          return {
            decision: "deny",
            reason: `rm-guard: '${t}' uses shell expansion; spell out the temp path.`,
          };
        }
        const resolved = expandPath(t, cwd, home, tmpdir);
        if (!underTmp(resolved, tmpRoots)) {
          return {
            decision: "deny",
            reason: `rm-guard: '${t}' is outside /tmp, /private/tmp and $TMPDIR. rm is allowed only for temp scratch; use 'git rm' for tracked files or ask the user.`,
          };
        }
      }
      continue;
    }

    onlyRm = false;

    if (cmd === "git") {
      pick(decideGit(stripGitGlobalOpts(tokens)));
    }
  }

  if (best) return best;
  if (sawRm && onlyRm) {
    return { decision: "allow", reason: "rm-guard: temp-dir cleanup" };
  }
  return { decision: "ask" };
}

async function main() {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) {
    process.stdout.write('{"decision":"ask"}\n');
    return;
  }
  let payload;
  try {
    payload = JSON.parse(raw);
  } catch {
    process.stdout.write('{"decision":"ask"}\n');
    return;
  }
  const toolName = payload?.toolCall?.name;
  if (toolName && toolName !== "run_command") {
    process.stdout.write('{"decision":"ask"}\n');
    return;
  }
  const cmd = payload?.toolCall?.args?.CommandLine || "";
  if (!cmd) {
    process.stdout.write('{"decision":"ask"}\n');
    return;
  }
  const result = decide(cmd, { cwd: payload.cwd || process.cwd() });
  process.stdout.write(JSON.stringify(result) + "\n");
}

const isMain = (() => {
  if (!process.argv[1]) return false;
  try {
    return fs.realpathSync(fileURLToPath(import.meta.url)) === fs.realpathSync(path.resolve(process.argv[1]));
  } catch {
    return false;
  }
})();

if (isMain) {
  main();
}
