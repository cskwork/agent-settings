import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GUARDS = ROOT / "guards"


def run_py_hook(script_name, command, cwd="/tmp", home=None):
    env = os.environ.copy()
    if home:
        env["HOME"] = str(home)
    payload = json.dumps({
        "tool_name": "Bash",
        "tool_input": {"command": command},
        "cwd": str(cwd),
    })
    res = subprocess.run(
        ["python3", str(GUARDS / script_name)],
        input=payload,
        text=True,
        capture_output=True,
        env=env,
        check=True,
    )
    out = res.stdout.strip()
    if not out:
        return None, ""
    parsed = json.loads(out)["hookSpecificOutput"]
    return parsed.get("permissionDecision"), parsed.get("permissionDecisionReason", "")


def run_agy_hook(command, cwd="/tmp", home=None):
    env = os.environ.copy()
    if home:
        env["HOME"] = str(home)
    payload = json.dumps({
        "toolCall": {
            "id": "toolu_test",
            "name": "run_command",
            "args": {"CommandLine": command},
        },
        "cwd": str(cwd),
    })
    res = subprocess.run(
        ["node", str(GUARDS / "agy-destructive-guard.mjs")],
        input=payload,
        text=True,
        capture_output=True,
        env=env,
        check=True,
    )
    parsed = json.loads(res.stdout.strip())
    # Verify strict protojson keys (only decision/reason allowed).
    assert set(parsed.keys()) <= {"decision", "reason"}, f"Unexpected keys: {parsed}"
    return parsed.get("decision"), parsed.get("reason", "")


class TestRmGuardParity(unittest.TestCase):
    def test_tmp_allowed_both(self):
        for cmd in ("rm -rf /tmp/scratch-dir", "cd /tmp/work && rm -rf sub", "rm -f /private/tmp/a/b"):
            py_dec, _ = run_py_hook("rm-guard.py", cmd)
            agy_dec, _ = run_agy_hook(cmd)
            self.assertEqual(py_dec, "allow", cmd)
            self.assertEqual(agy_dec, "allow", cmd)

    def test_outside_tmp_denied_both(self):
        for cmd in (
            "rm -rf /Users/alice/project",
            "rm -fr ~/Documents/foo",
            "rm -rf /tmp/*",
            "rm -rf $FOO/bar",
            "rtk rm -rf ./src",
            "unlink ~/.ssh/id_ed25519",
        ):
            py_dec, _ = run_py_hook("rm-guard.py", cmd, cwd="/Users/alice")
            agy_dec, _ = run_agy_hook(cmd, cwd="/Users/alice")
            self.assertEqual(py_dec, "deny", cmd)
            self.assertEqual(agy_dec, "deny", cmd)

    def test_quoted_rm_in_echo_not_blocked(self):
        cmd = 'echo "do not run rm -rf /"'
        py_dec, _ = run_py_hook("rm-guard.py", cmd)
        agy_dec, _ = run_agy_hook(cmd)
        self.assertIsNone(py_dec)
        self.assertEqual(agy_dec, "ask")

    def test_redirections_and_double_dash_and_grep_pattern(self):
        for cmd in (
            "rm -rf /tmp/scratch-dir 2>/dev/null",
            "rm -f /tmp/scratch-dir/a > /dev/null 2>&1",
            "rm -f -- /tmp/scratch-dir/-dash",
        ):
            py_dec, _ = run_py_hook("rm-guard.py", cmd)
            agy_dec, _ = run_agy_hook(cmd)
            self.assertEqual(py_dec, "allow", cmd)
            self.assertEqual(agy_dec, "allow", cmd)

        py_dec, _ = run_py_hook("rm-guard.py", "rm -f -- -evil", cwd="/Users/alice")
        agy_dec, _ = run_agy_hook("rm -f -- -evil", cwd="/Users/alice")
        self.assertEqual(py_dec, "deny")
        self.assertEqual(agy_dec, "deny")

        # Quoted redirection operator and non-/dev/null file redirection must NOT be stripped/allowed.
        for sneaky in (
            "rm -rf /tmp/scratch '>' /Users/alice/important",
            "rm -rf /tmp/scratch > ./README.md",
        ):
            py_dec, _ = run_py_hook("rm-guard.py", sneaky, cwd="/Users/alice")
            agy_dec, _ = run_agy_hook(sneaky, cwd="/Users/alice")
            self.assertEqual(py_dec, "deny", sneaky)
            self.assertEqual(agy_dec, "deny", sneaky)

        grep_cmd = 'grep -E "foo|rm -rf" app.py'
        py_dec, _ = run_py_hook("rm-guard.py", grep_cmd)
        agy_dec, _ = run_agy_hook(grep_cmd)
        self.assertIsNone(py_dec)
        self.assertEqual(agy_dec, "ask")

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            (home / ".claude").mkdir(parents=True)
            redir_cmd = "rm -rf /tmp/scratch-dir > ~/.claude/settings.json"
            agy_dec, _ = run_agy_hook(redir_cmd, home=home)
            path_dec, _ = run_py_hook("path-guard.py", redir_cmd, home=home)
            self.assertEqual(agy_dec, "deny")
            self.assertEqual(path_dec, "deny")


class TestGitGuardParity(unittest.TestCase):
    def test_unleased_force_push_denied_both(self):
        for cmd in (
            "git push --force origin main",
            "git push origin main --force",
            "git -C /tmp/repo push -f origin dev",
            "git push origin +main",
            "rtk git push -fu origin feature",
        ):
            py_dec, _ = run_py_hook("git-guard.py", cmd)
            agy_dec, _ = run_agy_hook(cmd)
            self.assertEqual(py_dec, "deny", cmd)
            self.assertEqual(agy_dec, "deny", cmd)

    def test_force_with_lease_passes_both(self):
        cmd = "git push --force-with-lease origin feature/x"
        py_dec, _ = run_py_hook("git-guard.py", cmd)
        agy_dec, _ = run_agy_hook(cmd)
        self.assertIsNone(py_dec)
        self.assertEqual(agy_dec, "ask")

    def test_destructive_git_asks_both(self):
        for cmd in (
            "git reset --hard",
            "git -C repo reset --hard HEAD~1",
            "git clean -fd",
            "git checkout .",
            "git checkout -- .",
            "git restore .",
            "git branch -D feature/old",
        ):
            py_dec, _ = run_py_hook("git-guard.py", cmd)
            agy_dec, _ = run_agy_hook(cmd)
            self.assertEqual(py_dec, "ask", cmd)
            self.assertEqual(agy_dec, "force_ask", cmd)

    def test_safe_git_passes_both(self):
        for cmd in ("git status", "git reset --soft HEAD~1", "git branch -d merged", "git commit -m 'git reset --hard'"):
            py_dec, _ = run_py_hook("git-guard.py", cmd)
            agy_dec, _ = run_agy_hook(cmd)
            self.assertIsNone(py_dec, cmd)
            self.assertEqual(agy_dec, "ask", cmd)


class TestPathAndSudoGuardParity(unittest.TestCase):
    def setUp(self):
        self.tmp_home = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp_home.name)
        (self.home / ".ssh").mkdir(parents=True)
        (self.home / ".gemini/config/hooks").mkdir(parents=True)
        (self.home / ".gemini/antigravity-cli").mkdir(parents=True)
        (self.home / ".claude/hooks").mkdir(parents=True)
        (self.home / ".codex/rules").mkdir(parents=True)

    def tearDown(self):
        self.tmp_home.cleanup()

    def test_sudo_and_catastrophic_denied_both(self):
        for cmd in ("sudo ls", "env FOO=1 sudo apt update", "chmod 777 a.sh", "chown root a", "dd if=/dev/zero of=x", "shutdown -h now"):
            py_dec, _ = run_py_hook("path-guard.py", cmd, home=self.home)
            agy_dec, _ = run_agy_hook(cmd, home=self.home)
            self.assertEqual(py_dec, "deny", cmd)
            self.assertEqual(agy_dec, "deny", cmd)

    def test_protected_path_writes_denied_both(self):
        for cmd in (
            "echo key >> ~/.ssh/authorized_keys",
            "cp /tmp/x ~/.gemini/antigravity-cli/settings.json",
            "tee ~/.gemini/config/hooks.json",
            "sed -i '' 's/a/b/' ~/.gemini/config/hooks/agy-destructive-guard.mjs",
            "mv /tmp/s ~/.claude/settings.json",
            "echo x > ~/.codex/config.toml",
            "touch ~/.codex/rules/50-guardrails.rules",
        ):
            py_dec, _ = run_py_hook("path-guard.py", cmd, home=self.home)
            agy_dec, _ = run_agy_hook(cmd, home=self.home)
            self.assertEqual(py_dec, "deny", cmd)
            self.assertEqual(agy_dec, "deny", cmd)

    def test_protected_path_reads_and_quoted_text_allowed(self):
        for cmd in (
            "cat ~/.ssh/id_ed25519.pub",
            "ls -la ~/.ssh",
            'echo "write > ~/.ssh/id_ed25519"',
            "git status",
        ):
            py_dec, _ = run_py_hook("path-guard.py", cmd, home=self.home)
            agy_dec, _ = run_agy_hook(cmd, home=self.home)
            self.assertIsNone(py_dec, cmd)
            self.assertEqual(agy_dec, "ask", cmd)


class TestInstallAndExport(unittest.TestCase):
    def test_install_preserves_local_state_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            # Pre-seed realistic local configs with secrets and local tables.
            (home / ".gemini/config").mkdir(parents=True)
            (home / ".gemini/config/hooks.json").write_text(json.dumps({
                "orca-status": {"Stop": [{"type": "command", "command": "echo orca"}]}
            }))
            (home / ".claude").mkdir(parents=True)
            (home / ".claude/settings.json").write_text(json.dumps({
                "env": {"ANTHROPIC_BASE_URL": "http://127.0.0.1:8787"},
                "enabledPlugins": {"claude-hud@claude-hud": True},
                "permissions": {"allow": ["Bash(local-tool:*)"], "deny": ["Bash(custom:*)", "Write(~/.ssh/**)", "Edit(~/.ssh/**)"]},
                "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "rtk hook claude"}]}]},
            }))
            (home / ".codex/rules").mkdir(parents=True)
            (home / ".codex/rules/default.rules").write_text('prefix_rule(pattern=["docker", "ps"], decision="allow")\n')
            (home / ".codex/config.toml").write_text(
                'model = "old-model"\n'
                'sandbox_mode = "read-only"\n\n'
                '[mcp_servers.context7.env]\n'
                'CONTEXT7_API_KEY = "ctx7sk-example-0000000000000000"\n\n'
                '[projects."/Users/test/repo"]\n'
                'trust_level = "trusted"\n'
            )
            (home / ".codex/hooks.json").write_text(json.dumps({
                "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "rtk hook codex"}]}]}
            }))

            # 1. Dry run must not change files.
            dry = subprocess.run(
                ["bash", str(ROOT / "install.sh"), "--dry-run", "--home", str(home)],
                text=True, capture_output=True, check=True,
            )
            self.assertIn("WOULD", dry.stdout)
            self.assertFalse((home / ".gemini/antigravity-cli/settings.json").exists())

            # 2. Real install.
            res1 = subprocess.run(
                ["bash", str(ROOT / "install.sh"), "--home", str(home)],
                text=True, capture_output=True, check=True,
            )
            self.assertIn("Sync complete.", res1.stdout)

            # Verify agy settings + hooks preserved orca-status.
            agy_settings = json.loads((home / ".gemini/antigravity-cli/settings.json").read_text())
            self.assertTrue(agy_settings["allowNonWorkspaceAccess"])
            self.assertEqual(agy_settings["toolPermission"], "always-proceed")
            self.assertEqual(agy_settings["artifactReviewPolicy"], "always-proceed")
            self.assertIn("write_file(~/.ssh)", agy_settings["permissions"]["deny"])
            self.assertIn("command(git reset --hard)", agy_settings["permissions"]["ask"])
            agy_hooks = json.loads((home / ".gemini/config/hooks.json").read_text())
            self.assertIn("orca-status", agy_hooks)
            self.assertIn("agy-destructive-guard", agy_hooks)

            # Verify Claude kept local env, plugin, rtk hook, and local allowlist while adding guards.
            claude = json.loads((home / ".claude/settings.json").read_text())
            self.assertEqual(claude["env"]["ANTHROPIC_BASE_URL"], "http://127.0.0.1:8787")
            self.assertTrue(claude["enabledPlugins"]["claude-hud@claude-hud"])
            self.assertIn("Bash(local-tool:*)", claude["permissions"]["allow"])
            self.assertIn("Edit(~/.ssh/**)", claude["permissions"]["deny"])
            self.assertIn("Bash(custom:*)", claude["permissions"]["deny"])
            self.assertFalse([x for x in claude["permissions"]["deny"] if x.startswith("Write(")])
            cmds = [h["command"] for e in claude["hooks"]["PreToolUse"] for h in e.get("hooks", [])]
            self.assertTrue(any("rtk hook claude" in c for c in cmds))
            self.assertTrue(any("rm-guard.py" in c for c in cmds))
            self.assertTrue(any("git-guard.py" in c for c in cmds))
            self.assertTrue(any("path-guard.py" in c for c in cmds))

            # Verify Codex updated portable keys while preserving secrets/projects/default.rules/rtk.
            toml = (home / ".codex/config.toml").read_text()
            self.assertIn('model = "gpt-6.3-astra"', toml)
            self.assertIn('sandbox_mode = "workspace-write"', toml)
            self.assertIn('approval_policy = "on-request"', toml)
            self.assertIn("network_access = true", toml)
            self.assertIn('CONTEXT7_API_KEY = "ctx7sk-example-0000000000000000"', toml)
            self.assertIn('[projects."/Users/test/repo"]', toml)
            self.assertIn('docker', (home / ".codex/rules/default.rules").read_text())
            self.assertTrue((home / ".codex/rules/50-guardrails.rules").exists())
            codex_hooks = json.loads((home / ".codex/hooks.json").read_text())
            ccmds = [h["command"] for e in codex_hooks["hooks"]["PreToolUse"] for h in e.get("hooks", [])]
            self.assertTrue(any("rtk hook codex" in c for c in ccmds))
            self.assertTrue(any("rm-guard.py" in c for c in ccmds))
            self.assertTrue(any("git-guard.py" in c for c in ccmds))
            self.assertTrue(any("path-guard.py" in c for c in ccmds))

            # 3. Second install must be 100% idempotent (every line SAME, no new backups).
            res2 = subprocess.run(
                ["bash", str(ROOT / "install.sh"), "--home", str(home)],
                text=True, capture_output=True, check=True,
            )
            self.assertNotIn("MERGED", res2.stdout)
            self.assertNotIn("APPLIED", res2.stdout)
            self.assertNotIn("BACKUP", res2.stdout)

    def test_export_sanitizes_secrets_and_local_state(self):
        import shutil
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo_copy = tmp_path / "repo"
            shutil.copytree(ROOT, repo_copy, ignore=shutil.ignore_patterns(".git", "__pycache__"))
            home = tmp_path / "home"
            (home / ".gemini/antigravity-cli").mkdir(parents=True)
            (home / ".gemini/antigravity-cli/settings.json").write_text(json.dumps({
                "allowNonWorkspaceAccess": True,
                "toolPermission": "always-proceed",
                "artifactReviewPolicy": "always-proceed",
                "localOnlyUiFlag": "drop-me",
                "permissions": {"allow": ["read_file(*)"], "deny": ["write_file(~/.ssh)"], "ask": ["command(sudo)"]},
            }))
            (home / ".claude").mkdir(parents=True)
            (home / ".claude/settings.json").write_text(json.dumps({
                "env": {"ANTHROPIC_API_KEY": "sk-test-000000000000000000000000"},
                "language": "Korean",
                "permissions": {
                    "defaultMode": "auto",
                    "allow": ["Read", "Bash(xcodebuild -exportOptionsPlist /tmp/foo/a.plist)"],
                    "deny": ["Bash(sudo:*)"],
                    "ask": ["Bash(git reset --hard*)"],
                },
            }))
            (home / ".codex/rules").mkdir(parents=True)
            (home / ".codex/config.toml").write_text(
                'model = "gpt-6.3-astra"\n'
                'sandbox_mode = "workspace-write"\n'
                'approval_policy = "on-request"\n\n'
                '[sandbox_workspace_write]\n'
                'network_access = true\n\n'
                '[mcp_servers.context7.env]\n'
                'CONTEXT7_API_KEY = "ctx7sk-example-0000000000000000"\n\n'
                '[projects."/Users/alice/sample-proj"]\n'
                'trust_level = "trusted"\n'
            )
            (home / ".codex/rules/50-guardrails.rules").write_text('prefix_rule(pattern=["sudo"], decision="forbidden")\n')

            subprocess.run(
                ["bash", str(repo_copy / "export.sh"), "--home", str(home)],
                text=True, capture_output=True, check=True,
            )

            agy_out = json.loads((repo_copy / "agy/settings.json").read_text())
            self.assertNotIn("localOnlyUiFlag", agy_out)
            claude_out = json.loads((repo_copy / "claude/settings.portable.json").read_text())
            self.assertNotIn("env", claude_out)
            self.assertEqual(claude_out["permissions"]["allow"], ["Read"])
            codex_out = (repo_copy / "codex/config.portable.toml").read_text()
            self.assertIn('model = "gpt-6.3-astra"', codex_out)
            self.assertIn("network_access = true", codex_out)
            self.assertNotIn("CONTEXT7_API_KEY", codex_out)
            self.assertNotIn("sample-proj", codex_out)


class TestGitGuardCommitGate(unittest.TestCase):
    """git-guard runs the pre-commit-gate hook for commits; a stand-in hook passes when `.git/ok` exists."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        for args in (("init", "-q"), ("config", "user.email", "t@example.com"), ("config", "user.name", "t")):
            self.git(*args)
        (self.repo / "app.py").write_text("print(1)\n")
        self.git("add", "app.py")
        hook = self.tmp / "gate-hook"
        hook.write_text('#!/bin/sh\n[ -f "$(git rev-parse --git-path ok)" ] || { echo "pre-commit-gate: no gate receipt" >&2; exit 1; }\n')
        env = {"PRE_COMMIT_GATE_HOOK": str(hook), "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        self.old_env = {k: os.environ.get(k) for k in env}
        os.environ.update(env)
        self.addCleanup(self.restore_env)

    def restore_env(self):
        for key, value in self.old_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def git(self, *args):
        subprocess.run(["git", "-C", str(self.repo), *args], check=True, capture_output=True)

    def test_commit_without_receipt_is_denied(self):
        dec, reason = run_py_hook("git-guard.py", "git commit -m add", cwd=str(self.repo))
        self.assertEqual(dec, "deny")
        self.assertIn("no gate receipt", reason)

    def test_commit_with_receipt_passes(self):
        (self.repo / ".git" / "ok").write_text("")
        dec, _ = run_py_hook("git-guard.py", f"cd {self.repo} && git commit -m add", cwd=str(self.tmp))
        self.assertIsNone(dec)

    def test_commit_all_with_unstaged_edit_is_denied(self):
        (self.repo / ".git" / "ok").write_text("")
        (self.repo / "app.py").write_text("print(2)\n")
        dec, reason = run_py_hook("git-guard.py", "git commit -am add", cwd=str(self.repo))
        self.assertEqual(dec, "deny")
        self.assertIn("working-tree edits", reason)

    def test_heredoc_message_and_chained_staging_are_checked(self):
        dec, _ = run_py_hook("git-guard.py", "git commit -m \"$(cat <<'EOF'\nfix; a | b\nEOF\n)\"", cwd=str(self.repo))
        self.assertEqual(dec, "deny")
        (self.repo / ".git" / "ok").write_text("")
        dec, reason = run_py_hook("git-guard.py", "git add -A && git commit -m add", cwd=str(self.repo))
        self.assertEqual(dec, "deny")
        self.assertIn("its own command", reason)

    def test_redirections_with_unrelated_edit_pass(self):
        (self.repo / ".git" / "ok").write_text("")
        (self.repo / "other.py").write_text("x = 1\n")
        for cmd in ("git commit -m add 2>&1", "git commit -m add > /dev/null", "git commit -F - <<'EOF'\nit's done\nEOF"):
            dec, _ = run_py_hook("git-guard.py", cmd, cwd=str(self.repo))
            self.assertIsNone(dec, cmd)

    def test_unclear_repository_asks(self):
        for cmd in ('git -C "$REPO" commit -m add', 'cd "$HOME/x" && git commit -m add', "git -C /nonexistent/repo commit -m add"):
            dec, _ = run_py_hook("git-guard.py", cmd, cwd=str(self.tmp))
            self.assertEqual(dec, "ask", cmd)

    def test_apostrophe_in_comment_keeps_push_checked(self):
        dec, _ = run_py_hook("git-guard.py", "git fetch  # what's new\ngit push --force origin main")
        self.assertEqual(dec, "deny")

    def test_codex_copy_skips_commit_gate(self):
        codex_hooks = self.tmp / ".codex" / "hooks"
        codex_hooks.mkdir(parents=True)
        (codex_hooks / "git-guard.py").write_text((GUARDS / "git-guard.py").read_text())
        payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "git commit -m add"}, "cwd": str(self.repo)})
        res = subprocess.run(["python3", str(codex_hooks / "git-guard.py")], input=payload, text=True,
                             capture_output=True, check=True)
        self.assertEqual(res.stdout.strip(), "")


if __name__ == "__main__":
    unittest.main()
