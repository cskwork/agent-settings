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
                "permissions": {"allow": ["Bash(local-tool:*)"], "deny": ["Bash(custom:*)"]},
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
            cmds = [h["command"] for e in claude["hooks"]["PreToolUse"] for h in e.get("hooks", [])]
            self.assertTrue(any("rtk hook claude" in c for c in cmds))
            self.assertTrue(any("rm-guard.py" in c for c in cmds))
            self.assertTrue(any("git-guard.py" in c for c in cmds))
            self.assertTrue(any("path-guard.py" in c for c in cmds))

            # Verify Codex updated portable keys while preserving secrets/projects/default.rules/rtk.
            toml = (home / ".codex/config.toml").read_text()
            self.assertIn('model = "gpt-6.2-sol"', toml)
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
                'model = "gpt-6.2-sol"\n'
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
            self.assertIn('model = "gpt-6.2-sol"', codex_out)
            self.assertIn("network_access = true", codex_out)
            self.assertNotIn("CONTEXT7_API_KEY", codex_out)
            self.assertNotIn("sample-proj", codex_out)


if __name__ == "__main__":
    unittest.main()
