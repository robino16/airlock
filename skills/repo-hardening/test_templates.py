"""Run: python3 skills/repo-hardening/test_templates.py

Runs the check scripts in a temporary repository, with stand-ins for bun, uv and docker.
"""

import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

TEMPLATES = pathlib.Path(__file__).resolve().parent / "templates"
STUBS = {
    "bun": """case "$*" in
  "audit --json") echo "$REPORT"; [ -z "$REPORT" ] ;;
  "audit --production") exit "${PROD:-0}" ;;
  audit) exit "${DEV:-0}" ;;
esac""",
    "uv": "exit 0",
    "docker": 'echo "$*" >> "$DOCKER_LOG"',
}


@unittest.skipIf(os.name == "nt", "the stand-ins are shell scripts")
class RunChecks(unittest.TestCase):
    source = "run-checks.sh"

    def command(self, target, base):
        return ["bash", str(self.script), target, *([base] if base else [])]

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.repo, tools = pathlib.Path(temporary.name, "repo"), pathlib.Path(temporary.name, "tools")
        self.log = pathlib.Path(temporary.name, "docker.log")
        tools.mkdir()
        for name, body in STUBS.items():
            (tools / name).write_text(f"#!/bin/sh\n{body}\n")
            (tools / name).chmod(0o755)
        self.env = {**os.environ, "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}", "DOCKER_LOG": str(self.log)}
        for folder in ("scripts", "be", "fe"):
            (self.repo / folder).mkdir(parents=True)
        self.script = self.repo / "scripts" / self.source
        text = (TEMPLATES / self.source).read_text("utf-8")
        self.script.write_text(text.replace("<BACKEND_DIR>", "be").replace("<FRONTEND_DIR>", "fe"))
        (self.repo / "fe/bun.lock").write_text("1")
        self.git("init", "-q")
        self.commit()

    def git(self, *args):
        subprocess.run(["git", "-C", str(self.repo), *args], check=True, capture_output=True)

    def commit(self):
        self.git("add", "-A")
        self.git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "core.hooksPath=/dev/null", "commit", "-qm", "x")

    def passes(self, target, base=None, **env):
        done = subprocess.run(self.command(target, base), env={**self.env, **env}, capture_output=True, text=True)
        self.assertIn(done.returncode, (0, 1), done.stderr)
        self.assertIn("All checks passed" if done.returncode == 0 else "FAILED:", done.stdout, done.stderr)
        return done.returncode == 0

    def test_scheduled_audit(self):
        self.assertTrue(self.passes("audit"))
        self.assertTrue(self.passes("audit", DEV="1"))
        self.assertFalse(self.passes("audit", PROD="1"))

    def test_pull_request_blocks_only_when_packages_changed(self):
        (self.repo / "code.txt").write_text("x")
        self.commit()
        self.assertTrue(self.passes("frontend", "HEAD^1", PROD="1", DEV="1"))
        (self.repo / "fe/bun.lock").write_text("2")
        self.commit()
        self.assertFalse(self.passes("frontend", "HEAD^1", PROD="1"))
        self.assertTrue(self.passes("frontend", "HEAD^1", DEV="1"))
        self.assertFalse(self.passes("frontend", "no-such-commit", PROD="1"))

    def test_malware_always_blocks(self):
        self.assertFalse(self.passes("frontend", DEV="1", REPORT='{"x":[{"cwe":["CWE-506"]}]}'))
        self.assertTrue(self.passes("frontend", DEV="1", REPORT='{"x":[{"cwe":["CWE-94"]}]}'))

    def test_secret_scan_range(self):
        (self.repo / "code.txt").write_text("x")
        self.commit()
        self.assertTrue(self.passes("secrets"))
        self.assertNotIn("--log-opts", self.log.read_text())
        self.assertTrue(self.passes("secrets", "HEAD^1"))
        self.assertIn("--log-opts=HEAD^1..HEAD", self.log.read_text())
        self.log.unlink()
        self.assertFalse(self.passes("secrets", "no-such-commit"))
        self.assertFalse(self.log.exists())


@unittest.skipUnless(shutil.which("pwsh"), "PowerShell is not installed")
class RunChecksPowerShell(RunChecks):
    source = "RunChecks.ps1"

    def command(self, target, base):
        return ["pwsh", "-NoProfile", "-File", str(self.script), target, *(["-Base", base] if base else [])]


if __name__ == "__main__":
    unittest.main()
