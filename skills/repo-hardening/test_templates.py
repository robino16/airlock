"""Run: python3 skills/repo-hardening/test_templates.py

Runs the local check scripts in a temporary repository, with stand-ins for bun, uv and docker.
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

    def command(self, target):
        return ["bash", str(self.script), target]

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

    def passes(self, target, **env):
        done = subprocess.run(self.command(target), env={**self.env, **env}, capture_output=True, text=True)
        self.assertIn(done.returncode, (0, 1), done.stderr)
        self.assertIn("All checks passed" if done.returncode == 0 else "FAILED:", done.stdout, done.stderr)
        return done.returncode == 0

    def test_vulnerabilities_only_warn(self):
        self.assertTrue(self.passes("frontend", PROD="1", DEV="1"))

    def test_malware_always_blocks(self):
        self.assertFalse(self.passes("frontend", DEV="1", REPORT='{"x":[{"cwe":["CWE-506"]}]}'))
        self.assertTrue(self.passes("frontend", DEV="1", REPORT='{"x":[{"cwe":["CWE-94"]}]}'))

    def test_no_docker(self):
        self.assertTrue(self.passes("all"))
        self.assertFalse(self.log.exists())


@unittest.skipUnless(shutil.which("pwsh"), "PowerShell is not installed")
class RunChecksPowerShell(RunChecks):
    source = "RunChecks.ps1"

    def command(self, target):
        return ["pwsh", "-NoProfile", "-File", str(self.script), target]


@unittest.skipIf(os.name == "nt" or not shutil.which("pwsh"), "needs PowerShell and shell stand-ins")
class RunTrivyScan(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        base = pathlib.Path(temporary.name)
        self.repo, tools, self.tmp = base / "repo", base / "tools", base / "tmp"
        for folder in (self.repo / "scripts", tools, self.tmp):
            folder.mkdir(parents=True)
        self.log = base / "docker.log"
        (tools / "docker").write_text('#!/bin/sh\necho "$*" >> "$DOCKER_LOG"\n[ "$1" = run ] && exit "${TRIVY_EXIT:-0}"\nexit 0\n')
        (tools / "docker").chmod(0o755)
        shutil.copy(TEMPLATES / "RunTrivyScan.ps1", self.repo / "scripts")
        subprocess.run(["git", "-C", str(self.repo), "init", "-q"], check=True)
        self.env = {**os.environ, "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}", "DOCKER_LOG": str(self.log), "TMPDIR": str(self.tmp)}

    def scan(self, *args, **env):
        script = self.repo / "scripts" / "RunTrivyScan.ps1"
        return subprocess.run(["pwsh", "-NoProfile", "-File", str(script), *args], env={**self.env, **env}, capture_output=True, text=True)

    def test_scans_archive_without_socket_and_cleans_up(self):
        self.assertEqual(self.scan("-Build").returncode, 0)
        calls = self.log.read_text()
        self.assertIn("build --tag app:scan", calls)
        self.assertIn("save app:scan", calls)
        self.assertIn("--input /scan/image.tar", calls)
        self.assertNotIn("docker.sock", calls)
        self.assertEqual(list(self.tmp.iterdir()), [])

    def test_finding_fails(self):
        self.assertEqual(self.scan(TRIVY_EXIT="1").returncode, 1)
        self.assertNotIn("build", self.log.read_text())
        self.assertEqual(list(self.tmp.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
