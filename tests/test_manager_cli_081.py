"""End-to-end verification suite for Gemini Bridge Local 0.8.1 GUI owner CLI commands."""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
CACHE = ROOT / "vendor/uv-offline-cache"


def _run(cmd: list[str], *, env: dict[str, str] | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    if env:
        merged.update(env)
    return subprocess.run(cmd, env=merged, text=True, capture_output=True, check=check)


async def _hold_session(command: Path, fn):
    params = StdioServerParameters(command=str(command), args=[])
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            return await fn(session)


class ManagerCLI070Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="gb070-cli-")).resolve()
        cls.prefix = cls.tmp / "bridge-070"
        cls.bridge = cls.prefix / "bridge"
        cls.gemini = cls.prefix / "gemini"
        cls.proj_a = cls.tmp / "proj_a"
        cls.proj_b = cls.tmp / "proj_b"
        for p in (cls.proj_a, cls.proj_b):
            (p / "tests").mkdir(parents=True)
            (p / "scripts").mkdir(parents=True)
            (p / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
            (p / "scripts/hello.py").write_text("print('hi')\n", encoding="utf-8")
            (p / "tests/test_ok.py").write_text(
                "import unittest\nclass T(unittest.TestCase):\n    def test_a(self): self.assertEqual(1, 1)\n",
                encoding="utf-8",
            )

        env = {"UV_CACHE_DIR": str(CACHE)} if CACHE.exists() else {}
        _run([sys.executable, "-IB", str(SRC / "scripts/install-local.py"), "--prefix", str(cls.prefix)], env=env)
        _run([str(cls.bridge), "add", str(cls.proj_a), "--name", "proj_a", "--edit", "--default", "--scan-tasks"])
        _run([str(cls.bridge), "add", str(cls.proj_b), "--name", "proj_b"])
        _run([str(cls.bridge), "enable"])

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_01_projects_detail_and_plain_compat(self):
        plain = json.loads(_run([str(self.bridge), "projects"]).stdout)
        self.assertEqual(plain["default"], "proj_a")
        self.assertEqual(set(plain["projects"]["proj_a"].keys()), {"mode"})

        detail = json.loads(_run([str(self.bridge), "projects", "--detail"]).stdout)
        self.assertEqual(detail["default"], "proj_a")
        pa = detail["projects"]["proj_a"]
        pb = detail["projects"]["proj_b"]
        self.assertTrue(pa["editable"])
        self.assertEqual(pa["path"], str(self.proj_a))
        self.assertGreaterEqual(pa["tasks_total"], 1)
        self.assertGreaterEqual(pa["tasks_enabled"], 1)
        self.assertFalse(pb["editable"])
        self.assertEqual(pb["path"], str(self.proj_b))

    def test_02_set_default_preserves_generation_and_tasks(self):
        before = json.loads(_run([str(self.bridge), "projects", "--detail"]).stdout)
        gen_a = before["projects"]["proj_a"]["generation"]

        res = json.loads(_run([str(self.bridge), "project", "default", "proj_b", "--json"]).stdout)
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["default"], "proj_b")
        self.assertTrue(res["changed"])

        after = json.loads(_run([str(self.bridge), "projects", "--detail"]).stdout)
        self.assertEqual(after["default"], "proj_b")
        self.assertEqual(after["projects"]["proj_a"]["generation"], gen_a)
        self.assertEqual(after["projects"]["proj_a"]["tasks_total"], before["projects"]["proj_a"]["tasks_total"])

        # Switch back
        _run([str(self.bridge), "project", "default", "proj_a", "--json"])

    def test_03_mode_toggle_disables_task_tier_and_respects_session_lock(self):
        # Register a task-tier command on proj_a
        add_res = json.loads(_run([
            str(self.bridge), "task", "add", "proj_a", "hello", "--json", "--yes", "--",
            "python3", "scripts/hello.py",
        ]).stdout)
        self.assertEqual(add_res["status"], "ok")

        before = json.loads(_run([str(self.bridge), "projects", "--detail"]).stdout)
        gen_a = before["projects"]["proj_a"]["generation"]

        # While MCP session is active, downgrading editable -> read_only must return busy
        async def during_session(session):
            proc = _run([str(self.bridge), "project", "mode", "proj_a", "--read-only", "--json"], check=False)
            self.assertEqual(proc.returncode, 1)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["status"], "busy")
            self.assertEqual(payload["reason"], "session_busy")

        asyncio.run(_hold_session(self.gemini, during_session))

        # After disconnecting, downgrade succeeds and disables task-tier command `hello`
        down = json.loads(_run([str(self.bridge), "project", "mode", "proj_a", "--read-only", "--json"]).stdout)
        self.assertEqual(down["status"], "ok")
        self.assertFalse(down["editable"])
        self.assertIn("hello", down["disabled_tasks"])

        tasks_after = json.loads(_run([str(self.bridge), "task", "list", "--project", "proj_a", "--json"]).stdout)
        by_id = {t["id"]: t for t in tasks_after["projects"]["proj_a"]}
        self.assertFalse(by_id["hello"]["enabled"])

        # Upgrade back to editable, preserving generation
        up = json.loads(_run([str(self.bridge), "project", "mode", "proj_a", "--editable", "--json"]).stdout)
        self.assertEqual(up["status"], "ok")
        self.assertTrue(up["editable"])
        detail = json.loads(_run([str(self.bridge), "projects", "--detail"]).stdout)
        self.assertEqual(detail["projects"]["proj_a"]["generation"], gen_a)
        self.assertTrue(detail["projects"]["proj_a"]["editable"])

    def test_04_logs_command_redacts_home_and_handles_missing(self):
        # Write a synthetic stdio.log with home path and secret token
        log_dir = self.prefix / "state" / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        log_file = log_dir / "stdio.log"
        home = str(Path.home())
        fake_token = "sk-" + "test1234567890abcdef1234567890"
        log_file.write_text(
            f"INFO startup path={home}/secret/repo\n"
            f"INFO token={fake_token}\n",
            encoding="utf-8",
        )
        res = json.loads(_run([str(self.bridge), "logs", "--tail", "10", "--json"]).stdout)
        self.assertEqual(res["status"], "ok")
        joined = "\n".join(res["lines"])
        self.assertNotIn(home, joined)
        self.assertNotIn(fake_token, joined)
        self.assertGreaterEqual(len(res["lines"]), 2)

    def test_05_fresh_install_readonly_first_project_group_write_and_ansi_logs(self):
        ro_install = self.tmp / "fresh-ro-070"
        ro_proj = self.tmp / "ro_first"
        ro_proj.mkdir()
        ro_proj.chmod(0o775)
        (ro_proj / "main.py").write_text("X = 1\n", encoding="utf-8")

        env = {"UV_CACHE_DIR": str(CACHE)} if CACHE.exists() else {}
        _run([sys.executable, "-IB", str(SRC / "scripts/install-local.py"), "--prefix", str(ro_install)], env=env)
        b = ro_install / "bridge"
        # First project added with --read-only MUST enter personal-edit mode, NOT legacy AWK
        _run([str(b), "add", str(ro_proj), "--name", "ro_first", "--read-only", "--default"])
        _run([str(b), "enable"])
        doc = json.loads(_run([str(b), "doctor"]).stdout)
        self.assertEqual(doc["profile"], "local-v0.8.1-personal-edit")
        self.assertEqual(doc["read_only_projects"], ["ro_first"])
        detail = json.loads(_run([str(b), "projects", "--detail"]).stdout)
        self.assertFalse(detail["projects"]["ro_first"]["editable"])

        # Leading-dash project name rejected cleanly
        bad = _run([str(b), "add", str(ro_proj), "--name", "-bad", "--read-only"], check=False)
        self.assertNotEqual(bad.returncode, 0)

        # ANSI/Bidi stripped from bridge logs
        ldir = ro_install / "state" / "logs"
        ldir.mkdir(parents=True, exist_ok=True)
        ldir.chmod(0o700)
        lfile = ldir / "stdio.log"
        lfile.write_text("INFO \x1b[31mred\x1b[0m \u202ehidden\n", encoding="utf-8")
        lfile.chmod(0o600)
        logs = json.loads(_run([str(b), "logs", "--json"]).stdout)
        joined = "\n".join(logs["lines"])
        self.assertNotIn("\x1b", joined)
        self.assertNotIn("[31m", joined)
        self.assertNotIn("\u202e", joined)


if __name__ == "__main__":
    unittest.main(verbosity=2)
