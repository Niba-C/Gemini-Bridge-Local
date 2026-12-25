"""End-to-end verification suite for Gemini Bridge Local 0.6.1 Personal Edit Mode."""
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

from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
CACHE = ROOT / "vendor/uv-offline-cache"


def _run(cmd, *, env=None, check=True):
    merged = os.environ.copy()
    if env:
        merged.update(env)
    res = subprocess.run(cmd, text=True, capture_output=True, env=merged)
    if check and res.returncode != 0:
        raise AssertionError(f"Command {cmd} failed ({res.returncode}):\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
    return res


def _call_json(result):
    if getattr(result, "structuredContent", None) is not None:
        return result.structuredContent
    text = "".join(getattr(c, "text", "") for c in result.content)
    return json.loads(text)


async def _mcp_session(launcher: Path, actions):
    params = StdioServerParameters(command=str(launcher), args=[])
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            return await actions(session)


class PersonalEdit060Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="gbl-060-e2e-")).resolve()
        cls.prefix = cls.tmp / "install"
        cls.proj = cls.tmp / "demo_app"
        cls.ro_proj = cls.tmp / "readonly_ref"
        cls.sentinel = cls.tmp / "outside_sentinel.txt"
        cls.sentinel.write_text("DO_NOT_TOUCH\n", encoding="utf-8")

        # Build an unfamiliar multi-language project (Python + TS + Markdown + YAML + JSON)
        (cls.proj / "src" / "billing").mkdir(parents=True, mode=0o755)
        (cls.proj / "web").mkdir(parents=True, mode=0o755)
        (cls.proj / "config").mkdir(parents=True, mode=0o755)
        (cls.proj / "src" / "billing" / "calc.py").write_text(
            "def compute_fee(amount: int) -> int:\n"
            "    return amount * 2\n",
            encoding="utf-8",
        )
        (cls.proj / "src" / "billing" / "api.py").write_text(
            "from .calc import compute_fee\n\n"
            "def quote(amount: int) -> int:\n"
            "    return compute_fee(amount)\n",
            encoding="utf-8",
        )
        (cls.proj / "web" / "pricing.ts").write_text(
            "export function showFee(x: number): number {\n"
            "  return x * 2;\n"
            "}\n",
            encoding="utf-8",
        )
        (cls.proj / "config" / "app.yaml").write_text(
            "service: demo\nrate: 2\n",
            encoding="utf-8",
        )
        (cls.proj / "README.md").write_text(
            "# Demo App\n\nInitial version.\n",
            encoding="utf-8",
        )
        (cls.proj / ".env").write_text("SECRET_KEY=super-secret-value\n", encoding="utf-8")

        # Initialize git repo so git_read and workspace_status git summary are exercised
        _run(["/usr/bin/git", "-C", str(cls.proj), "init", "-q"])
        _run(["/usr/bin/git", "-C", str(cls.proj), "config", "user.email", "test@example.com"])
        _run(["/usr/bin/git", "-C", str(cls.proj), "config", "user.name", "Test User"])
        _run(["/usr/bin/git", "-C", str(cls.proj), "add", "README.md", "src", "web", "config"])
        _run(["/usr/bin/git", "-C", str(cls.proj), "commit", "-q", "-m", "init"])

        # Separate read-only reference project
        cls.ro_proj.mkdir(mode=0o755)
        (cls.ro_proj / "notes.md").write_text("Read only reference.\n", encoding="utf-8")

        # Install 0.6.0 offline from source using local cache
        env = {"UV_CACHE_DIR": str(CACHE)} if CACHE.exists() else {}
        res = _run([sys.executable, "-IB", str(SRC / "scripts/install-local.py"),
                    "--prefix", str(cls.prefix)], env=env)
        assert "Installed" in res.stdout, res.stderr

        cls.bridge = cls.prefix / "bridge"
        cls.gemini = cls.prefix / "gemini"

        # Register editable project + read-only project, then enable
        _run([str(cls.bridge), "add", str(cls.proj), "--name", "demo_app", "--edit", "--default"])
        _run([str(cls.bridge), "add", str(cls.ro_proj), "--name", "readonly_ref"])
        _run([str(cls.bridge), "enable"])

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_01_cli_doctor_projects_and_catalog(self):
        doc = json.loads(_run([str(self.bridge), "doctor"]).stdout)
        self.assertEqual(doc["local_version"], "0.8.1")
        self.assertEqual(doc["profile"], "local-v0.8.1-personal-edit")
        self.assertTrue(doc["ready"])
        self.assertEqual(doc["editable_projects"], ["demo_app"])
        self.assertEqual(doc["read_only_projects"], ["readonly_ref"])

        projs = json.loads(_run([str(self.bridge), "projects"]).stdout)
        self.assertEqual(projs["default"], "demo_app")
        self.assertEqual(projs["projects"]["demo_app"]["mode"], "editable")
        self.assertEqual(projs["projects"]["readonly_ref"]["mode"], "read_only")

        cmd_out = _run([str(self.bridge), "command"]).stdout.strip()
        self.assertEqual(Path(cmd_out), self.gemini)

        async def check(session):
            tools = await session.list_tools()
            names = {t.name for t in tools.tools}
            # Must expose full v0.4 read/search/analysis/git + v0.5 edit tools
            for expected in (
                "workspace_status", "read_project_file", "list_project_files",
                "search_project_files", "git_read", "read_files", "search_code",
                "project_overview", "search_many", "code_outline", "check_project_syntax",
                "diagnose_project",
                "prepare_project_changes", "apply_project_change", "inspect_project_changes",
                "inspect_toolchain", "list_project_tasks", "run_project_check", "run_project_task",
            ):
                self.assertIn(expected, names)
            self.assertEqual(len(names), 20)
            # Must NOT expose legacy mutation bypasses or shell/task execution
            for forbidden in ("write_project_file", "apply_project_patch", "run_task", "cancel_task"):
                self.assertNotIn(forbidden, names)

            ws = _call_json(await session.call_tool("workspace_status", {}))
            self.assertEqual(ws["project"], "demo_app")
            self.assertTrue(ws["editable"])
            self.assertEqual(ws["editable_projects"], ["demo_app"])
            self.assertEqual(ws["read_only_projects"], ["readonly_ref"])
            self.assertIsNotNone(ws["head"])

        asyncio.run(_mcp_session(self.gemini, check))

    def test_02_generic_multifile_patch_mkdir_create_and_cross_session_inspect(self):
        async def run_edit(session):
            # 1. Read files via v0.4 read_files to get SHA-256
            read_res = _call_json(await session.call_tool("read_files", {
                "project": "demo_app",
                "items": [
                    {"path": "src/billing/calc.py"},
                    {"path": "src/billing/api.py"},
                    {"path": "web/pricing.ts"},
                    {"path": "config/app.yaml"},
                ],
            }))
            shas = {item["path"]: item["sha256"] for item in read_res["items"]}

            # 2. Prepare mixed plan: 3 patches (.py, .ts, .yaml) + nested mkdir + nested create (.md)
            prep = _call_json(await session.call_tool("prepare_project_changes", {
                "project": "demo_app",
                "changes": [
                    {
                        "kind": "patch",
                        "path": "src/billing/calc.py",
                        "expected_sha256": shas["src/billing/calc.py"],
                        "edits": [{"old_text": "return amount * 2", "new_text": "return amount * 3"}],
                    },
                    {
                        "kind": "patch",
                        "path": "config/app.yaml",
                        "expected_sha256": shas["config/app.yaml"],
                        "edits": [{"old_text": "rate: 2", "new_text": "rate: 3"}],
                    },
                    {
                        "kind": "mkdir",
                        "path": "docs",
                    },
                    {
                        "kind": "create",
                        "path": "docs/CHANGELOG.md",
                        "content": "# Changelog\n\n- Updated rate from 2 to 3.\n",
                    },
                ],
            }))
            self.assertEqual(prep["status"], "draft", prep)
            self.assertEqual(prep["step_count"], 4)
            self.assertEqual(prep["change_count"], 4)
            pid = prep["plan_id"]

            # 3. Negative checks: tampered display_text & out-of-order step 1 before step 0
            bad_display = dict(prep["items"][0]["apply_args"], display_text="FAKE DIFF")
            r_bad = _call_json(await session.call_tool("apply_project_change", bad_display))
            self.assertEqual(r_bad["status"], "rejected")
            self.assertEqual(r_bad["reason"], "step_mismatch")

            r_ooo = _call_json(await session.call_tool("apply_project_change", prep["items"][1]["apply_args"]))
            self.assertEqual(r_ooo["status"], "rejected")
            self.assertEqual(r_ooo["reason"], "wrong_step")

            # 4. Apply all 4 steps in order using apply_args / next_apply_args
            args = prep["items"][0]["apply_args"]
            for idx in range(4):
                res = _call_json(await session.call_tool("apply_project_change", args))
                self.assertEqual(res["status"], "written_verified", res)
                self.assertTrue(res["verified"])
                self.assertEqual(res["index"], idx)
                if idx < 3:
                    self.assertEqual(res["next_index"], idx + 1)
                    args = res["next_apply_args"]
                else:
                    self.assertIsNone(res["next_index"])

            # 5. Replay step 0 must be idempotent without re-writing
            replay = _call_json(await session.call_tool("apply_project_change", prep["items"][0]["apply_args"]))
            self.assertEqual(replay["status"], "written_verified")

            # 6. Static syntax check via v0.4 tool
            syn = _call_json(await session.call_tool("check_project_syntax", {
                "project": "demo_app",
                "files": [{"path": "src/billing/calc.py", "format": "python"}],
            }))
            self.assertEqual(syn["files"][0]["status"], "parsed", syn)
            return pid

        plan_id = asyncio.run(_mcp_session(self.gemini, run_edit))

        # Verify actual files on disk
        self.assertIn("amount * 3", (self.proj / "src/billing/calc.py").read_text())
        self.assertIn("rate: 3", (self.proj / "config/app.yaml").read_text())
        self.assertEqual((self.proj / "docs/CHANGELOG.md").read_text(),
                         "# Changelog\n\n- Updated rate from 2 to 3.\n")
        self.assertEqual(self.sentinel.read_text(), "DO_NOT_TOUCH\n")

        # 7. Cross-session inspect from a brand new MCP process
        async def check_other_session(session):
            insp = _call_json(await session.call_tool("inspect_project_changes", {
                "project": "demo_app",
                "plan_id": plan_id,
            }))
            self.assertEqual(insp["status"], "ok")
            self.assertEqual(insp["plan_state"], "written_verified")
            self.assertEqual(insp["verified_count"], 4)
            self.assertTrue(all(it["current"] == "matches_after" for it in insp["items"]))

        asyncio.run(_mcp_session(self.gemini, check_other_session))

        # 8. Owner CLI changes list / show / restore preview (U0 read-only)
        ch_list = json.loads(_run([str(self.bridge), "changes", "list"]).stdout)
        self.assertEqual(ch_list["status"], "ok")
        self.assertEqual(len(ch_list["plans"]), 1)
        self.assertEqual(ch_list["plans"][0]["plan_id"], plan_id)

        preview = json.loads(_run([str(self.bridge), "restore", "preview", plan_id, "0"]).stdout)
        self.assertEqual(preview["status"], "preview", preview)
        self.assertTrue(preview["read_only"])
        self.assertIn("-    return amount * 3", preview["diff"])
        self.assertIn("+    return amount * 2", preview["diff"])
        # Confirm file was NOT modified by restore preview
        self.assertIn("amount * 3", (self.proj / "src/billing/calc.py").read_text())

    def test_03_readonly_project_and_security_refusals(self):
        async def check(session):
            # Read-only project allows reading
            r = _call_json(await session.call_tool("read_files", {
                "project": "readonly_ref",
                "items": [{"path": "notes.md"}],
            }))
            self.assertTrue(r["items"][0]["ok"], r)
            sha = r["items"][0]["sha256"]

            # Read-only project refuses prepare_project_changes
            p = _call_json(await session.call_tool("prepare_project_changes", {
                "project": "readonly_ref",
                "changes": [{
                    "kind": "patch", "path": "notes.md", "expected_sha256": sha,
                    "edits": [{"old_text": "Read only", "new_text": "Modified"}],
                }],
            }))
            self.assertEqual(p["status"], "rejected")
            self.assertEqual(p["reason"], "project_read_only")

            # Sensitive .env refusal
            p_env = _call_json(await session.call_tool("prepare_project_changes", {
                "project": "demo_app",
                "changes": [{
                    "kind": "patch", "path": ".env", "expected_sha256": "0" * 64,
                    "edits": [{"old_text": "SECRET", "new_text": "X"}],
                }],
            }))
            self.assertEqual(p_env["status"], "rejected")

            # Quarantine xattr refusal (macOS)
            if sys.platform == "darwin":
                qfile = self.proj / "quarantined.txt"
                qfile.write_text("hello\n", encoding="utf-8")
                _run(["/usr/bin/xattr", "-w", "com.apple.quarantine", "0081;00000000;Safari;", str(qfile)])
                r_q = _call_json(await session.call_tool("read_files", {
                    "project": "demo_app",
                    "items": [{"path": "quarantined.txt"}],
                }))
                p_q = _call_json(await session.call_tool("prepare_project_changes", {
                    "project": "demo_app",
                    "changes": [{
                        "kind": "patch", "path": "quarantined.txt",
                        "expected_sha256": r_q["items"][0]["sha256"],
                        "edits": [{"old_text": "hello", "new_text": "world"}],
                    }],
                }))
                self.assertEqual(p_q["status"], "rejected")
                self.assertEqual(p_q["reason"], "metadata_unsupported")
                qfile.unlink()

        asyncio.run(_mcp_session(self.gemini, check))

    def test_04_multi_plan_auto_archive_and_external_conflict(self):
        async def run_flow(session):
            r = _call_json(await session.call_tool("read_files", {
                "project": "demo_app",
                "items": [{"path": "README.md"}, {"path": "web/pricing.ts"}],
            }))
            shas = {it["path"]: it["sha256"] for it in r["items"]}

            # Plan A: 2 steps, apply only step 0, leave step 1 unattempted (simulating user denial)
            p_a = _call_json(await session.call_tool("prepare_project_changes", {
                "project": "demo_app",
                "changes": [
                    {"kind": "patch", "path": "README.md", "expected_sha256": shas["README.md"],
                     "edits": [{"old_text": "Initial version.", "new_text": "Version 0.6.0."}]},
                    {"kind": "patch", "path": "web/pricing.ts", "expected_sha256": shas["web/pricing.ts"],
                     "edits": [{"old_text": "return x * 2;", "new_text": "return x * 99;"}]},
                ],
            }))
            self.assertEqual(p_a["status"], "draft")
            res0 = _call_json(await session.call_tool("apply_project_change", p_a["items"][0]["apply_args"]))
            self.assertEqual(res0["status"], "written_verified")

            # Now test that a FAILED prepare (wrong SHA) does NOT prematurely close Plan A!
            bad_prep = _call_json(await session.call_tool("prepare_project_changes", {
                "project": "demo_app",
                "changes": [
                    {"kind": "patch", "path": "web/pricing.ts", "expected_sha256": "0" * 64,
                     "edits": [{"old_text": "return x * 2;", "new_text": "return x * 3;"}]},
                ],
            }))
            self.assertEqual(bad_prep["status"], "rejected")
            insp_a = _call_json(await session.call_tool("inspect_project_changes", {
                "project": "demo_app", "plan_id": p_a["plan_id"],
            }))
            self.assertEqual(insp_a["plan_state"], "partial", insp_a)

            # Now user starts a brand new valid Plan B without manually closing Plan A in terminal
            p_b = _call_json(await session.call_tool("prepare_project_changes", {
                "project": "demo_app",
                "changes": [
                    {"kind": "patch", "path": "web/pricing.ts", "expected_sha256": shas["web/pricing.ts"],
                     "edits": [{"old_text": "return x * 2;", "new_text": "return x * 3;"}]},
                ],
            }))
            self.assertEqual(p_b["status"], "draft", p_b)

            # Old Plan A step 1 MUST now be permanently closed_unattempted and cannot be applied
            old_step1 = _call_json(await session.call_tool("apply_project_change", p_a["items"][1]["apply_args"]))
            self.assertEqual(old_step1["status"], "closed_unattempted")

            # Simulate external editor modifying web/pricing.ts before Plan B is applied
            (self.proj / "web/pricing.ts").write_text(
                "export function showFee(x: number): number {\n  return x * 42; // external edit\n}\n",
                encoding="utf-8",
            )
            conflict = _call_json(await session.call_tool("apply_project_change", p_b["items"][0]["apply_args"]))
            self.assertEqual(conflict["status"], "conflict")
            # External edit MUST be preserved intact
            self.assertIn("return x * 42; // external edit", (self.proj / "web/pricing.ts").read_text())

        asyncio.run(_mcp_session(self.gemini, run_flow))

    def test_05_non_ascii_chinese_patch_and_create(self):
        async def run_cjk(session):
            r = _call_json(await session.call_tool("read_files", {
                "project": "demo_app",
                "items": [{"path": "README.md"}],
            }))
            sha = r["items"][0]["sha256"]
            prep = _call_json(await session.call_tool("prepare_project_changes", {
                "project": "demo_app",
                "changes": [
                    {"kind": "patch", "path": "README.md", "expected_sha256": sha,
                     "edits": [{"old_text": "Version 0.6.0.", "new_text": "版本 0.6.0（中文支持验证 ✅）。"}]},
                    {"kind": "create", "path": "docs/说明.md",
                     "content": "# 中文说明\n\n支持中文路径与中文内容编辑。\n"},
                ],
            }))
            self.assertEqual(prep["status"], "draft", prep)
            r0 = _call_json(await session.call_tool("apply_project_change", prep["items"][0]["apply_args"]))
            self.assertEqual(r0["status"], "written_verified", r0)
            r1 = _call_json(await session.call_tool("apply_project_change", r0["next_apply_args"]))
            self.assertEqual(r1["status"], "written_verified", r1)

        asyncio.run(_mcp_session(self.gemini, run_cjk))
        self.assertIn("版本 0.6.0（中文支持验证 ✅）。", (self.proj / "README.md").read_text(encoding="utf-8"))
        self.assertIn("支持中文路径与中文内容编辑。", (self.proj / "docs/说明.md").read_text(encoding="utf-8"))

    def test_05b_optional_sha_explicit_nulls_and_helpful_validation(self):
        async def run_nulls(session):
            # Invalid patch (missing edits, passed content) should return a helpful hint, not opaque error
            bad = await session.call_tool("prepare_project_changes", {
                "project": "demo_app",
                "changes": [{"kind": "patch", "path": "README.md", "content": "wrong"}],
            })
            self.assertTrue(bad.isError)
            self.assertIn("edits", bad.content[0].text)

            # Gemini-style payload: patch without expected_sha256, explicit nulls on unused fields
            prep = _call_json(await session.call_tool("prepare_project_changes", {
                "project": "demo_app",
                "changes": [
                    {
                        "kind": "patch",
                        "path": "README.md",
                        "expected_sha256": None,
                        "content": None,
                        "edits": [{
                            "old_text": "版本 0.6.0（中文支持验证 ✅）。",
                            "new_text": "版本 0.6.0（免手传 SHA + 显式 null 验证 ✅）。",
                            "start_line": None,
                            "end_line": None,
                        }],
                    },
                    {
                        "kind": "mkdir",
                        "path": "notes",
                        "expected_sha256": None,
                        "edits": None,
                        "content": None,
                    },
                    {
                        "kind": "create",
                        "path": "notes/ok.md",
                        "expected_sha256": None,
                        "edits": None,
                        "content": "# OK\n",
                    },
                ],
            }))
            self.assertEqual(prep["status"], "draft", prep)
            self.assertEqual(prep["change_count"], 3)
            r0 = _call_json(await session.call_tool("apply_project_change", prep["items"][0]["apply_args"]))
            self.assertEqual(r0["status"], "written_verified", r0)
            r1 = _call_json(await session.call_tool("apply_project_change", r0["next_apply_args"]))
            self.assertEqual(r1["status"], "written_verified", r1)
            r2 = _call_json(await session.call_tool("apply_project_change", r1["next_apply_args"]))
            self.assertEqual(r2["status"], "written_verified", r2)

        asyncio.run(_mcp_session(self.gemini, run_nulls))
        self.assertIn("免手传 SHA + 显式 null 验证 ✅", (self.proj / "README.md").read_text(encoding="utf-8"))
        self.assertEqual((self.proj / "notes/ok.md").read_text(encoding="utf-8"), "# OK\n")

    def test_05c_optimized_search_many_boundaries(self):
        (self.proj / ".gitignore").write_text("ignored_secret.py\n", encoding="utf-8")
        (self.proj / "ignored_secret.py").write_text("NEEDLE_ONLY_IN_IGNORED = 1\n", encoding="utf-8")
        (self.proj / ".env").write_text("NEEDLE_ONLY_IN_ENV=secret\n", encoding="utf-8")
        (self.proj / "bin_blob.dat").write_bytes(b"\x00\x01\x02NEEDLE_IN_BIN")

        async def run_search(session):
            res = _call_json(await session.call_tool("search_many", {
                "project": "demo_app",
                "queries": ["showFee", "NEEDLE_ONLY_IN_IGNORED", "NEEDLE_ONLY_IN_ENV", "NEEDLE_IN_BIN"],
                "mode": "blocks",
                "case_sensitive": False,
                "context": 1,
            }))
            self.assertEqual(res["queries"][0]["status"], "matched", res)
            self.assertEqual(res["queries"][1]["matches_seen"], 0, res)
            self.assertEqual(res["queries"][2]["matches_seen"], 0, res)
            self.assertEqual(res["queries"][3]["matches_seen"], 0, res)
            self.assertGreaterEqual(res["skipped"], 1, res)
            self.assertTrue(len(res["blocks"]) >= 1, res)

        try:
            asyncio.run(_mcp_session(self.gemini, run_search))
        finally:
            for name in (".gitignore", "ignored_secret.py", ".env", "bin_blob.dat"):
                (self.proj / name).unlink(missing_ok=True)

    def test_05d_relaxed_usability_features(self):
        import stat
        # 1. Executable 0o755 script + group-writable 0o664 file + harmless macOS xattr
        scripts_dir = self.proj / "scripts"
        scripts_dir.mkdir(mode=0o755)
        sh_file = scripts_dir / "deploy.sh"
        sh_file.write_text("#!/bin/sh\necho old\n", encoding="utf-8")
        os.chmod(sh_file, 0o755)

        gw_file = self.proj / "config.ini"
        gw_file.write_text("[app]\nmode=dev\n", encoding="utf-8")
        os.chmod(gw_file, 0o664)
        if sys.platform == "darwin":
            _run(["xattr", "-w", "com.apple.TextEncoding", "utf-8;134217984", str(gw_file)])

        async def run_usability(session):
            # Patch 0o755 script, 0o664+TextEncoding file, create .gitignore, and 2-level nested mkdir .github/workflows/ci.yml
            prep = _call_json(await session.call_tool("prepare_project_changes", {
                "project": "demo_app",
                "changes": [
                    {"kind": "patch", "path": "scripts/deploy.sh",
                     "edits": [{"old_text": "echo old", "new_text": "echo new"}]},
                    {"kind": "patch", "path": "config.ini",
                     "edits": [{"old_text": "mode=dev", "new_text": "mode=prod"}]},
                    {"kind": "create", "path": ".gitignore", "content": "*.pyc\n__pycache__/\n"},
                    {"kind": "mkdir", "path": ".github"},
                    {"kind": "mkdir", "path": ".github/workflows"},
                    {"kind": "create", "path": ".github/workflows/ci.yml", "content": "name: CI\non: [push]\n"},
                ],
            }))
            self.assertEqual(prep["status"], "draft", prep)
            self.assertEqual(prep["change_count"], 6)

            next_args = prep["items"][0]["apply_args"]
            for step_i in range(6):
                res = _call_json(await session.call_tool("apply_project_change", next_args))
                self.assertEqual(res["status"], "written_verified", (step_i, res))
                next_args = res.get("next_apply_args")
            self.assertIsNone(next_args)

            # Verify dangerous dotfiles / wrong-kind dotfiles are STILL blocked
            for bad_change in (
                {"kind": "create", "path": ".env", "content": "SECRET=1\n"},
                {"kind": "mkdir", "path": ".gitignore"},
                {"kind": "create", "path": ".github", "content": "nope\n"},
                {"kind": "create", "path": "CLAUDE.md", "content": "override\n"},
            ):
                rej = _call_json(await session.call_tool("prepare_project_changes", {
                    "project": "demo_app", "changes": [bad_change],
                }))
                self.assertEqual(rej["status"], "rejected", (bad_change, rej))

        asyncio.run(_mcp_session(self.gemini, run_usability))

        # Check disk results & permissions
        self.assertIn("echo new", sh_file.read_text(encoding="utf-8"))
        self.assertEqual(stat.S_IMODE(sh_file.stat().st_mode), 0o755)
        self.assertIn("mode=prod", gw_file.read_text(encoding="utf-8"))
        self.assertEqual(stat.S_IMODE((self.proj / ".github").stat().st_mode), 0o755)
        self.assertEqual(stat.S_IMODE((self.proj / ".github/workflows").stat().st_mode), 0o755)
        self.assertEqual(stat.S_IMODE((self.proj / ".github/workflows/ci.yml").stat().st_mode), 0o644)
        self.assertEqual(stat.S_IMODE((self.proj / ".gitignore").stat().st_mode), 0o644)

        # Test offline bridge changes prune & verify ledger continues working afterwards
        pruned = json.loads(_run([str(self.bridge), "changes", "prune", "--project", "demo_app"]).stdout)
        self.assertEqual(pruned["status"], "ok", pruned)
        self.assertGreaterEqual(pruned["pruned_plans"], 1)
        listed = json.loads(_run([str(self.bridge), "changes", "list", "--project", "demo_app"]).stdout)
        self.assertEqual(listed["plans"], [])

        async def post_prune(session):
            # Test H1: .gitignore >200 lines and self-ignoring .* rejected cleanly at prepare
            gi_201 = _call_json(await session.call_tool("prepare_project_changes", {
                "project": "demo_app",
                "changes": [{"kind": "create", "path": "scripts/.gitignore",
                             "content": "".join(f"f{i}.tmp\n" for i in range(205))}],
            }))
            self.assertEqual(gi_201["status"], "rejected", gi_201)
            self.assertEqual(gi_201["reason"], "ignore_unavailable", gi_201)

            gi_self = _call_json(await session.call_tool("prepare_project_changes", {
                "project": "demo_app",
                "changes": [{"kind": "patch", "path": ".gitignore",
                             "edits": [{"old_text": "*.pyc\n", "new_text": ".*\n"}]}],
            }))
            self.assertEqual(gi_self["status"], "rejected", gi_self)
            self.assertEqual(gi_self["reason"], "ignore_unavailable", gi_self)

            # Test L2 (expected_matches=None) + 3-level nested mkdir + inspect_project_changes
            p2 = _call_json(await session.call_tool("prepare_project_changes", {
                "project": "demo_app",
                "changes": [
                    {"kind": "patch", "path": "config.ini",
                     "edits": [{"old_text": "mode=prod", "new_text": "mode=release", "expected_matches": None}]},
                    {"kind": "mkdir", "path": "deep"},
                    {"kind": "mkdir", "path": "deep/sub"},
                    {"kind": "mkdir", "path": "deep/sub/leaf"},
                    {"kind": "create", "path": "deep/sub/leaf/note.md", "content": "# Deep\n"},
                ],
            }))
            self.assertEqual(p2["status"], "draft", p2)
            na = p2["items"][0]["apply_args"]
            for _ in range(5):
                r2 = _call_json(await session.call_tool("apply_project_change", na))
                self.assertEqual(r2["status"], "written_verified", r2)
                na = r2.get("next_apply_args")
            insp = _call_json(await session.call_tool("inspect_project_changes", {
                "project": "demo_app", "plan_id": p2["plan_id"],
            }))
            self.assertEqual(insp["status"], "ok", insp)
            self.assertEqual(insp["verified_count"], 5, insp)

            # Test M2: top-level ~file.py skipped by search_many (consistent with read_files)
            tilde = self.proj / "~tilde.py"
            tilde.write_text("TILDE_ONLY_TOKEN = 1\n", encoding="utf-8")
            try:
                sm = _call_json(await session.call_tool("search_many", {
                    "project": "demo_app", "queries": ["TILDE_ONLY_TOKEN"],
                }))
                self.assertEqual(sm["queries"][0]["matches_seen"], 0, sm)
            finally:
                tilde.unlink(missing_ok=True)

        asyncio.run(_mcp_session(self.gemini, post_prune))
        self.assertIn("mode=release", gw_file.read_text(encoding="utf-8"))
        self.assertEqual((self.proj / "deep/sub/leaf/note.md").read_text(encoding="utf-8"), "# Deep\n")

    def test_06_disable_blocks_and_reenable_restores(self):
        _run([str(self.bridge), "disable"])
        doc = json.loads(_run([str(self.bridge), "doctor"], check=False).stdout)
        self.assertFalse(doc["enabled"])
        self.assertFalse(doc["ready"])
        # Starting gemini launcher while disabled must fail
        proc = _run([str(self.gemini)], check=False)
        self.assertNotEqual(proc.returncode, 0)

        # Re-enable restores immediately
        _run([str(self.bridge), "enable"])
        doc2 = json.loads(_run([str(self.bridge), "doctor"]).stdout)
        self.assertTrue(doc2["ready"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
