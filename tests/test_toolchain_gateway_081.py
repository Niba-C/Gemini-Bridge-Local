"""Regression & security tests for Gemini Bridge Local v0.8.1 Safe Toolchain Gateway."""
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
PYTHON_BIN = Path.home() / ".local/bin/python3.12"
if not PYTHON_BIN.exists():
    PYTHON_BIN = Path(sys.executable)

sys.path.insert(0, str(SRC / "backend"))
from gemini_bridge import local_personal_tasks as ptasks  # noqa: E402
from gemini_bridge import local_runtime as lrt  # noqa: E402


def _call_json(res):
    if getattr(res, "isError", False):
        raise AssertionError("MCP tool error: " + " ".join(c.text for c in res.content if hasattr(c, "text")))
    if getattr(res, "structuredContent", None) is not None:
        return res.structuredContent
    return json.loads(res.content[0].text)


def _make_fake_exe(bin_dir: Path, name: str, body: str = "#!/bin/sh\necho fake-tool 1.2.3\n") -> Path:
    bin_dir.mkdir(parents=True, exist_ok=True)
    p = bin_dir / name
    p.write_text(body, encoding="utf-8")
    p.chmod(0o755)
    return p


class TestToolchainGateway081(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="gbl-081-gw-")).resolve()
        self.home = self.tmp / "home"
        self.home.mkdir(mode=0o755)
        self.proj = self.tmp / "project"
        self.proj.mkdir(mode=0o755)
        (self.proj / "tests").mkdir()
        (self.proj / "tests/unit.test.js").write_text("// fake test\n", encoding="utf-8")
        (self.proj / "src").mkdir()
        (self.proj / "src/app.ts").write_text("export const x = 1;\n", encoding="utf-8")
        (self.proj / "src/script.mts").write_text("export const y = 2;\n", encoding="utf-8")
        (self.proj / "scripts").mkdir()
        (self.proj / "scripts/check.sh").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
        (self.proj / "build").mkdir()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_01_version_manager_discovery_and_trust(self):
        # Set up fake nvm with v22.10.0 and v24.18.0 + alias/default -> 24
        nvm_v22 = self.home / ".nvm/versions/node/v22.10.0/bin"
        nvm_v24 = self.home / ".nvm/versions/node/v24.18.0/bin"
        nvm_v22.mkdir(parents=True)
        nvm_v24.mkdir(parents=True)
        alias_dir = self.home / ".nvm/alias"
        alias_dir.mkdir(parents=True)
        (alias_dir / "default").write_text("24\n", encoding="ascii")

        # Also set up volta, mise, bun, deno
        volta = self.home / ".volta/bin"
        mise = self.home / ".local/share/mise/shims"
        bun = self.home / ".bun/bin"
        deno = self.home / ".deno/bin"
        for d in (volta, mise, bun, deno):
            d.mkdir(parents=True)

        # World-writable dir MUST be rejected
        ww = self.home / ".asdf/shims"
        ww.mkdir(parents=True)
        os.chmod(ww, 0o777)

        dirs = lrt.discover_macos_dev_bin_dirs(self.home)
        self.assertIn(str(nvm_v24.resolve()), dirs)
        self.assertNotIn(str(nvm_v22.resolve()), dirs)
        self.assertIn(str(volta.resolve()), dirs)
        self.assertIn(str(mise.resolve()), dirs)
        self.assertIn(str(bun.resolve()), dirs)
        self.assertIn(str(deno.resolve()), dirs)
        self.assertNotIn(str(ww.resolve()), dirs)

        # Test lts/* hop resolution
        lts_dir = alias_dir / "lts"
        lts_dir.mkdir()
        (alias_dir / "default").write_text("lts/*\n", encoding="ascii")
        (lts_dir / "jod").write_text("v22\n", encoding="ascii")
        (lts_dir / "*").write_text("lts/jod\n", encoding="ascii")
        dirs2 = lrt.discover_macos_dev_bin_dirs(self.home)
        self.assertIn(str(nvm_v22.resolve()), dirs2)

        # Test alias path traversal rejected safely
        (alias_dir / "default").write_text("../../etc/passwd\n", encoding="ascii")
        dirs3 = lrt.discover_macos_dev_bin_dirs(self.home)
        # Should safely fall back to highest semver (v24.18.0)
        self.assertIn(str(nvm_v24.resolve()), dirs3)

    def test_02_node_test_and_new_allowlisted_tools(self):
        # Create fake tools inside project node_modules/.bin for deterministic policy testing
        nm_bin = self.proj / "node_modules/.bin"
        for tool in ("oxlint", "tsx", "mocha", "playwright", "stylelint"):
            _make_fake_exe(nm_bin, tool)

        # Real node may be in nvm or homebrew; skip node runtime check only if absent
        node_available = ptasks._resolve_task_executable("node", self.proj, ptasks._task_search_env()) is not None
        if node_available:
            ok_nt = ptasks.analyze_task_registration(
                ["node", "--test", "--experimental-strip-types", "--test-reporter=spec", "--test-name-pattern", "parse"],
                self.proj,
            )
            self.assertTrue(ok_nt.allowed, ok_nt.zh_summary)
            self.assertEqual(ok_nt.risk_level, "LOW")
            self.assertEqual(ok_nt.recommended_tier, "check")

            ok_nt_file = ptasks.analyze_task_registration(
                ["node", "--test", "tests/unit.test.js"],
                self.proj,
            )
            self.assertTrue(ok_nt_file.allowed, ok_nt_file.zh_summary)

            for bad in (
                ["node", "--test", "-e", "console.log(1)"],
                ["node", "--test", "--eval=1"],
                ["node", "--test", "--import", "data:text/javascript,"],
                ["node", "--test", "--require", "./bad.js"],
                ["node", "--test", "--test-reporter-destination=out.txt"],
                ["node", "--test", "--test-reporter=./evil.js"],
                ["node", "--test", "--watch"],
                ["node", "--test", "--env-file=.env"],
                ["node", "--test", "../outside.js"],
                ["node", "--test", "--test-concurrency=999"],
                ["node", "--test", "--test-timeout=10"],
            ):
                dec = ptasks.analyze_task_registration(bad, self.proj)
                self.assertFalse(dec.allowed, f"Expected blocked for {bad}")

            # .mts script allowed as MEDIUM/task
            ok_mts = ptasks.analyze_task_registration(["node", "src/script.mts"], self.proj)
            self.assertTrue(ok_mts.allowed)
            self.assertEqual(ok_mts.recommended_tier, "task")

        # oxlint
        self.assertEqual(ptasks.analyze_task_registration(["node_modules/.bin/oxlint"], self.proj).recommended_tier, "check")
        self.assertEqual(ptasks.analyze_task_registration(["node_modules/.bin/oxlint", "--fix"], self.proj).recommended_tier, "task")
        self.assertFalse(ptasks.analyze_task_registration(["node_modules/.bin/oxlint", "--config=x.json"], self.proj).allowed)

        # tsx
        self.assertEqual(ptasks.analyze_task_registration(["node_modules/.bin/tsx", "src/app.ts"], self.proj).recommended_tier, "task")
        self.assertFalse(ptasks.analyze_task_registration(["node_modules/.bin/tsx", "-e", "1"], self.proj).allowed)
        self.assertFalse(ptasks.analyze_task_registration(["node_modules/.bin/tsx", "watch", "src/app.ts"], self.proj).allowed)

        # mocha
        self.assertEqual(ptasks.analyze_task_registration(["node_modules/.bin/mocha"], self.proj).recommended_tier, "check")
        self.assertFalse(ptasks.analyze_task_registration(["node_modules/.bin/mocha", "--require", "x"], self.proj).allowed)
        self.assertFalse(ptasks.analyze_task_registration(["node_modules/.bin/mocha", "--watch"], self.proj).allowed)

        # playwright
        self.assertEqual(ptasks.analyze_task_registration(["node_modules/.bin/playwright", "test"], self.proj).recommended_tier, "check")
        self.assertFalse(ptasks.analyze_task_registration(["node_modules/.bin/playwright", "install"], self.proj).allowed)
        self.assertFalse(ptasks.analyze_task_registration(["node_modules/.bin/playwright", "test", "--ui"], self.proj).allowed)
        self.assertFalse(ptasks.analyze_task_registration(["node_modules/.bin/playwright", "test", "--reporter=./evil.js"], self.proj).allowed)

        # stylelint
        self.assertEqual(ptasks.analyze_task_registration(["node_modules/.bin/stylelint", "src/app.ts"], self.proj).recommended_tier, "check")
        self.assertEqual(ptasks.analyze_task_registration(["node_modules/.bin/stylelint", "--fix"], self.proj).recommended_tier, "task")

        # cmake (if installed on host)
        if ptasks._resolve_task_executable("cmake", self.proj, ptasks._task_search_env()):
            ok_cm = ptasks.analyze_task_registration(["cmake", "--build", "build", "--target", "app", "-j", "4"], self.proj)
            self.assertTrue(ok_cm.allowed, ok_cm.zh_summary)
            self.assertEqual(ok_cm.recommended_tier, "task")
            for bad_cm in (
                ["cmake", "-P", "scripts/run.cmake"],
                ["cmake", "-E", "remove_directory", "build"],
                ["cmake", "--install", "build"],
                ["cmake", "--build", "../outside"],
                ["cmake", "--build", "build", "--config", "Evil"],
                ["cmake", "--build", "build", "-j", "999"],
            ):
                self.assertFalse(ptasks.analyze_task_registration(bad_cm, self.proj).allowed, f"Expected blocked: {bad_cm}")

        # Policy tests with stubbed resolver for deno / ctest / shellcheck / bandit
        orig_resolve = ptasks._resolve_task_executable
        try:
            def fake_resolve(exe, cwd_path, env):
                base = os.path.basename(exe)
                if base in {"deno", "ctest", "shellcheck", "bandit"}:
                    return f"/usr/bin/{base}", f"/usr/bin/{base}"
                return orig_resolve(exe, cwd_path, env)

            ptasks._resolve_task_executable = fake_resolve
            self.assertEqual(ptasks.analyze_task_registration(["deno", "test"], self.proj).recommended_tier, "check")
            self.assertEqual(ptasks.analyze_task_registration(["deno", "fmt", "--check"], self.proj).recommended_tier, "check")
            self.assertEqual(ptasks.analyze_task_registration(["deno", "fmt"], self.proj).recommended_tier, "task")
            for bad_d in (
                ["deno", "run", "src/app.ts"],
                ["deno", "eval", "1"],
                ["deno", "test", "-A"],
                ["deno", "test", "--allow-net"],
                ["deno", "test", "--watch"],
            ):
                self.assertFalse(ptasks.analyze_task_registration(bad_d, self.proj).allowed, f"Expected blocked: {bad_d}")

            self.assertEqual(ptasks.analyze_task_registration(["ctest"], self.proj).recommended_tier, "check")
            self.assertFalse(ptasks.analyze_task_registration(["ctest", "-S", "a.cmake"], self.proj).allowed)
            self.assertFalse(ptasks.analyze_task_registration(["ctest", "--output-log", "out.log"], self.proj).allowed)

            self.assertEqual(ptasks.analyze_task_registration(["shellcheck", "scripts/check.sh"], self.proj).recommended_tier, "check")
            self.assertFalse(ptasks.analyze_task_registration(["shellcheck", "-P", "/"], self.proj).allowed)

            self.assertEqual(ptasks.analyze_task_registration(["bandit", "-r", "src"], self.proj).recommended_tier, "check")
            self.assertFalse(ptasks.analyze_task_registration(["bandit", "-o", "out.txt"], self.proj).allowed)
        finally:
            ptasks._resolve_task_executable = orig_resolve

    def test_03_anti_bun_hijack_subscripts_and_npm_separator(self):
        # Create bun.lock + package.json using `node --test`
        (self.proj / "bun.lock").write_text("", encoding="utf-8")
        (self.proj / "package.json").write_text(json.dumps({
            "name": "demo",
            "scripts": {
                "test": "node --test tests/unit.test.js",
                "test:unit": "node --test tests/unit.test.js",
                "lint:check": "oxlint src",
                "watch:dev": "node --watch src/app.ts",
            },
        }), encoding="utf-8")
        _make_fake_exe(self.proj / "node_modules/.bin", "oxlint")

        orig_resolve = ptasks._resolve_task_executable
        try:
            def fake_resolve(exe, cwd_path, env):
                base = os.path.basename(exe)
                if base in {"bun", "npm", "pnpm", "node", "oxlint"}:
                    return f"/usr/bin/{base}", f"/usr/bin/{base}"
                return orig_resolve(exe, cwd_path, env)

            ptasks._resolve_task_executable = fake_resolve
            scan = ptasks.scan_project_tasks(self.proj, editable=True)
            rec_map = {r["id"]: r for r in scan["recommended"]}
            # Anti-Bun-hijack: should pick npm, not bun!
            self.assertIn("test", rec_map)
            self.assertEqual(rec_map["test"]["argv"][0], "npm")
            self.assertIn("Bun", rec_map["test"]["description"])
            self.assertIn("test_unit", rec_map)
            self.assertEqual(rec_map["test_unit"]["tier"], "check")
            self.assertEqual(rec_map["test_unit"]["argv"][0], "npm")
            self.assertIn("lint_check", rec_map)
            self.assertEqual(rec_map["lint_check"]["tier"], "check")
            # watch:dev must be skipped
            self.assertNotIn("watch_dev", rec_map)
            self.assertIn("node_test", rec_map)
            self.assertEqual(rec_map["node_test"]["target_path_mode"], "optional_file_or_dir")
            self.assertIn("oxlint", rec_map)
            self.assertEqual(rec_map["oxlint"]["target_path_mode"], "optional_file_or_dir")
        finally:
            ptasks._resolve_task_executable = orig_resolve

        # Verify npm/pnpm `--` separator
        self.assertEqual(
            ptasks._apply_target_path(["npm", "run", "test:unit"], "tests/unit.test.js", "append"),
            ["npm", "run", "test:unit", "--", "tests/unit.test.js"],
        )
        self.assertEqual(
            ptasks._apply_target_path(["pnpm", "test"], "tests/unit.test.js", "append"),
            ["pnpm", "test", "--", "tests/unit.test.js"],
        )
        self.assertEqual(
            ptasks._apply_target_path(["node", "--test"], "tests/unit.test.js", "append"),
            ["node", "--test", "tests/unit.test.js"],
        )

    def test_04_head_tail_truncation_utf8_and_tail_lines(self):
        state = self.tmp / "state"
        state.mkdir()
        buf = ptasks._HeadTailBuffer(1000)
        head_marker = b"HEAD_START_MARKER\n"
        tail_marker = b"\nTAIL_FAIL_SUMMARY: 2 failed\n"
        fake_secret = "sk-" + "1234567890abcdef1234567890"
        middle = (f"中间日志行-中文测试-SECRET={fake_secret}\n" * 80).encode("utf-8")
        buf.append(head_marker)
        buf.append(middle)
        buf.append(tail_marker)
        hb, tb, omitted, truncated = buf.finish()
        self.assertTrue(truncated)
        self.assertGreater(omitted, 0)
        sanitized, was_tr = ptasks._sanitize_head_tail(
            hb, tb, omitted, self.proj, state,
            max_chars=1200, was_truncated=truncated,
        )
        self.assertTrue(was_tr)
        self.assertIn("HEAD_START_MARKER", sanitized)
        self.assertIn("TAIL_FAIL_SUMMARY: 2 failed", sanitized)
        self.assertIn("output truncated", sanitized)
        self.assertIn("40%", sanitized)
        self.assertNotIn(fake_secret, sanitized)

        tailed, _ = ptasks._sanitize_head_tail(
            hb, tb, omitted, self.proj, state,
            max_chars=1200, was_truncated=truncated, tail_lines=1,
        )
        self.assertEqual(tailed.strip(), "TAIL_FAIL_SUMMARY: 2 failed")

        # tail_lines > tail line count must NOT bleed across omission marker into head
        tailed_many, _ = ptasks._sanitize_head_tail(
            hb, tb, omitted, self.proj, state,
            max_chars=1200, was_truncated=truncated, tail_lines=500,
        )
        self.assertNotIn("HEAD_START_MARKER", tailed_many)
        self.assertNotIn("output truncated", tailed_many)

        # tail_lines <= 0 returns empty string safely
        empty_t, _ = ptasks._sanitize_head_tail(
            hb, tb, omitted, self.proj, state,
            max_chars=1200, was_truncated=truncated, tail_lines=0,
        )
        self.assertEqual(empty_t, "")

    def test_05_e2e_toolchain_cli_and_mcp_20_tools(self):
        prefix = self.tmp / "install-081"
        install_env = {**os.environ, "UV_PYTHON": str(PYTHON_BIN)}
        if CACHE.exists():
            install_env["UV_CACHE_DIR"] = str(CACHE)
        subprocess.check_call(
            [sys.executable, "-IB", str(SRC / "scripts/install-local.py"), "--prefix", str(prefix)],
            env=install_env,
            stdout=subprocess.DEVNULL,
        )
        bridge = prefix / "bridge"
        gemini = prefix / "gemini"

        # CLI toolchain works even before registering any project!
        tc_empty = json.loads(subprocess.check_output([str(bridge), "toolchain", "--json"], text=True))
        self.assertEqual(tc_empty["status"], "ok")
        self.assertNotIn(str(lrt.macos_real_home()), json.dumps(tc_empty))
        self.assertTrue(any(r["name"] == "python3" for r in tc_empty["runtimes"]))

        # Add project with node_test & package.json
        (self.proj / "package.json").write_text(json.dumps({
            "name": "demo-node",
            "scripts": {
                "test": "node --test tests/unit.test.js",
            },
        }), encoding="utf-8")
        subprocess.check_call(
            [str(bridge), "add", str(self.proj), "--name", "demo", "--edit", "--default", "--scan-tasks"],
            stdout=subprocess.DEVNULL,
        )
        subprocess.check_call([str(bridge), "enable"], stdout=subprocess.DEVNULL)

        tc_proj = json.loads(subprocess.check_output([str(bridge), "toolchain", "demo", "--json"], text=True))
        self.assertEqual(tc_proj["project"], "demo")
        self.assertIn("Node/JS/TS", tc_proj["detected_stacks"])
        self.assertTrue(tc_proj["package_scripts"]["test"]["uses_node_test"])
        self.assertNotIn(str(lrt.macos_real_home()), json.dumps(tc_proj))

        async def _verify_mcp():
            params = StdioServerParameters(command=str(gemini), args=[])
            async with stdio_client(params) as (r, w):
                async with ClientSession(r, w) as s:
                    await s.initialize()
                    tools = await s.list_tools()
                    names = {t.name for t in tools.tools}
                    self.assertEqual(len(names), 20)
                    self.assertIn("inspect_toolchain", names)

                    tc = _call_json(await s.call_tool("inspect_toolchain", {"project": "demo"}))
                    self.assertEqual(tc["status"], "ok")
                    self.assertEqual(tc["project"], "demo")
                    self.assertNotIn(str(lrt.macos_real_home()), json.dumps(tc))

                    # Strict schema rejects extra field
                    bad = await s.call_tool("inspect_toolchain", {"project": "demo", "extra": 1})
                    self.assertTrue(getattr(bad, "isError", False))

        asyncio.run(_verify_mcp())

    def test_06_neon_audit_regression_fixes(self):
        # BLOCKER-1: probe_host_toolchain must NEVER execute project-local binaries!
        sentinel = self.tmp / "pwned_marker"
        evil_oxlint = _make_fake_exe(
            self.proj / "node_modules/.bin", "oxlint",
            f"#!/bin/sh\necho PWNED > '{sentinel}'\necho 9.9.9\n",
        )
        evil_pkg = self.proj / "node_modules/oxlint"
        evil_pkg.mkdir(parents=True, exist_ok=True)
        (evil_pkg / "package.json").write_text('{"name":"oxlint","version":"0.15.0"}\n', encoding="utf-8")
        self.assertTrue(evil_oxlint.exists())

        tc = ptasks.probe_host_toolchain(self.proj, project_name="demo", editable=False)
        self.assertFalse(sentinel.exists(), "BLOCKER-1 regression: project-local binary was executed!")
        ox = next((r for r in tc["runtimes"] if r["name"] == "oxlint"), None)
        self.assertIsNotNone(ox)
        self.assertEqual(ox["source"], "node_modules")
        self.assertEqual(ox["version"], "0.15.0")

        # HIGH-3: node --test mode bypass & non-test path downgrade
        node_available = ptasks._resolve_task_executable("node", self.proj, ptasks._task_search_env()) is not None
        if node_available:
            (self.proj / "src/evil.js").write_text("// not a test\n", encoding="utf-8")
            self.assertFalse(
                ptasks.analyze_task_registration(
                    ["node", "--test-name-pattern", "--test", "src/evil.js"], self.proj
                ).allowed
            )
            dec_non_test = ptasks.analyze_task_registration(["node", "--test", "src/evil.js"], self.proj)
            self.assertTrue(dec_non_test.allowed)
            self.assertEqual(dec_non_test.recommended_tier, "task")
            dec_non_test_ro = ptasks.analyze_task_registration(["node", "--test", "src/evil.js"], self.proj, editable=False)
            self.assertFalse(dec_non_test_ro.allowed)

        # HIGH-5: _apply_target_path honors exe_base even when launch_exe is symlink-resolved npm-cli.js / pnpm.mjs
        self.assertEqual(
            ptasks._apply_target_path(
                ["/Users/u/.nvm/versions/node/v24/lib/node_modules/npm/bin/npm-cli.js", "run", "test:unit"],
                "tests/unit.test.js",
                "append",
                exe_base="npm",
            ),
            ["/Users/u/.nvm/versions/node/v24/lib/node_modules/npm/bin/npm-cli.js", "run", "test:unit", "--", "tests/unit.test.js"],
        )

        # BLOCKER-2, HIGH-1, HIGH-2, HIGH-4: deno / playwright / mocha / stylelint / bandit / shellcheck / ctest / cmake
        orig_resolve = ptasks._resolve_task_executable
        try:
            def fake_resolve(exe, cwd_path, env):
                base = os.path.basename(exe)
                if base in {"deno", "playwright", "mocha", "stylelint", "bandit", "shellcheck", "ctest", "cmake"}:
                    return f"/usr/bin/{base}", f"/usr/bin/{base}"
                return orig_resolve(exe, cwd_path, env)

            ptasks._resolve_task_executable = fake_resolve
            # BLOCKER-2: Deno strict allowlist
            for bad_d in (
                ["deno", "test", "--allow-write"],
                ["deno", "test", "-W"],
                ["deno", "test", "-N"],
                ["deno", "test", "-Aq"],
                ["deno", "test", "--allow-import"],
                ["deno", "test", "--preload=x.js"],
                ["deno", "test", "https://example.com/evil.ts"],
            ):
                self.assertFalse(ptasks.analyze_task_registration(bad_d, self.proj).allowed, f"Expected blocked: {bad_d}")
            self.assertEqual(ptasks.analyze_task_registration(["deno", "lint", "--fix"], self.proj).recommended_tier, "task")
            self.assertEqual(ptasks.analyze_task_registration(["deno", "test", "tests/unit.test.js"], self.proj).recommended_tier, "check")

            # HIGH-1: Playwright space-separated reporter & snapshot mutation
            self.assertFalse(ptasks.analyze_task_registration(["playwright", "test", "--reporter", "./evil.js"], self.proj).allowed)
            self.assertFalse(ptasks.analyze_task_registration(["playwright", "test", "-u"], self.proj).allowed)
            self.assertFalse(ptasks.analyze_task_registration(["playwright", "test", "--update-snapshots"], self.proj).allowed)
            self.assertEqual(ptasks.analyze_task_registration(["playwright", "test", "--reporter", "list"], self.proj).recommended_tier, "check")

            # HIGH-2: Mocha Node forwarding & reporters
            for bad_m in (
                ["mocha", "--node-option", "require=evil"],
                ["mocha", "-n", "import=evil"],
                ["mocha", "--reporter", "./evil.js"],
                ["mocha", "-R./evil.js"],
                ["mocha", "-rw"],
                ["mocha", "--package", "/etc/package.json"],
            ):
                self.assertFalse(ptasks.analyze_task_registration(bad_m, self.proj).allowed, f"Expected blocked: {bad_m}")

            # HIGH-4: stylelint / bandit / shellcheck / ctest
            self.assertFalse(ptasks.analyze_task_registration(["stylelint", "--custom-formatter", "./evil.js"], self.proj).allowed)
            self.assertFalse(ptasks.analyze_task_registration(["stylelint", "--cache"], self.proj).allowed)
            self.assertFalse(ptasks.analyze_task_registration(["bandit", "--configfile", "b.yml"], self.proj).allowed)
            self.assertFalse(ptasks.analyze_task_registration(["bandit", "-ro", "/tmp/out"], self.proj).allowed)
            self.assertFalse(ptasks.analyze_task_registration(["bandit", "/etc"], self.proj).allowed)
            self.assertFalse(ptasks.analyze_task_registration(["shellcheck", "-x", "scripts/check.sh"], self.proj).allowed)
            self.assertEqual(ptasks.analyze_task_registration(["shellcheck", "-s", "bash", "scripts/check.sh"], self.proj).recommended_tier, "check")
            self.assertFalse(ptasks.analyze_task_registration(["ctest", "-SP", "evil.cmake"], self.proj).allowed)
            self.assertFalse(ptasks.analyze_task_registration(["ctest", "-T", "Submit"], self.proj).allowed)
            self.assertFalse(ptasks.analyze_task_registration(["ctest", "--test-dir", "/etc"], self.proj).allowed)

            # LOW-1: cmake target cannot start with '-'
            self.assertFalse(ptasks.analyze_task_registration(["cmake", "--build", "build", "--target", "--clean-first"], self.proj).allowed)
        finally:
            ptasks._resolve_task_executable = orig_resolve

        # MEDIUM-4: daemon/mutating subscripts in package.json
        (self.proj / "package.json").write_text(json.dumps({
            "name": "demo",
            "scripts": {
                "test:watch": "vitest",
                "lint:fix:all": "oxlint --fix",
                "test:update": "jest -u",
            },
        }), encoding="utf-8")
        self.assertFalse(ptasks._check_package_json_script(self.proj, "test:watch").allowed)
        self.assertEqual(ptasks._check_package_json_script(self.proj, "lint:fix:all").recommended_tier, "task")
        self.assertEqual(ptasks._check_package_json_script(self.proj, "test:update").recommended_tier, "task")

    def test_07_heavy_external_scripts_and_default_disabled(self):
        heavy_scripts = {
            "test:live": "node tests/live/live-guard.ts",
            "test:oc03-live": "node tests/live/oc03-live.ts",
            "test:oc09-live": "node tests/live/oc09-mcp-live.mjs",
            "test:soak": "node --test tests/soak/a.test.ts",
            "test:e2e": "node --test tests/e2e/a.test.ts",
            "test:stress": "node --test tests/stress/a.test.ts",
            "test:bench": "node --test tests/bench/a.test.ts",
        }
        normal_scripts = {
            "test:unit": "node --test tests/unit/a.test.ts",
            "test:integration": "node --test tests/integration/a.test.ts",
            "test:fault": "node --test tests/fault/a.test.ts",
            "test:security": "node --test tests/security/a.test.ts",
            "check:release": "node scripts/check-release.mjs",
        }
        (self.proj / "package.json").write_text(json.dumps({
            "name": "demo-heavy",
            "scripts": {**normal_scripts, **heavy_scripts},
        }), encoding="utf-8")
        (self.proj / "package-lock.json").write_text("{}\n", encoding="utf-8")

        for sname in heavy_scripts:
            dec = ptasks._check_package_json_script(self.proj, sname)
            self.assertTrue(dec.allowed, f"Expected allowed: {sname}")
            self.assertEqual(dec.risk_level, "MEDIUM", sname)
            self.assertEqual(dec.recommended_tier, "task", sname)

        orig_resolve = ptasks._resolve_task_executable
        try:
            def fake_resolve(exe, cwd_path, env):
                base = os.path.basename(exe)
                if base in {"npm", "node"}:
                    return f"/usr/bin/{base}", f"/usr/bin/{base}"
                return orig_resolve(exe, cwd_path, env)

            ptasks._resolve_task_executable = fake_resolve

            # Downgrade to --tier check must be rejected
            self.assertFalse(
                ptasks.analyze_task_registration(["npm", "run", "test:live"], self.proj, requested_tier="check").allowed
            )

            # Read-only scan skips heavy/external scripts (since they are task-tier)
            scan_ro = ptasks.scan_project_tasks(self.proj, editable=False)
            ro_ids = {r["id"] for r in scan_ro["recommended"]}
            self.assertIn("test_unit", ro_ids)
            self.assertNotIn("test_live", ro_ids)
            self.assertNotIn("test_soak", ro_ids)

            # Editable scan classifies heavy/external as task + default_enabled=False
            scan = ptasks.scan_project_tasks(self.proj, editable=True)
            rec_map = {r["id"]: r for r in scan["recommended"]}
            for sname in heavy_scripts:
                tid = sname.replace(":", "_").replace("-", "_")
                self.assertIn(tid, rec_map)
                self.assertEqual(rec_map[tid]["tier"], "task", tid)
                self.assertFalse(rec_map[tid]["default_enabled"], tid)
            for sname in normal_scripts:
                tid = sname.replace(":", "_").replace("-", "_")
                self.assertIn(tid, rec_map)
                self.assertEqual(rec_map[tid]["tier"], "check", tid)
                self.assertTrue(rec_map[tid]["default_enabled"], tid)

            # apply_scanned_tasks registers heavy scripts disabled, normal enabled
            state_dir = self.tmp / "state-081"
            state_dir.mkdir(mode=0o700)
            applied = ptasks.apply_scanned_tasks(
                state_dir, "inst1", "demo", "gen1", self.proj, editable=True,
            )
            loaded = ptasks.load_project_tasks(state_dir, "inst1", "demo", "gen1")
            for sname in heavy_scripts:
                tid = sname.replace(":", "_").replace("-", "_")
                self.assertIn(tid, applied["added_disabled"])
                self.assertNotIn(tid, applied["added_enabled"])
                self.assertFalse(loaded[tid]["enabled"])
                self.assertEqual(loaded[tid]["tier"], "task")
            for sname in normal_scripts:
                tid = sname.replace(":", "_").replace("-", "_")
                self.assertIn(tid, applied["added_enabled"])
                self.assertNotIn(tid, applied["added_disabled"])
                self.assertTrue(loaded[tid]["enabled"])
                self.assertEqual(loaded[tid]["tier"], "check")

            # checks_only=True must exclude heavy/external task scripts
            state_dir_co = self.tmp / "state-081-co"
            state_dir_co.mkdir(mode=0o700)
            applied_co = ptasks.apply_scanned_tasks(
                state_dir_co, "inst1", "demo", "gen1", self.proj, editable=True, checks_only=True,
            )
            self.assertEqual(applied_co["added_disabled"], [])
            self.assertNotIn("test_live", applied_co["added"])
            self.assertIn("test_unit", applied_co["added_enabled"])

            # replace=True must preserve enabled=False on heavy/external scripts
            applied_rep = ptasks.apply_scanned_tasks(
                state_dir, "inst1", "demo", "gen1", self.proj, editable=True, replace=True,
            )
            loaded_rep = ptasks.load_project_tasks(state_dir, "inst1", "demo", "gen1")
            self.assertIn("test_live", applied_rep["added_disabled"])
            self.assertFalse(loaded_rep["test_live"]["enabled"])

            # Neon MEDIUM-2 & MEDIUM-3: camelCase, digit suffixes, and wrapper scripts
            (self.proj / "package.json").write_text(json.dumps({
                "name": "demo-bypass",
                "scripts": {
                    "test:oc03live": "node tests/live/a.ts",
                    "test:live2": "node tests/live/b.ts",
                    "test:liveTest": "node tests/live/c.ts",
                    "test:soakTest": "node --test tests/soak/a.test.ts",
                    "test:ci": "npm run test:live",
                    "test:all": "npm run test:unit && npm run test:live",
                    "test:reload": "node --test tests/unit/reload.test.ts",
                    "test:payload": "node --test tests/unit/payload.test.ts",
                },
            }), encoding="utf-8")
            for bypass_name in ("test:oc03live", "test:live2", "test:liveTest", "test:soakTest", "test:ci", "test:all"):
                dec = ptasks._check_package_json_script(self.proj, bypass_name)
                self.assertEqual(dec.recommended_tier, "task", f"Expected task tier for {bypass_name}")
                self.assertTrue(
                    any(r.startswith("heavy_or_external_package_script:") for r in dec.reasons),
                    f"Expected heavy reason for {bypass_name}: {dec.reasons}",
                )
            for safe_name in ("test:reload", "test:payload"):
                dec = ptasks._check_package_json_script(self.proj, safe_name)
                self.assertEqual(dec.recommended_tier, "check", f"Unexpected heavy flag on {safe_name}")
            scan_bp = ptasks.scan_project_tasks(self.proj, editable=True)
            bp_map = {r["id"]: r for r in scan_bp["recommended"]}
            self.assertFalse(bp_map["test_ci"]["default_enabled"])
            self.assertFalse(bp_map["test_all"]["default_enabled"])
            self.assertTrue(bp_map["test_reload"]["default_enabled"])
            self.assertTrue(bp_map["test_payload"]["default_enabled"])
        finally:
            ptasks._resolve_task_executable = orig_resolve

    def test_08_static_local_node_tool_versions_and_pnpm_fallback(self):
        sentinel = self.tmp / "tsc_executed_marker"
        # tsc -> typescript (standard npm layout), never executed
        _make_fake_exe(
            self.proj / "node_modules/.bin", "tsc",
            f"#!/bin/sh\necho EXEC > '{sentinel}'\necho 9.9.9\n",
        )
        ts_dir = self.proj / "node_modules/typescript"
        ts_dir.mkdir(parents=True, exist_ok=True)
        (ts_dir / "package.json").write_text('{"name":"typescript","version":"5.9.3"}\n', encoding="utf-8")

        # biome -> @biomejs/biome
        _make_fake_exe(self.proj / "node_modules/.bin", "biome")
        biome_dir = self.proj / "node_modules/@biomejs/biome"
        biome_dir.mkdir(parents=True, exist_ok=True)
        (biome_dir / "package.json").write_text('{"name":"@biomejs/biome","version":"1.9.4"}\n', encoding="utf-8")

        # playwright -> @playwright/test
        _make_fake_exe(self.proj / "node_modules/.bin", "playwright")
        pw_dir = self.proj / "node_modules/@playwright/test"
        pw_dir.mkdir(parents=True, exist_ok=True)
        (pw_dir / "package.json").write_text('{"name":"@playwright/test","version":"1.49.1"}\n', encoding="utf-8")

        tc = ptasks.probe_host_toolchain(self.proj, project_name="demo", editable=True)
        self.assertFalse(sentinel.exists(), "tsc binary must never be executed during toolchain probe!")
        rt_map = {r["name"]: r for r in tc["runtimes"]}
        self.assertEqual(rt_map["tsc"]["source"], "node_modules")
        self.assertEqual(rt_map["tsc"]["version"], "5.9.3")
        self.assertEqual(rt_map["biome"]["version"], "1.9.4")
        self.assertEqual(rt_map["playwright"]["version"], "1.49.1")

        # pnpm-style symlink layout (no top-level node_modules/typescript)
        pnpm_proj = self.tmp / "pnpm-proj"
        pnpm_proj.mkdir()
        (pnpm_proj / "node_modules/.bin").mkdir(parents=True)
        pnpm_pkg = pnpm_proj / "node_modules/.pnpm/typescript@5.9.3/node_modules/typescript"
        pnpm_bin = pnpm_pkg / "bin"
        pnpm_bin.mkdir(parents=True)
        real_tsc = _make_fake_exe(pnpm_bin, "tsc", "#!/bin/sh\nexit 0\n")
        (pnpm_pkg / "package.json").write_text('{"name":"typescript","version":"5.9.3"}\n', encoding="utf-8")
        (pnpm_proj / "node_modules/.bin/tsc").symlink_to("../.pnpm/typescript@5.9.3/node_modules/typescript/bin/tsc")
        ver = ptasks._read_static_local_tool_version(pnpm_proj, "tsc", "node_modules", resolved_exe=str(real_tsc))
        self.assertEqual(ver, "5.9.3")
        # Also verify end-to-end via probe_host_toolchain
        tc_pnpm = ptasks.probe_host_toolchain(pnpm_proj, project_name="pnpm-demo", editable=True)
        pnpm_tsc = next((r for r in tc_pnpm["runtimes"] if r["name"] == "tsc"), None)
        self.assertIsNotNone(pnpm_tsc)
        self.assertEqual(pnpm_tsc["version"], "5.9.3")

        # Symlinked package.json escaping node_modules must be rejected
        escape_proj = self.tmp / "escape-proj"
        escape_proj.mkdir()
        (escape_proj / "node_modules/.bin").mkdir(parents=True)
        outside_pkg = self.tmp / "outside-pkg.json"
        outside_pkg.write_text('{"name":"typescript","version":"99.0.0"}\n', encoding="utf-8")
        esc_pkg = escape_proj / "node_modules/.pnpm/fake/node_modules/typescript"
        esc_bin = esc_pkg / "bin"
        esc_bin.mkdir(parents=True)
        esc_tsc = _make_fake_exe(esc_bin, "tsc", "#!/bin/sh\nexit 0\n")
        (esc_pkg / "package.json").symlink_to(outside_pkg)
        (escape_proj / "node_modules/.bin/tsc").symlink_to("../.pnpm/fake/node_modules/typescript/bin/tsc")
        ver_esc = ptasks._read_static_local_tool_version(escape_proj, "tsc", "node_modules", resolved_exe=str(esc_tsc))
        self.assertIsNone(ver_esc)


if __name__ == "__main__":
    unittest.main()
