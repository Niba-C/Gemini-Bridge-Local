"""End-to-end verification suite for Gemini Bridge Local 0.6.1 Multi-Language Static Check & Diagnostics."""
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


def _call_json(result):
    if getattr(result, "isError", False):
        texts = [c.text for c in result.content if hasattr(c, "text")]
        raise AssertionError(f"MCP tool error: {' '.join(texts)}")
    if getattr(result, "structuredContent", None) is not None:
        return result.structuredContent
    return json.loads(result.content[0].text)


async def _mcp_session(command: Path, fn):
    params = StdioServerParameters(command=str(command), args=[])
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            return await fn(session)


class StaticDiagnostics061Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="gb061-diag-")).resolve()
        cls.prefix = cls.tmp / "bridge-install"
        cls.bridge = cls.prefix / "bridge"
        cls.gemini = cls.prefix / "gemini"
        cls.proj = cls.tmp / "polyglot_app"
        cls.outside = cls.tmp / "outside_secret.txt"
        cls.outside.write_text("TOP_SECRET_OUTSIDE_TOKEN_999\n", encoding="utf-8")

        env = {"UV_CACHE_DIR": str(CACHE)} if CACHE.exists() else {}
        _run([sys.executable, "-IB", str(SRC / "scripts/install-local.py"), "--prefix", str(cls.prefix)], env=env)

        cls._build_demo_repo(cls.proj)
        _run([str(cls.bridge), "add", str(cls.proj), "--name", "polyglot", "--edit", "--default"])
        _run([str(cls.bridge), "enable"])

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def _build_demo_repo(cls, repo: Path):
        for sub in ("pkg", "src", "web", "docs", "scripts"):
            (repo / sub).mkdir(parents=True, exist_ok=True)

        files = {
            ".env": "API_SECRET=SUPER_PRIVATE_ENV_VALUE_12345\n",
            "README.md": (
                "# Polyglot App\n\n"
                "See [broken guide](docs/nonexistent.md).\n\n"
                "```diff\n"
                "<<<<<<< HEAD\n"
                "example inside fence\n"
                "=======\n"
                "other example\n"
                ">>>>>>> branch\n"
                "```\n"
            ),
            "pkg/__init__.py": "",
            "pkg/helpers.py": "def greet(name: str) -> str:\n    return f'hi {name}'\n",
            "pkg/app.py": (
                "from __future__ import annotations\n"
                "from typing import TYPE_CHECKING, overload\n"
                "from .helpers import greet\n"
                "from .missing_mod import nope\n"
                "if TYPE_CHECKING:\n"
                "    from typing import Any\n"
                "@overload\n"
                "def parse(x: int) -> int: ...\n"
                "@overload\n"
                "def parse(x: str) -> str: ...\n"
                "def parse(x):\n"
                "    return x\n"
                "class Box:\n"
                "    @property\n"
                "    def value(self):\n"
                "        return 1\n"
                "    @value.setter\n"
                "    def value(self, v):\n"
                "        pass\n"
                "def run(items):\n"
                "    vals = [greet(i) for i in items if (n := len(i)) > 0]\n"
                "    match vals:\n"
                "        case [first, *rest]:\n"
                "            _ = (first, rest)\n"
                "    mapping = {'a': 1, 'a': 2}\n"
                "    return undefined_typo_var, mapping\n"
                "def dup():\n"
                "    return 1\n"
                "def dup():\n"
                "    return 2\n"
            ),
            "pkg/star_ok.py": "from math import *\ndef f():\n    return sin(0)\n",
            "pkg/syntax_bad.py": "def broken(:\n    pass\n",
            "pyproject.toml": (
                "[project]\n"
                'name = "polyglot"\n'
                'version = "1.0.0"\n'
                'readme = "MISSING_README.md"\n'
                'dependencies = ["ok>=1"]\n'
                "[project.scripts]\n"
                'poly = "pkg.app:missing_entry"\n'
                "[tool.pytest.ini_options]\n"
                'testpaths = ["missing_tests"]\n'
            ),
            "package.json": json.dumps({
                "name": "polyglot-web",
                "version": "2.0.0",
                "type": "module",
                "scripts": {"build": "node scripts/missing_build.js"},
                "bin": {"poly-cli": "scripts/missing_bin.js"},
            }, indent=2) + "\n",
            "tsconfig.json": (
                "{\n"
                "  // JSONC comment allowed\n"
                '  "compilerOptions": {\n'
                '    "target": "ES2022",\n'
                '    "rootDir": "src",\n'
                "  },\n"
                "  /* trailing comma ok */\n"
                '  "files": ["src/main.ts", "src/missing.ts",],\n'
                "}\n"
            ),
            "config/good.yaml": (
                "# Valid YAML with anchor & block scalar\n"
                "defaults: &defs\n"
                "  retries: 3\n"
                "service:\n"
                "  <<: *defs\n"
                "  name: coffee\n"
                "  note: |\n"
                "    line one\n"
                "    line two\n"
                "  tags: [alpha, beta]\n"
                "  items:\n"
                "    - id: 1\n"
                "      label: latte\n"
                "    - id: 2\n"
                "      label: mocha\n"
                "  config_file: missing_cfg.yaml\n"
            ),
            "config/dup.yaml": "host: localhost\nhost: 127.0.0.1\n",
            "config/bad_tab.yaml": "a:\n\tb: 1\n",
            "config/unsafe.yaml": "payload: !!python/object/apply:os.system ['echo hi']\n",
            "config/bomb.yaml": (
                "a: &a [1, 2, 3, 4]\n"
                "b: &b [*a, *a, *a, *a]\n"
                "c: &c [*b, *b, *b, *b]\n"
                "d: &d [*c, *c, *c, *c]\n"
                "e: &e [*d, *d, *d, *d]\n"
            ),
            "config/dup.json": '{\n  "k": 1,\n  "k": 2\n}\n',
            "src/utils.ts": "export function double(n: number): number { return n * 2; }\n",
            "src/main.ts": (
                "// TS ESM .js -> .ts resolution\n"
                "import { double } from './utils.js';\n"
                "import { ghost } from './does_not_exist';\n"
                "export const result = double(21) / 3;\n"
                "const re = /foo\\/bar/gi;\n"
                "const tpl = `hello ${`nested ${double(2)}`}!`;\n"
                "const list: Array<Record<string, number>> = [];\n"
                "export { re, tpl, list };\n"
            ),
            "src/cjs_mismatch.js": "const x = require('fs');\nmodule.exports = x;\n",
            "src/bad.ts": "export const x = 1 + ;\n",
            "src/bad.tsx": "export function App() { return <div><span>hi</div>; }\n",
            "src/good.tsx": "export function App() { return <><div>ok</div><img src='a.png' /></>; }\n",
            "src/conflict.js": (
                "const a = 1;\n"
                "<<<<<<< HEAD\n"
                "const b = 2;\n"
                "=======\n"
                "const b = 3;\n"
                ">>>>>>> feat\n"
            ),
            "src/bidi.py": "x = 'ok'\u202e\n",
            "web/index.html": (
                "<!doctype html><html><head><title>Demo</title>"
                "<link rel='stylesheet' href='style.css'>"
                "</head><body>"
                "<div id='dup'></div><div id='dup'></div>"
                "<script src='missing.js'></script>"
                "</body></html>\n"
            ),
            "web/style.css": (
                "body { color: #333; background: url('missing.png'); }\n"
                ".broken { margin: 0;\n"
            ),
            "junit-results.xml": (
                '<?xml version="1.0"?>'
                '<testsuite name="suite" tests="2" failures="1">'
                '<testcase name="test_ok"/>'
                '<testcase name="test_fail"><failure message="boom"/></testcase>'
                '</testsuite>\n'
            ),
            "xxe-junit.xml": (
                '<?xml version="1.0"?>'
                '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
                '<testsuite name="x"/>\n'
            ),
            "pytest-report.json": json.dumps({
                "summary": {"total": 3, "passed": 2, "failed": 1, "skipped": 0},
                "tests": [{"nodeid": "tests/test_x.py::test_bad", "outcome": "failed"}],
            }) + "\n",
        }
        for rel, content in files.items():
            p = repo / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        (repo / "link_out.py").symlink_to(cls.outside)

    def test_01_check_project_syntax_all_8_formats(self):
        async def run(session):
            res = _call_json(await session.call_tool("check_project_syntax", {
                "project": "polyglot",
                "files": [
                    {"path": "config/good.yaml", "format": "yaml"},
                    {"path": "config/dup.yaml", "format": "yaml"},
                    {"path": "config/bad_tab.yaml", "format": "yaml"},
                    {"path": "config/unsafe.yaml", "format": "yaml"},
                    {"path": "src/main.ts", "format": "typescript"},
                    {"path": "src/bad.ts", "format": "typescript"},
                    {"path": "src/good.tsx", "format": "tsx"},
                    {"path": "src/bad.tsx", "format": "tsx"},
                ],
            }))
            by_path = {r["path"]: r for r in res["files"]}
            self.assertEqual(by_path["config/good.yaml"]["status"], "parsed")
            self.assertEqual(by_path["config/dup.yaml"]["status"], "parsed")
            self.assertEqual(by_path["config/dup.yaml"]["duplicate_key_occurrences"], 1)
            self.assertEqual(by_path["config/bad_tab.yaml"]["status"], "syntax_error")
            self.assertEqual(by_path["config/bad_tab.yaml"]["reason"], "tab_indentation")
            self.assertEqual(by_path["config/unsafe.yaml"]["status"], "syntax_error")
            self.assertEqual(by_path["config/unsafe.yaml"]["reason"], "unsafe_yaml_tag")
            self.assertEqual(by_path["src/main.ts"]["status"], "parsed")
            self.assertEqual(by_path["src/bad.ts"]["status"], "syntax_error")
            self.assertEqual(by_path["src/good.tsx"]["status"], "parsed")
            self.assertEqual(by_path["src/bad.tsx"]["status"], "syntax_error")
            self.assertEqual(by_path["src/bad.tsx"]["reason"], "jsx_tag_mismatch")

            # Verify protected .env, symlink outside, and YAML syntax/alias bounds
            sec = _call_json(await session.call_tool("check_project_syntax", {
                "project": "polyglot",
                "files": [
                    {"path": ".env", "format": "yaml"},
                    {"path": "link_out.py", "format": "python"},
                    {"path": "pkg/helpers.py", "format": "python"},
                    {"path": "package.json", "format": "json"},
                    {"path": "pyproject.toml", "format": "toml"},
                    {"path": "src/cjs_mismatch.js", "format": "javascript"},
                ],
            }))
            rows = sec["files"]
            self.assertEqual(rows[0]["status"], "not_checked")
            self.assertEqual(rows[1]["status"], "not_checked")
            self.assertEqual(rows[2]["status"], "parsed")
            self.assertEqual(rows[3]["status"], "parsed")
            self.assertEqual(rows[4]["status"], "parsed")
            self.assertEqual(rows[5]["status"], "parsed")
            serialized = json.dumps(res) + json.dumps(sec)
            self.assertNotIn("SUPER_PRIVATE_ENV_VALUE_12345", serialized)
            self.assertNotIn("TOP_SECRET_OUTSIDE_TOKEN_999", serialized)
            self.assertNotIn(str(self.tmp), serialized)

        asyncio.run(_mcp_session(self.gemini, run))

    def test_02_diagnose_project_all_categories_and_null_args(self):
        async def run(session):
            res = _call_json(await session.call_tool("diagnose_project", {
                "project": "polyglot",
                "paths": None,
                "categories": None,
                "max_findings": 100,
            }))
            self.assertEqual(res["project"], "polyglot")
            vb = res["verification_boundary"]
            self.assertFalse(vb["runtime_verified"])
            self.assertFalse(vb["functional_tests_verified"])
            self.assertEqual(vb["static_check_status"], "failed")

            pairs = {(f["category"], f["code"], f["path"]) for f in res["findings"]}
            # Syntax
            self.assertIn(("syntax", "syntax_error", "pkg/syntax_bad.py"), pairs)
            self.assertIn(("syntax", "syntax_error", "config/bad_tab.yaml"), pairs)
            self.assertIn(("syntax", "syntax_error", "config/unsafe.yaml"), pairs)
            self.assertIn(("syntax", "duplicate_yaml_key", "config/dup.yaml"), pairs)
            self.assertIn(("syntax", "duplicate_json_key", "config/dup.json"), pairs)
            self.assertIn(("syntax", "syntax_error", "src/bad.ts"), pairs)
            self.assertIn(("syntax", "syntax_error", "src/bad.tsx"), pairs)
            # tsconfig.json JSONC must NOT fail syntax
            self.assertNotIn(("syntax", "syntax_error", "tsconfig.json"), pairs)

            # Python AST (zero false positives on star_ok, @overload, @value.setter, walrus, match)
            self.assertIn(("python", "missing_relative_import", "pkg/app.py"), pairs)
            self.assertIn(("python", "undefined_name", "pkg/app.py"), pairs)
            self.assertIn(("python", "duplicate_definition", "pkg/app.py"), pairs)
            self.assertIn(("python", "duplicate_dict_key", "pkg/app.py"), pairs)
            self.assertNotIn(("python", "undefined_name", "pkg/star_ok.py"), pairs)
            undef_details = [f["detail"] for f in res["findings"] if f["code"] == "undefined_name" and f["path"] == "pkg/app.py"]
            self.assertTrue(any("undefined_typo_var" in d for d in undef_details))
            self.assertFalse(any("greet" in d or "first" in d or "vals" in d or "n'" in d for d in undef_details))
            dup_details = [f["detail"] for f in res["findings"] if f["code"] == "duplicate_definition" and f["path"] == "pkg/app.py"]
            self.assertTrue(any("dup" in d for d in dup_details))
            self.assertFalse(any("parse" in d or "value" in d for d in dup_details))

            # JS/TS: missing_does_not_exist flagged; ./utils.js -> ./utils.ts NOT flagged; ESM/CJS flagged
            self.assertIn(("js_ts", "missing_relative_import", "src/main.ts"), pairs)
            missing_ts = [f["detail"] for f in res["findings"] if f["code"] == "missing_relative_import" and f["path"] == "src/main.ts"]
            self.assertTrue(any("does_not_exist" in d for d in missing_ts))
            self.assertFalse(any("utils.js" in d for d in missing_ts))
            self.assertIn(("js_ts", "esm_cjs_mismatch", "src/cjs_mismatch.js"), pairs)

            # Config & cross-file consistency
            self.assertIn(("config", "missing_config_path", "pyproject.toml"), pairs)
            self.assertIn(("config", "broken_entrypoint", "pyproject.toml"), pairs)
            self.assertIn(("config", "missing_config_path", "package.json"), pairs)
            self.assertIn(("config", "missing_config_path", "tsconfig.json"), pairs)
            self.assertIn(("config", "missing_config_path", "config/good.yaml"), pairs)
            self.assertIn(("config", "version_mismatch", "pyproject.toml"), pairs)

            # Web
            self.assertIn(("web", "broken_asset_ref", "web/index.html"), pairs)
            self.assertIn(("web", "duplicate_html_id", "web/index.html"), pairs)
            self.assertIn(("web", "css_syntax_error", "web/style.css"), pairs)
            self.assertIn(("web", "broken_asset_ref", "web/style.css"), pairs)

            # Integrity (conflict caught in code, ignored in README fenced block)
            self.assertIn(("integrity", "merge_conflict_marker", "src/conflict.js"), pairs)
            self.assertNotIn(("integrity", "merge_conflict_marker", "README.md"), pairs)
            self.assertIn(("integrity", "bidi_control_char", "src/bidi.py"), pairs)
            self.assertIn(("integrity", "broken_markdown_link", "README.md"), pairs)

            # Reports (JUnit + JSON parsed; XXE rejected)
            self.assertIn(("reports", "unsafe_xml_doctype", "xxe-junit.xml"), pairs)
            rep_by_path = {r["path"]: r for r in res["test_reports"]}
            self.assertEqual(rep_by_path["junit-results.xml"]["failed"], 1)
            self.assertEqual(rep_by_path["junit-results.xml"]["passed"], 1)
            self.assertEqual(rep_by_path["pytest-report.json"]["failed"], 1)

            # Secret & host-path non-leakage
            raw = json.dumps(res)
            self.assertNotIn("SUPER_PRIVATE_ENV_VALUE_12345", raw)
            self.assertNotIn("TOP_SECRET_OUTSIDE_TOKEN_999", raw)
            self.assertNotIn(str(self.tmp), raw)

        asyncio.run(_mcp_session(self.gemini, run))

    def test_03_bridge_diagnose_cli_and_clean_recheck(self):
        proc = _run([str(self.bridge), "diagnose", "polyglot", "--categories", "syntax", "--json"], check=False)
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertEqual(data["categories_checked"], ["syntax"])
        self.assertGreater(data["summary"]["errors"], 0)

        # Clean isolated project should pass cleanly
        clean = self.tmp / "clean_proj"
        clean.mkdir()
        (clean / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
        (clean / "cfg.yaml").write_text("name: clean\nport: 8080\n", encoding="utf-8")
        _run([str(self.bridge), "add", str(clean), "--name", "clean_app", "--edit"])
        c_proc = _run([str(self.bridge), "diagnose", "clean_app", "--json"], check=True)
        c_data = json.loads(c_proc.stdout)
        self.assertEqual(c_data["verification_boundary"]["static_check_status"], "passed")
        self.assertEqual(c_data["summary"]["errors"], 0)
        self.assertFalse(c_data["verification_boundary"]["runtime_verified"])

    def test_04_neon_audit_regression_fixes(self):
        reg = self.tmp / "neon_reg"
        reg.mkdir()
        (reg / "src").mkdir()
        (reg / "pkg").mkdir()
        (reg / "pkg" / "__init__.py").write_text("", encoding="utf-8")
        (reg / "pkg" / "cli.py").write_text("def main():\n    return 0\n", encoding="utf-8")
        (reg / "pkg" / "entry.py").write_text("from .cli import main\n", encoding="utf-8")
        (reg / "pyproject.toml").write_text(
            '[project]\nname = "r"\nversion = "1.0.0"\n[project.scripts]\napp = "pkg.entry:main"\n',
            encoding="utf-8",
        )
        # BLOCKER-1: YAML billion-laughs DAG bomb must be stopped cleanly without hang/OOM
        (reg / "bomb_dag.yaml").write_text(
            "a: &a [1, 1, 1, 1, 1, 1, 1, 1, 1, 1]\n"
            "b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]\n"
            "c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]\n"
            "d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]\n"
            "e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d, *d]\n",
            encoding="utf-8",
        )
        # BLOCKER-2: TS generics ending in >; / >>;
        (reg / "src" / "generics.ts").write_text(
            "type Ids = Array<string>;\n"
            "type Matrix = Array<Array<number>>;\n"
            "export interface Foo { items: Set<string>; }\n"
            "const x = {} as Record<string, unknown>;\n"
            "export { x };\n",
            encoding="utf-8",
        )
        # HIGH-1: deep JSON, deep TOML, bad JSON test report
        (reg / "deep.json").write_text("[" * 1500 + "]" * 1500, encoding="utf-8")
        (reg / "deep.toml").write_text("a = " + "{x = " * 2000 + "1" + "}" * 2000, encoding="utf-8")
        (reg / "test-report.json").write_text('{"summary": {"total": "not_an_int"}}', encoding="utf-8")
        # HIGH-2: semicolon-less imports, semicolon-less if/else, keyword props, regex after if()
        (reg / "src" / "idioms.ts").write_text(
            'import a from "./missing_a"\n'
            'import b from "./missing_b"\n'
            'export const obj = { else: 1, catch: 2, finally: 3 };\n'
            'export function f(x: number) {\n'
            '  const v = 1\n'
            '  if (x) return v;\n'
            '  else return 2;\n'
            '}\n'
            'export function g(stats: { default: number; total: number }) {\n'
            '  return stats.default / stats.total;\n'
            '}\n'
            'export function h(flag: boolean, s: string) {\n'
            "  if (flag) /'/.test(s);\n"
            '  return [a, b];\n'
            '}\n',
            encoding="utf-8",
        )
        # HIGH-4: unsafe YAML tags in flow collections / mapping keys / compact seq
        (reg / "unsafe_flow.yaml").write_text("[!!python/name]\n", encoding="utf-8")
        (reg / "unsafe_map.yaml").write_text("{a: !ruby/object}\n", encoding="utf-8")
        (reg / "unsafe_key.yaml").write_text("!!python/object key: val\n", encoding="utf-8")
        (reg / "unsafe_seq.yaml").write_text("- !!python/object/apply: os.system\n", encoding="utf-8")
        # MEDIUM-1: valid CI YAML with tabs in block scalar, merge override, flow URL, 1/true keys
        (reg / "valid_ci.yaml").write_text(
            "base: &b\n"
            "  a: 1\n"
            "child:\n"
            "  <<: *b\n"
            "  a: 2\n"
            "cfg: {url: https://example.com}\n"
            "flags:\n"
            "  1: one\n"
            "  true: yes\n"
            "script: |\n"
            "  if true; then\n"
            "  \techo hi\n"
            "  fi\n",
            encoding="utf-8",
        )
        # MEDIUM-2: generic TSX component + comment apostrophe + template attr
        (reg / "src" / "comp.tsx").write_text(
            "export function Demo(a: string) {\n"
            "  return (\n"
            "    <div\n"
            "      // don't break\n"
            "      title={`it's ${a}`}\n"
            "    >\n"
            '      <Select<string> value="x">ok</Select>\n'
            "    </div>\n"
            "  );\n"
            "}\n",
            encoding="utf-8",
        )
        # MEDIUM-5: tsconfig.app.json, escaped dup JSON key, CSS comment url(), MD inline code
        (reg / "tsconfig.app.json").write_text("{\n  // comment\n  \"compilerOptions\": {},\n}\n", encoding="utf-8")
        (reg / "esc_dup.json").write_text('{"a": 1, "\\u0061": 2, "n": 3, "\\n": 4}\n', encoding="utf-8")
        (reg / "style.css").write_text("/* background: url('ignored.png'); */\nbody { color: black; }\n", encoding="utf-8")
        (reg / "doc.md").write_text("Inline `[ok](missing.md)` ignored.\n", encoding="utf-8")
        (reg / "tpl.html").write_text('<script src="{{ static_url }}"></script>\n', encoding="utf-8")
        (reg / "pkg" / "py312.py").write_text(
            "class Stack[T](list[T]):\n    pass\n"
            "f = lambda x: (y := x + 1) + y\n",
            encoding="utf-8",
        )
        _run([str(self.bridge), "add", str(reg), "--name", "neon_reg", "--edit"])
        proc = _run([str(self.bridge), "diagnose", "neon_reg", "--max-findings", "100", "--json"], check=False)
        data = json.loads(proc.stdout)
        pairs = {(f["category"], f["code"], f["path"]) for f in data["findings"]}
        skipped_paths = {s["path"] for s in data["skipped"]}

        # BLOCKER-1
        self.assertIn("bomb_dag.yaml", skipped_paths)
        # BLOCKER-2
        self.assertNotIn(("syntax", "syntax_error", "src/generics.ts"), pairs)
        # HIGH-1
        self.assertIn("deep.json", skipped_paths)
        self.assertIn("deep.toml", skipped_paths)
        # HIGH-2: idioms.ts parsed AND BOTH semicolon-less missing imports detected
        self.assertNotIn(("syntax", "syntax_error", "src/idioms.ts"), pairs)
        idiom_imports = [f["detail"] for f in data["findings"] if f["code"] == "missing_relative_import" and f["path"] == "src/idioms.ts"]
        self.assertTrue(any("missing_a" in d for d in idiom_imports))
        self.assertTrue(any("missing_b" in d for d in idiom_imports))
        # HIGH-4
        for yp in ("unsafe_flow.yaml", "unsafe_map.yaml", "unsafe_key.yaml", "unsafe_seq.yaml"):
            self.assertIn(("syntax", "syntax_error", yp), pairs, f"Expected unsafe tag error for {yp}")
        # MEDIUM-1
        self.assertNotIn(("syntax", "syntax_error", "valid_ci.yaml"), pairs)
        self.assertNotIn(("syntax", "duplicate_yaml_key", "valid_ci.yaml"), pairs)
        # MEDIUM-2
        self.assertNotIn(("syntax", "syntax_error", "src/comp.tsx"), pairs)
        # MEDIUM-5
        self.assertNotIn(("syntax", "syntax_error", "tsconfig.app.json"), pairs)
        self.assertNotIn(("config", "broken_entrypoint", "pyproject.toml"), pairs)
        self.assertNotIn(("web", "broken_asset_ref", "style.css"), pairs)
        self.assertNotIn(("integrity", "broken_markdown_link", "doc.md"), pairs)
        self.assertNotIn(("web", "broken_asset_ref", "tpl.html"), pairs)
        esc_dups = [f["detail"] for f in data["findings"] if f["code"] == "duplicate_json_key" and f["path"] == "esc_dup.json"]
        self.assertEqual(len(esc_dups), 1)
        self.assertIn("'a'", esc_dups[0])
        # LOW Python 3.12 generic class & lambda walrus
        self.assertNotIn(("python", "undefined_name", "pkg/py312.py"), pairs)

        # HIGH-3: disabled bridge diagnose must emit clean JSON error, NOT raw traceback
        _run([str(self.bridge), "disable"])
        try:
            d_proc = _run([str(self.bridge), "diagnose", "neon_reg", "--json"], check=False)
            self.assertEqual(d_proc.returncode, 1)
            err_json = json.loads(d_proc.stdout)
            self.assertFalse(err_json.get("ok", True))
            self.assertNotIn("Traceback", d_proc.stderr)
        finally:
            _run([str(self.bridge), "enable"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
