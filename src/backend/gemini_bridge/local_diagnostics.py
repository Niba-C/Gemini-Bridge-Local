"""Universal multi-language static analysis and config diagnostics (read-only, zero execution).

Provides `diagnose_project` MCP tool and `diagnose()` helper for the owner CLI.
Strictly uses dirfd + O_NOFOLLOW + sensitive-file filtering from `local_inspection`.
Never runs subprocesses, imports project modules, accesses the network, or leaks secrets.
"""
from __future__ import annotations

import asyncio
import ast
import builtins
from codecs import BOM_UTF8
from collections import deque
from dataclasses import dataclass
from html.parser import HTMLParser
import json
import os
from pathlib import PurePosixPath
import re
import stat
from time import monotonic
import tomllib
from typing import Annotated, Any, Literal
from urllib.parse import unquote
import warnings
import xml.etree.ElementTree as ET

from pathspec import GitIgnoreSpec
from pydantic import Field

from .local_inspection import (
    Boundary,
    Budget,
    MAX_IGNORE_BYTES,
    PRUNE,
    READ_ONLY,
    _inspection,
    _json_bytes,
    _posix,
    _protected,
    _reason,
)
from .local_js_ts import check_js_ts
from .local_syntax import _AST_WARNINGS, MAX_NESTING, _admit, _check_json, _check_toml, _python_encoding
from .local_yaml import parse_yaml

DiagCategory = Literal["syntax", "python", "js_ts", "config", "web", "integrity", "reports"]
ALL_CATEGORIES: tuple[DiagCategory, ...] = (
    "syntax", "python", "js_ts", "config", "web", "integrity", "reports"
)

MAX_SCAN_FILES = 128
MAX_FILE_BYTES = 64 * 1024
MAX_TOTAL_BYTES = 2 * 1024 * 1024
MAX_RESULT_BYTES = 24 * 1024
MAX_FINDINGS_HARD = 100
SCAN_TIMEOUT_SECONDS = 4.0

_DIAG_PRUNE = PRUNE | frozenset({
    ".git", ".venv", "venv", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    ".next", ".nuxt", "coverage", ".tox", ".eggs",
})

_JS_TS_EXTS = {
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".jsx": "jsx",
    ".tsx": "tsx",
}
_JS_TS_RESOLVE_EXTS = (".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".json")
_CONFIG_PATH_KEYS = frozenset({
    "file", "path", "config_file", "schema", "template", "entry", "script",
    "readme", "menu_file", "data_file", "output_file", "input_file",
})
_PATH_EXT_RE = re.compile(r"\.[A-Za-z0-9]{1,10}$")
_URL_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_BIDI_CHARS = frozenset({
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069",
    "\u200e", "\u200f",
})
_PY_BUILTINS = frozenset(dir(builtins)) | frozenset({
    "__name__", "__file__", "__doc__", "__package__", "__spec__",
    "__loader__", "__cached__", "__builtins__", "__all__", "__path__",
    "__annotations__", "__debug__", "__build_class__",
})
_SEVERITY_RANK = {"error": 0, "warning": 1, "info": 2}
_MD_LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
_CSS_URL_RE = re.compile(r"url\(\s*(['\"]?)([^)'\"]+)\1\s*\)", re.IGNORECASE)
_CSS_IMPORT_RE = re.compile(r"@import\s+(['\"])([^'\"]+)\1", re.IGNORECASE)
_SCRIPT_PATH_RE = re.compile(
    r"(?:^|[;&|]\s*)(?:node|python3?|bash|sh)\s+(?:-[A-Za-z]+\s+)*(\.?\.?/?[A-Za-z0-9_./-]+\.(?:js|mjs|cjs|ts|py|sh))(?:\s|$)"
)
_JUNIT_NAME_RE = re.compile(r"(?:junit|test[-_]?results?|pytest).*\.xml$", re.IGNORECASE)
_JSON_REPORT_NAME_RE = re.compile(r"(?:test[-_]?report|pytest[-_]?report|vitest[-_]?report|jest[-_]?report).*\.json$", re.IGNORECASE)
_DOC_EXTS = frozenset({".md", ".markdown"})
_CODE_CONFIG_EXTS = frozenset({
    ".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx",
    ".json", ".toml", ".yaml", ".yml", ".html", ".htm", ".css", ".sh", ".md", ".txt",
})
_MAX_DETAIL_LEN = 120
_MAX_FAILED_CASES = 10
_CHECK_EXTS = _CODE_CONFIG_EXTS | frozenset({".xml"})
_REPORT_MAX_BYTES = 128 * 1024


_ABS_PATH_FRAG_RE = re.compile(r"(?:/Users/|/home/|/private/|/var/|/tmp/)[^\s'\",)]+")


def _safe_text(value: str, limit: int = _MAX_DETAIL_LEN) -> str:
    cleaned = "".join(ch for ch in str(value) if 32 <= ord(ch) < 127 or ord(ch) >= 160)
    # Never echo absolute host paths
    if cleaned.startswith("/") or cleaned.startswith("~"):
        cleaned = cleaned.rsplit("/", 1)[-1] or "<path>"
    else:
        cleaned = _ABS_PATH_FRAG_RE.sub("<path>", cleaned)
    return cleaned[:limit]


def _rel_dir(path: str) -> str:
    parent = str(PurePosixPath(path).parent)
    return "" if parent == "." else parent


def _norm_rel(base_dir: str, ref: str) -> str | None:
    """Resolve relative ref against base_dir without escaping project root.
    Returns normalized posix path, or None if escaping root.
    """
    ref = ref.strip().replace("\\", "/")
    if not ref or ref.startswith(("/", "~")) or _URL_SCHEME_RE.match(ref):
        return None
    parts: list[str] = [p for p in base_dir.split("/") if p] if base_dir else []
    for seg in ref.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            if not parts:
                return None
            parts.pop()
        else:
            parts.append(seg)
    return "/".join(parts) if parts else None


def _is_escaping_rel(base_dir: str, ref: str) -> bool:
    if ref.startswith(("/", "~")) or _URL_SCHEME_RE.match(ref):
        return False
    parts: list[str] = [p for p in base_dir.split("/") if p] if base_dir else []
    for seg in ref.replace("\\", "/").split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            if not parts:
                return True
            parts.pop()
        else:
            parts.append(seg)
    return False


def _strip_jsonc(source: str) -> str:
    """Strip // and /* */ comments and trailing commas from JSONC (e.g. tsconfig.json)."""
    out: list[str] = []
    i = 0
    n = len(source)
    in_str = False
    escaped = False
    while i < n:
        ch = source[i]
        if in_str:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            i += 2
            closed = False
            while i + 1 < n:
                if source[i] == "*" and source[i + 1] == "/":
                    i += 2
                    closed = True
                    break
                if source[i] == "\n":
                    out.append("\n")
                i += 1
            if not closed:
                raise ValueError("unterminated_comment")
            continue
        out.append(ch)
        i += 1
    no_comments = "".join(out)
    # Remove trailing commas outside strings
    res: list[str] = []
    i = 0
    n = len(no_comments)
    in_str = False
    escaped = False
    while i < n:
        ch = no_comments[i]
        if in_str:
            res.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            res.append(ch)
            i += 1
            continue
        if ch == ",":
            j = i + 1
            while j < n and no_comments[j] in " \t\r\n":
                j += 1
            if j < n and no_comments[j] in "}]":
                i += 1
                continue
        res.append(ch)
        i += 1
    return "".join(res)


def _scan_json_duplicate_keys(source: str) -> list[dict[str, Any]]:
    """Linear-time line-aware duplicate key scanner for JSON objects."""
    dups: list[dict[str, Any]] = []
    i = 0
    n = len(source)
    line = 1
    # Stack of (kind, seen_keys, expect_key)
    stack: list[list[Any]] = []

    def adv(k: int = 1) -> None:
        nonlocal i, line
        for _ in range(k):
            if i < n:
                if source[i] == "\n":
                    line += 1
                i += 1

    while i < n:
        ch = source[i]
        if ch in " \t\r\n":
            adv()
            continue
        if ch == "{":
            if stack and stack[-1][0] == "obj":
                stack[-1][2] = False
            stack.append(["obj", set(), True])
            adv()
            continue
        if ch == "}":
            if stack and stack[-1][0] == "obj":
                stack.pop()
            adv()
            continue
        if ch == "[":
            if stack and stack[-1][0] == "obj":
                stack[-1][2] = False
            stack.append(["arr", None, False])
            adv()
            continue
        if ch == "]":
            if stack and stack[-1][0] == "arr":
                stack.pop()
            adv()
            continue
        if ch == ",":
            if stack and stack[-1][0] == "obj":
                stack[-1][2] = True
            adv()
            continue
        if ch == ":":
            if stack and stack[-1][0] == "obj":
                stack[-1][2] = False
            adv()
            continue
        if ch == '"':
            key_line = line
            str_start = i
            adv()
            while i < n:
                c = source[i]
                if c == "\\":
                    adv(2)
                    continue
                if c == '"':
                    adv()
                    break
                adv()
            raw_token = source[str_start:i]
            if stack and stack[-1][0] == "obj" and stack[-1][2]:
                try:
                    key_name = json.loads(raw_token)
                except ValueError:
                    key_name = raw_token.strip('"')
                seen: set[str] = stack[-1][1]
                if key_name in seen:
                    dups.append({"key": _safe_text(key_name, 48), "line": key_line})
                seen.add(key_name)
                stack[-1][2] = False
            continue
        adv()
    return dups


@dataclass
class _DiagContext:
    inspection: Any
    deadline: float
    findings: list[dict[str, Any]]
    skipped: list[dict[str, str]]
    test_reports: list[dict[str, Any]]
    all_files: set[str]
    all_dirs: set[str]
    file_contents: dict[str, str]
    exists_cache: dict[str, bool]

    def tick(self) -> None:
        if monotonic() >= self.deadline:
            raise Boundary("time_budget")

    def add(
        self,
        *,
        category: str,
        severity: Literal["error", "warning", "info"],
        code: str,
        path: str,
        line: int | None = None,
        column: int | None = None,
        detail: str = "",
    ) -> None:
        entry: dict[str, Any] = {
            "category": category,
            "severity": severity,
            "code": code,
            "path": path,
        }
        if isinstance(line, int) and line > 0:
            entry["line"] = line
        if isinstance(column, int) and column > 0:
            entry["column"] = column
        if detail:
            entry["detail"] = _safe_text(detail)
        self.findings.append(entry)

    def path_exists(self, rel_path: str) -> bool:
        """Check whether a regular file or directory exists safely inside root via O_NOFOLLOW."""
        if not rel_path:
            return False
        if rel_path in self.all_files or rel_path in self.all_dirs:
            return True
        if rel_path in self.exists_cache:
            return self.exists_cache[rel_path]
        exists = False
        try:
            parts = self.inspection.check_path(rel_path)
            with self.inspection.directory(parts[:-1]) as parent:
                info = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
                exists = stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)
        except (Boundary, OSError):
            exists = False
        self.exists_cache[rel_path] = exists
        return exists

    def file_exists(self, rel_path: str) -> bool:
        if not rel_path:
            return False
        if rel_path in self.all_files:
            return True
        if rel_path in self.all_dirs:
            return False
        try:
            parts = self.inspection.check_path(rel_path)
            with self.inspection.directory(parts[:-1]) as parent:
                info = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
                return stat.S_ISREG(info.st_mode)
        except (Boundary, OSError):
            return False


def _load_gitignore(inspection: Any) -> GitIgnoreSpec | None:
    lines: list[str] = []
    for rel in (".gitignore", ".git/info/exclude"):
        try:
            parts = inspection.check_path(rel)
            raw = inspection.read(parts, Budget(MAX_IGNORE_BYTES), MAX_IGNORE_BYTES)
            lines.extend(raw.decode("utf-8", errors="ignore").splitlines())
        except (Boundary, OSError, UnicodeError):
            continue
    if not lines:
        return None
    try:
        return GitIgnoreSpec.from_lines(lines)
    except (ValueError, re.error):
        return None


def _collect_project_paths(
    inspection: Any,
    explicit_paths: list[str] | None,
    deadline: float,
) -> tuple[list[str], set[str], set[str], list[dict[str, str]]]:
    """Return (target_files, all_files_seen, all_dirs_seen, skipped)."""
    skipped: list[dict[str, str]] = []
    all_files: set[str] = set()
    all_dirs: set[str] = set()

    if explicit_paths is not None:
        targets: list[str] = []
        seen: set[str] = set()
        for idx, raw in enumerate(explicit_paths):
            if monotonic() >= deadline:
                skipped.append({"path": f"<item:{idx}>", "reason": "time_budget"})
                break
            try:
                parts = inspection.check_path(raw)
                rel = _posix(parts)
            except Boundary as exc:
                skipped.append({"path": f"<item:{idx}>", "reason": _reason(exc)})
                continue
            if rel in seen:
                continue
            seen.add(rel)
            targets.append(rel)
            # Only register verified existing regular non-symlink files in all_files
            try:
                with inspection.directory(parts[:-1]) as parent:
                    info = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
                    if stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                        all_files.add(rel)
            except (Boundary, OSError):
                pass
        return targets, all_files, all_dirs, skipped

    ignore = _load_gitignore(inspection)
    targets = []
    queue: deque[tuple[str, ...]] = deque([()])
    scanned_dirs = 0
    while queue:
        if monotonic() >= deadline or scanned_dirs >= 512:
            skipped.append({"path": ".", "reason": "scan_budget"})
            break
        cur = queue.popleft()
        scanned_dirs += 1
        try:
            with inspection.directory(cur) as dirfd:
                raw_entries = []
                with os.scandir(dirfd) as it:
                    for count, entry in enumerate(it):
                        if count >= 2048 or monotonic() >= deadline:
                            skipped.append({"path": _posix(cur), "reason": "scan_budget"})
                            break
                        raw_entries.append(entry)
                for entry in sorted(raw_entries, key=lambda e: e.name):
                    if monotonic() >= deadline:
                        break
                    name = entry.name
                    if name in _DIAG_PRUNE:
                        continue
                    try:
                        info = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if stat.S_ISLNK(info.st_mode):
                        continue
                    try:
                        rel_parts = inspection.check_child(cur, name)
                    except Boundary:
                        continue
                    rel = _posix(rel_parts)
                    if stat.S_ISDIR(info.st_mode):
                        if ignore and ignore.match_file(rel + "/"):
                            continue
                        all_dirs.add(rel)
                        queue.append(rel_parts)
                    elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                        if ignore and ignore.match_file(rel):
                            continue
                        all_files.add(rel)
                        ext = PurePosixPath(name).suffix.lower()
                        if ext in _CHECK_EXTS:
                            if len(targets) < MAX_SCAN_FILES:
                                targets.append(rel)
        except (Boundary, OSError):
            continue
    return targets, all_files, all_dirs, skipped


# ---------------------------------------------------------------------------
# Python AST Scope & Diagnostic Checks
# ---------------------------------------------------------------------------

def _is_type_checking_guard(test: ast.expr) -> bool:
    if isinstance(test, ast.Name) and test.id == "TYPE_CHECKING":
        return True
    if isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING":
        return True
    return False


def _collect_pattern_names(pattern: ast.pattern, out: set[str]) -> None:
    if isinstance(pattern, ast.MatchAs):
        if pattern.name:
            out.add(pattern.name)
        if pattern.pattern is not None:
            _collect_pattern_names(pattern.pattern, out)
    elif isinstance(pattern, ast.MatchStar):
        if pattern.name:
            out.add(pattern.name)
    elif isinstance(pattern, ast.MatchMapping):
        if pattern.rest:
            out.add(pattern.rest)
        for p in pattern.patterns:
            _collect_pattern_names(p, out)
    elif isinstance(pattern, ast.MatchSequence):
        for p in pattern.patterns:
            _collect_pattern_names(p, out)
    elif isinstance(pattern, ast.MatchClass):
        for p in pattern.patterns:
            _collect_pattern_names(p, out)
        for p in pattern.kwd_patterns:
            _collect_pattern_names(p, out)
    elif isinstance(pattern, ast.MatchOr):
        for p in pattern.patterns:
            _collect_pattern_names(p, out)


def _collect_target_names(target: ast.AST, out: set[str]) -> None:
    if isinstance(target, ast.Name):
        out.add(target.id)
    elif isinstance(target, (ast.Tuple, ast.List)):
        for elt in target.elts:
            _collect_target_names(elt, out)
    elif isinstance(target, ast.Starred):
        _collect_target_names(target.value, out)


def _collect_defined_in_block(stmts: list[ast.stmt], *, is_class: bool = False) -> tuple[set[str], set[str], bool]:
    """Return (bound_names, global_or_nonlocal_names, has_star_import)."""
    bound: set[str] = set()
    declared_outer: set[str] = set()
    has_star = False

    def walk(node: ast.AST) -> None:
        nonlocal has_star
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(node.name)
            return
        if isinstance(node, ast.Lambda):
            return
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            # Walrus operators inside comprehensions leak into enclosing scope
            for sub in ast.walk(node):
                if isinstance(sub, ast.NamedExpr) and isinstance(sub.target, ast.Name):
                    bound.add(sub.target.id)
            return
        if isinstance(node, ast.Global):
            declared_outer.update(node.names)
            return
        if isinstance(node, ast.Nonlocal):
            declared_outer.update(node.names)
            return
        if isinstance(node, ast.Import):
            for alias in node.names:
                bound.add(alias.asname or alias.name.split(".")[0])
            return
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name == "*":
                    has_star = True
                else:
                    bound.add(alias.asname or alias.name)
            return
        if isinstance(node, ast.Assign):
            for t in node.targets:
                _collect_target_names(t, bound)
        elif isinstance(node, ast.AnnAssign):
            if isinstance(node.target, ast.Name):
                bound.add(node.target.id)
        elif isinstance(node, ast.AugAssign):
            _collect_target_names(node.target, bound)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            _collect_target_names(node.target, bound)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars is not None:
                    _collect_target_names(item.optional_vars, bound)
        elif isinstance(node, ast.ExceptHandler):
            if node.name:
                bound.add(node.name)
        elif isinstance(node, ast.NamedExpr):
            if isinstance(node.target, ast.Name):
                bound.add(node.target.id)
        elif isinstance(node, ast.Match):
            for case in node.cases:
                _collect_pattern_names(case.pattern, bound)
        elif isinstance(node, ast.TypeAlias):
            if isinstance(node.name, ast.Name):
                bound.add(node.name.id)
        for child in ast.iter_child_nodes(node):
            walk(child)

    for s in stmts:
        walk(s)
    return bound - declared_outer, declared_outer, has_star


def _decorator_exempt(node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) -> bool:
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    for dec in node.decorator_list:
        if isinstance(dec, ast.Name) and dec.id == "overload":
            return True
        if isinstance(dec, ast.Attribute) and dec.attr in {"overload", "setter", "deleter", "getter"}:
            return True
    return False


def _resolve_py_relative_import(ctx: _DiagContext, path: str, level: int, module: str | None) -> str:
    """Return 'ok', 'missing', or 'escapes'."""
    parts = [p for p in _rel_dir(path).split("/") if p]
    up = level - 1
    if up > len(parts):
        return "escapes"
    if up:
        parts = parts[:-up]
    if module:
        parts.extend(module.split("."))
    base = "/".join(parts)
    if not base:
        return "ok"
    if ctx.file_exists(f"{base}.py") or ctx.file_exists(f"{base}/__init__.py"):
        return "ok"
    if ctx.path_exists(base):
        return "ok"
    return "missing"


def _check_python_ast(ctx: _DiagContext, path: str, source: str) -> None:
    try:
        with _AST_WARNINGS, warnings.catch_warnings(action="ignore", category=SyntaxWarning):
            warnings.simplefilter("ignore", DeprecationWarning)
            tree = ast.parse(source, filename="<local-diag>", mode="exec")
    except (SyntaxError, RecursionError, ValueError, MemoryError, OverflowError, SystemError):
        return

    # 1. Duplicate dict literal keys
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            seen_keys: set[tuple[type, Any]] = set()
            for k in node.keys:
                if isinstance(k, ast.Constant) and isinstance(k.value, (str, bytes, int, float, bool, type(None))):
                    sig = (type(k.value), k.value)
                    if sig in seen_keys:
                        ctx.add(
                            category="python",
                            severity="warning",
                            code="duplicate_dict_key",
                            path=path,
                            line=k.lineno,
                            column=k.col_offset + 1,
                            detail=f"duplicate key {k.value!r}",
                        )
                    seen_keys.add(sig)

    # 2. Relative imports resolution
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.level > 0:
            status = _resolve_py_relative_import(ctx, path, node.level, node.module)
            if status == "escapes":
                ctx.add(
                    category="python",
                    severity="error",
                    code="relative_import_escapes_root",
                    path=path,
                    line=node.lineno,
                    column=node.col_offset + 1,
                    detail="relative import goes above project root",
                )
            elif status == "missing":
                # Also allow `from . import foo` where foo.py exists
                if not node.module and node.names and all(
                    _resolve_py_relative_import(ctx, path, node.level, a.name) == "ok" for a in node.names if a.name != "*"
                ):
                    continue
                mod_desc = "." * node.level + (node.module or "")
                ctx.add(
                    category="python",
                    severity="error",
                    code="missing_relative_import",
                    path=path,
                    line=node.lineno,
                    column=node.col_offset + 1,
                    detail=f"cannot resolve {mod_desc}",
                )

    # 3. Duplicate definitions in module/class/function bodies
    def check_dup_defs(stmts: list[ast.stmt]) -> None:
        seen_defs: dict[str, int] = {}
        for s in stmts:
            if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if _decorator_exempt(s):
                    continue
                if s.name in seen_defs and not s.name.startswith("_"):
                    ctx.add(
                        category="python",
                        severity="warning",
                        code="duplicate_definition",
                        path=path,
                        line=s.lineno,
                        column=s.col_offset + 1,
                        detail=f"redefines {s.name} (first at line {seen_defs[s.name]})",
                    )
                else:
                    seen_defs[s.name] = s.lineno
                if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    check_dup_defs(s.body)

    check_dup_defs(tree.body)

    # 4. Multi-scope undefined name analysis (skip if module uses `import *`)
    mod_bound, _, mod_has_star = _collect_defined_in_block(tree.body)
    if mod_has_star:
        return

    reported: set[tuple[str, int]] = set()

    def check_expr(node: ast.AST | None, env: list[set[str]]) -> None:
        if node is None:
            return
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            name = node.id
            if name in _PY_BUILTINS:
                return
            for scope in reversed(env):
                if name in scope:
                    return
            key = (name, getattr(node, "lineno", 0))
            if key not in reported:
                reported.add(key)
                ctx.add(
                    category="python",
                    severity="error",
                    code="undefined_name",
                    path=path,
                    line=getattr(node, "lineno", None),
                    column=getattr(node, "col_offset", 0) + 1,
                    detail=f"name '{name}' is not defined",
                )
            return
        if isinstance(node, ast.Lambda):
            params: set[str] = set()
            for arg in (
                *node.args.posonlyargs,
                *node.args.args,
                *node.args.kwonlyargs,
                *([node.args.vararg] if node.args.vararg else []),
                *([node.args.kwarg] if node.args.kwarg else []),
            ):
                params.add(arg.arg)
            # Walrus targets inside lambda body bind in enclosing scope
            walrus: set[str] = set()
            for sub in ast.walk(node.body):
                if isinstance(sub, ast.NamedExpr) and isinstance(sub.target, ast.Name):
                    walrus.add(sub.target.id)
            for d in node.args.defaults:
                check_expr(d, env)
            for d in node.args.kw_defaults:
                check_expr(d, env)
            check_expr(node.body, env + [params | walrus])
            return
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            comp_env = list(env)
            for gen in node.generators:
                check_expr(gen.iter, comp_env)
                t_names: set[str] = set()
                _collect_target_names(gen.target, t_names)
                comp_env.append(t_names)
                for cond in gen.ifs:
                    check_expr(cond, comp_env)
            if isinstance(node, ast.DictComp):
                check_expr(node.key, comp_env)
                check_expr(node.value, comp_env)
            else:
                check_expr(node.elt, comp_env)
            return
        if isinstance(node, ast.NamedExpr):
            check_expr(node.value, env)
            return
        for child in ast.iter_child_nodes(node):
            check_expr(child, env)

    def check_block(stmts: list[ast.stmt], env: list[set[str]]) -> None:
        for s in stmts:
            if isinstance(s, ast.If) and _is_type_checking_guard(s.test):
                continue
            if isinstance(s, (ast.Import, ast.ImportFrom, ast.Global, ast.Nonlocal, ast.Pass, ast.Break, ast.Continue, ast.TypeAlias)):
                continue
            if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for dec in s.decorator_list:
                    check_expr(dec, env)
                for d in s.args.defaults:
                    check_expr(d, env)
                for d in s.args.kw_defaults:
                    check_expr(d, env)
                # Skip annotations to prevent false positives on forward refs / stringized types
                params: set[str] = set()
                for arg in (
                    *s.args.posonlyargs,
                    *s.args.args,
                    *s.args.kwonlyargs,
                    *([s.args.vararg] if s.args.vararg else []),
                    *([s.args.kwarg] if s.args.kwarg else []),
                ):
                    params.add(arg.arg)
                if getattr(s, "type_params", None):
                    for tp in s.type_params:
                        if hasattr(tp, "name"):
                            params.add(tp.name)
                fn_bound, _, fn_star = _collect_defined_in_block(s.body)
                if fn_star:
                    continue
                check_block(s.body, env + [params | fn_bound])
                continue
            if isinstance(s, ast.ClassDef):
                for dec in s.decorator_list:
                    check_expr(dec, env)
                cls_params: set[str] = set()
                if getattr(s, "type_params", None):
                    for tp in s.type_params:
                        if hasattr(tp, "name"):
                            cls_params.add(tp.name)
                # Python 3.12 generic class bases see class type parameters (`class Stack[T](list[T]):`)
                base_env = env + ([cls_params] if cls_params else [])
                for b in s.bases:
                    check_expr(b, base_env)
                for kw in s.keywords:
                    check_expr(kw.value, base_env)
                cls_bound, _, cls_star = _collect_defined_in_block(s.body, is_class=True)
                if cls_star:
                    continue
                # Class body names are visible to class-level statements, NOT leaked into methods
                cls_env = base_env + [cls_bound]
                for member in s.body:
                    if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        check_block([member], base_env)
                    else:
                        check_block([member], cls_env)
                continue
            if isinstance(s, ast.AnnAssign):
                # Skip type annotation expression
                if s.value is not None:
                    check_expr(s.value, env)
                if not isinstance(s.target, ast.Name):
                    check_expr(s.target, env)
                continue
            if isinstance(s, ast.Assign):
                check_expr(s.value, env)
                for t in s.targets:
                    if isinstance(t, (ast.Attribute, ast.Subscript)):
                        check_expr(t, env)
                continue
            if isinstance(s, ast.AugAssign):
                check_expr(s.value, env)
                check_expr(s.target, env)
                continue
            if isinstance(s, ast.Expr):
                check_expr(s.value, env)
                continue
            if isinstance(s, ast.Return):
                check_expr(s.value, env)
                continue
            if isinstance(s, ast.Raise):
                check_expr(s.exc, env)
                check_expr(s.cause, env)
                continue
            if isinstance(s, ast.Assert):
                check_expr(s.test, env)
                check_expr(s.msg, env)
                continue
            if isinstance(s, ast.Delete):
                for t in s.targets:
                    if not isinstance(t, ast.Name):
                        check_expr(t, env)
                continue
            if isinstance(s, ast.If):
                check_expr(s.test, env)
                check_block(s.body, env)
                check_block(s.orelse, env)
                continue
            if isinstance(s, (ast.For, ast.AsyncFor)):
                check_expr(s.iter, env)
                check_block(s.body, env)
                check_block(s.orelse, env)
                continue
            if isinstance(s, ast.While):
                check_expr(s.test, env)
                check_block(s.body, env)
                check_block(s.orelse, env)
                continue
            if isinstance(s, (ast.With, ast.AsyncWith)):
                for item in s.items:
                    check_expr(item.context_expr, env)
                check_block(s.body, env)
                continue
            if isinstance(s, ast.Try) or (hasattr(ast, "TryStar") and isinstance(s, ast.TryStar)):
                check_block(s.body, env)
                for h in s.handlers:
                    check_expr(h.type, env)
                    check_block(h.body, env)
                check_block(s.orelse, env)
                check_block(s.finalbody, env)
                continue
            if isinstance(s, ast.Match):
                check_expr(s.subject, env)
                for case in s.cases:
                    pat_names: set[str] = set()
                    _collect_pattern_names(case.pattern, pat_names)
                    check_expr(case.guard, env + [pat_names])
                    check_block(case.body, env + [pat_names])
                continue

    check_block(tree.body, [mod_bound])


# ---------------------------------------------------------------------------
# JS / TS Relative Import & Module-System Checks
# ---------------------------------------------------------------------------

def _resolve_js_ts_specifier(ctx: _DiagContext, from_path: str, spec: str, dialect: str) -> str:
    """Return 'ok', 'missing', 'escapes', or 'external'."""
    if not (spec.startswith("./") or spec.startswith("../")):
        return "external"
    # Strip query/hash (e.g. ./style.css?raw)
    clean = spec.split("?", 1)[0].split("#", 1)[0]
    base_dir = _rel_dir(from_path)
    if _is_escaping_rel(base_dir, clean):
        return "escapes"
    target = _norm_rel(base_dir, clean)
    if not target:
        return "missing"
    if ctx.file_exists(target):
        return "ok"
    # TS ESM `.js` -> `.ts`/`.tsx` and `.jsx` -> `.tsx` mapping
    if dialect in ("typescript", "tsx"):
        for src_ext, mapped in ((".js", (".ts", ".tsx")), (".jsx", (".tsx",)), (".mjs", (".mts",)), (".cjs", (".cts",))):
            if target.endswith(src_ext):
                stem = target[: -len(src_ext)]
                for m_ext in mapped:
                    if ctx.file_exists(stem + m_ext):
                        return "ok"
    # Extensionless resolution
    for ext in _JS_TS_RESOLVE_EXTS:
        if ctx.file_exists(target + ext):
            return "ok"
    # Directory index resolution
    for ext in _JS_TS_RESOLVE_EXTS:
        if ctx.file_exists(f"{target}/index{ext}"):
            return "ok"
    return "missing"


def _nearest_pkg_type_module(pkg_types: dict[str, str | None], path: str) -> bool:
    cur = _rel_dir(path)
    while True:
        if cur in pkg_types:
            return pkg_types[cur] == "module"
        if not cur:
            break
        cur = _rel_dir(cur)
    return False


# ---------------------------------------------------------------------------
# Web (HTML / CSS) Checks
# ---------------------------------------------------------------------------

class _HtmlChecker(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.asset_refs: list[tuple[str, int]] = []
        self.ids: dict[str, list[int]] = {}
        self.stack: list[tuple[str, int]] = []
        self.unclosed: list[tuple[str, int]] = []
        self._core = frozenset({"html", "head", "body", "title", "script", "style"})

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        line, _ = self.getpos()
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if t in ("script", "img", "source") and attr_map.get("src"):
            self.asset_refs.append((attr_map["src"], line))
        elif t == "link" and attr_map.get("href"):
            self.asset_refs.append((attr_map["href"], line))
        el_id = attr_map.get("id", "").strip()
        if el_id:
            self.ids.setdefault(el_id, []).append(line)
        if t in self._core:
            self.stack.append((t, line))

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t not in self._core:
            return
        for idx in range(len(self.stack) - 1, -1, -1):
            if self.stack[idx][0] == t:
                # Any unclosed core tags above idx
                for unclosed_tag, u_line in self.stack[idx + 1 :]:
                    self.unclosed.append((unclosed_tag, u_line))
                del self.stack[idx:]
                return
        self.unclosed.append((t, self.getpos()[0]))


def _check_html(ctx: _DiagContext, path: str, source: str) -> None:
    parser = _HtmlChecker()
    try:
        parser.feed(source)
        parser.close()
    except Exception:
        return
    base_dir = _rel_dir(path)
    for ref, line in parser.asset_refs:
        raw_ref = ref.strip()
        if any(tok in raw_ref for tok in ("{{", "{%", "${", "<%")):
            continue
        clean = raw_ref.split("?", 1)[0].split("#", 1)[0]
        if not clean or clean.startswith(("#", "data:", "http://", "https://", "//", "mailto:", "tel:")):
            continue
        if clean.startswith("/") or _URL_SCHEME_RE.match(clean):
            continue
        target = _norm_rel(base_dir, unquote(clean))
        if target is None or not ctx.file_exists(target):
            ctx.add(
                category="web",
                severity="error",
                code="broken_asset_ref",
                path=path,
                line=line,
                detail=f"missing asset {_safe_text(clean, 64)}",
            )
    for el_id, lines in parser.ids.items():
        if len(lines) > 1:
            ctx.add(
                category="web",
                severity="warning",
                code="duplicate_html_id",
                path=path,
                line=lines[1],
                detail=f"duplicate id '{_safe_text(el_id, 40)}' (first at line {lines[0]})",
            )
    for tag, line in parser.unclosed + parser.stack:
        ctx.add(
            category="web",
            severity="warning",
            code="html_unclosed_tag",
            path=path,
            line=line,
            detail=f"unclosed/mismatched <{tag}>",
        )


def _strip_css_comments(source: str) -> str:
    """Replace CSS /* ... */ comments with spaces/newlines to prevent false asset matches."""
    out: list[str] = []
    i = 0
    n = len(source)
    in_str: str | None = None
    while i < n:
        ch = source[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(source[i + 1])
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in "\"'":
            in_str = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            i += 2
            while i + 1 < n and not (source[i] == "*" and source[i + 1] == "/"):
                if source[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _check_css(ctx: _DiagContext, path: str, source: str) -> None:
    i = 0
    n = len(source)
    line = 1
    depth = 0
    open_line = 1
    in_str: str | None = None
    str_line = 1
    while i < n:
        ch = source[i]
        if ch == "\n":
            line += 1
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            c_line = line
            i += 2
            closed = False
            while i + 1 < n:
                if source[i] == "\n":
                    line += 1
                if source[i] == "*" and source[i + 1] == "/":
                    i += 2
                    closed = True
                    break
                i += 1
            if not closed:
                ctx.add(category="web", severity="error", code="css_syntax_error", path=path, line=c_line, detail="unterminated CSS comment")
                return
            continue
        if ch in "\"'":
            in_str = ch
            str_line = line
            i += 1
            continue
        if ch == "{":
            if depth == 0:
                open_line = line
            depth += 1
        elif ch == "}":
            if depth == 0:
                ctx.add(category="web", severity="error", code="css_syntax_error", path=path, line=line, detail="unmatched closing brace '}'")
            else:
                depth -= 1
        i += 1
    if in_str:
        ctx.add(category="web", severity="error", code="css_syntax_error", path=path, line=str_line, detail="unterminated CSS string")
    if depth > 0:
        ctx.add(category="web", severity="error", code="css_syntax_error", path=path, line=open_line, detail="unclosed CSS brace '{'")

    base_dir = _rel_dir(path)
    no_comments = _strip_css_comments(source)
    for pattern in (_CSS_URL_RE, _CSS_IMPORT_RE):
        for m in pattern.finditer(no_comments):
            ref = m.group(2).strip().split("?", 1)[0].split("#", 1)[0]
            if not ref or ref.startswith(("data:", "http://", "https://", "//", "#")):
                continue
            if ref.startswith("/") or _URL_SCHEME_RE.match(ref):
                continue
            target = _norm_rel(base_dir, unquote(ref))
            ln = no_comments.count("\n", 0, m.start()) + 1
            if target is None or not ctx.file_exists(target):
                ctx.add(
                    category="web",
                    severity="error",
                    code="broken_asset_ref",
                    path=path,
                    line=ln,
                    detail=f"missing CSS asset {_safe_text(ref, 64)}",
                )


# ---------------------------------------------------------------------------
# Integrity Checks (merge conflicts, bidi, markdown links)
# ---------------------------------------------------------------------------

_INLINE_CODE_RE = re.compile(r"`+[^`]*`+")
_FENCE_RE = re.compile(r"^(`{3,}|~{3,})")


def _check_integrity(ctx: _DiagContext, path: str, source: str) -> None:
    is_md = PurePosixPath(path).suffix.lower() in _DOC_EXTS
    fence_char: str | None = None
    fence_len = 0
    conflict_start: int | None = None
    conflict_sep = False
    lines = source.splitlines()
    for lineno, line in enumerate(lines, start=1):
        stripped = line.lstrip()
        if is_md:
            fm = _FENCE_RE.match(stripped)
            if fm:
                marker = fm.group(1)
                if fence_char is None:
                    fence_char = marker[0]
                    fence_len = len(marker)
                elif marker[0] == fence_char and len(marker) >= fence_len and not stripped[len(marker):].strip():
                    fence_char = None
                    fence_len = 0
                continue
        in_fence = fence_char is not None
        # Bidi control characters in code/config files
        if not is_md and any(ch in _BIDI_CHARS for ch in line):
            ctx.add(
                category="integrity",
                severity="warning",
                code="bidi_control_char",
                path=path,
                line=lineno,
                detail="contains Unicode bidirectional control character",
            )
        # Merge conflict markers (outside markdown fenced blocks)
        if not in_fence:
            if line.startswith("<<<<<<< "):
                conflict_start = lineno
                conflict_sep = False
            elif conflict_start is not None and line.strip() == "=======":
                conflict_sep = True
            elif conflict_start is not None and conflict_sep and line.startswith(">>>>>>> "):
                ctx.add(
                    category="integrity",
                    severity="error",
                    code="merge_conflict_marker",
                    path=path,
                    line=conflict_start,
                    detail=f"unresolved Git merge conflict (lines {conflict_start}-{lineno})",
                )
                conflict_start = None
                conflict_sep = False
        # Broken Markdown relative links (ignore inline code spans, support <path> & optional title)
        if is_md and not in_fence:
            base_dir = _rel_dir(path)
            cleaned_line = _INLINE_CODE_RE.sub("", line)
            for m in _MD_LINK_RE.finditer(cleaned_line):
                raw_target = m.group(1).strip()
                if raw_target.startswith("<") and ">" in raw_target:
                    raw_target = raw_target[1 : raw_target.index(">")].strip()
                else:
                    # Strip optional Markdown link title: path "Title" or path 'Title'
                    for sep in (' "', " '"):
                        if sep in raw_target:
                            raw_target = raw_target.split(sep, 1)[0].strip()
                if not raw_target or raw_target.startswith(("#", "http://", "https://", "mailto:", "tel:", "file://", "/")):
                    continue
                if _URL_SCHEME_RE.match(raw_target):
                    continue
                clean = raw_target.split("#", 1)[0].split("?", 1)[0].strip()
                if not clean:
                    continue
                resolved = _norm_rel(base_dir, unquote(clean))
                if resolved is None or not ctx.path_exists(resolved):
                    ctx.add(
                        category="integrity",
                        severity="warning",
                        code="broken_markdown_link",
                        path=path,
                        line=lineno,
                        detail=f"broken relative link {_safe_text(clean, 64)}",
                    )


# ---------------------------------------------------------------------------
# Config & Cross-File Consistency Checks
# ---------------------------------------------------------------------------

def _is_concrete_rel_file(val: Any) -> bool:
    if not isinstance(val, str):
        return False
    s = val.strip()
    if not s or len(s) > 128 or s.startswith(("/", "~", "#")):
        return False
    if _URL_SCHEME_RE.match(s) or any(ch in s for ch in "*?{}<>$ \t\n"):
        return False
    return bool(_PATH_EXT_RE.search(s))


def _check_generic_config_paths(ctx: _DiagContext, path: str, data: Any) -> None:
    base_dir = _rel_dir(path)
    visited: set[int] = set()
    visits = 0
    max_visits = 4096

    def walk(obj: Any, depth: int) -> None:
        nonlocal visits
        if depth > MAX_NESTING or visits >= max_visits:
            return
        if isinstance(obj, (dict, list)):
            obj_id = id(obj)
            if obj_id in visited:
                return
            visited.add(obj_id)
        visits += 1
        if (visits & 63) == 0:
            ctx.tick()
        if isinstance(obj, dict):
            for k, v in obj.items():
                if visits >= max_visits:
                    return
                if isinstance(k, str) and k.lower() in _CONFIG_PATH_KEYS and _is_concrete_rel_file(v):
                    rel_cfg = _norm_rel(base_dir, v)
                    rel_root = _norm_rel("", v)
                    if not ((rel_cfg and ctx.path_exists(rel_cfg)) or (rel_root and ctx.path_exists(rel_root))):
                        ctx.add(
                            category="config",
                            severity="warning",
                            code="missing_config_path",
                            path=path,
                            detail=f"key '{_safe_text(k, 32)}' points to missing path {_safe_text(v, 64)}",
                        )
                else:
                    walk(v, depth + 1)
        elif isinstance(obj, list):
            for item in obj[:64]:
                if visits >= max_visits:
                    return
                walk(item, depth + 1)

    walk(data, 0)


def _is_build_output_path(norm: str) -> bool:
    return norm.startswith(("dist/", "build/")) or "/dist/" in norm or "/build/" in norm


def _check_package_json(ctx: _DiagContext, path: str, data: Any) -> str | None:
    if not isinstance(data, dict):
        ctx.add(category="config", severity="error", code="invalid_config_schema", path=path, detail="root must be a JSON object")
        return None
    base_dir = _rel_dir(path)
    for field_name in ("scripts", "dependencies", "devDependencies", "peerDependencies"):
        if field_name in data and not isinstance(data[field_name], dict):
            ctx.add(category="config", severity="error", code="invalid_config_schema", path=path, detail=f"'{field_name}' must be an object")

    def check_bin(label: str, val: str) -> None:
        target = _norm_rel(base_dir, val)
        if not target or not ctx.file_exists(target):
            if target and _is_build_output_path(target):
                ctx.add(category="config", severity="info", code="unbuilt_config_path", path=path, detail=f"{label} points to build output {_safe_text(val, 64)}")
            else:
                ctx.add(category="config", severity="error", code="missing_config_path", path=path, detail=f"{label} missing: {_safe_text(val, 64)}")

    bin_val = data.get("bin")
    if isinstance(bin_val, str):
        check_bin("bin target", bin_val)
    elif isinstance(bin_val, dict):
        for k, v in bin_val.items():
            if isinstance(v, str):
                check_bin(f"bin.{_safe_text(k, 24)}", v)
    # scripts referencing relative local files
    scripts = data.get("scripts")
    if isinstance(scripts, dict):
        for sname, scmd in scripts.items():
            if isinstance(scmd, str):
                for m in _SCRIPT_PATH_RE.finditer(scmd):
                    rel_ref = m.group(1)
                    target = _norm_rel(base_dir, rel_ref)
                    if not target or not ctx.file_exists(target):
                        ctx.add(
                            category="config",
                            severity="error",
                            code="missing_config_path",
                            path=path,
                            detail=f"script '{_safe_text(sname, 24)}' references missing file {_safe_text(rel_ref, 64)}",
                        )
    # main / module / types (allow extensionless resolution like `"./index"`)
    for field_name in ("main", "module", "types"):
        val = data.get(field_name)
        if isinstance(val, str) and val.strip():
            norm = _norm_rel(base_dir, val)
            if norm:
                exists = (
                    ctx.file_exists(norm)
                    or any(ctx.file_exists(norm + ext) for ext in (".js", ".mjs", ".cjs", ".ts", ".d.ts"))
                    or any(ctx.file_exists(f"{norm}/index{ext}") for ext in (".js", ".ts", ".d.ts"))
                )
                if not exists:
                    if _is_build_output_path(norm):
                        ctx.add(category="config", severity="info", code="unbuilt_config_path", path=path, detail=f"'{field_name}' points to build output {_safe_text(val, 64)}")
                    else:
                        ctx.add(category="config", severity="warning", code="missing_config_path", path=path, detail=f"'{field_name}' points to missing file {_safe_text(val, 64)}")
    ver = data.get("version")
    return ver.strip() if isinstance(ver, str) and ver.strip() else None


def _check_tsconfig(ctx: _DiagContext, path: str, data: Any) -> None:
    if not isinstance(data, dict):
        return
    base_dir = _rel_dir(path)
    ext_val = data.get("extends")
    ext_list = [ext_val] if isinstance(ext_val, str) else (ext_val if isinstance(ext_val, list) else [])
    for ext in ext_list[:16]:
        if isinstance(ext, str) and (ext.startswith("./") or ext.startswith("../")):
            target = _norm_rel(base_dir, ext)
            if not target or not (ctx.file_exists(target) or ctx.file_exists(target + ".json")):
                ctx.add(category="config", severity="error", code="missing_config_path", path=path, detail=f"extends target missing: {_safe_text(ext, 64)}")
    files = data.get("files")
    if isinstance(files, list):
        for entry in files[:32]:
            if isinstance(entry, str):
                target = _norm_rel(base_dir, entry)
                if not target or not ctx.file_exists(target):
                    ctx.add(category="config", severity="error", code="missing_config_path", path=path, detail=f"files entry missing: {_safe_text(entry, 64)}")
    comp = data.get("compilerOptions")
    if isinstance(comp, dict):
        root_dir = comp.get("rootDir")
        if isinstance(root_dir, str) and root_dir.strip() and root_dir.strip() not in (".", "./"):
            target = _norm_rel(base_dir, root_dir)
            if not target or not ctx.path_exists(target):
                ctx.add(category="config", severity="warning", code="missing_config_path", path=path, detail=f"compilerOptions.rootDir missing: {_safe_text(root_dir, 64)}")


def _py_module_has_func(ctx: _DiagContext, rel_path: str, func_name: str, budget: Budget) -> bool:
    ctx.tick()
    src = ctx.file_contents.get(rel_path)
    if src is None:
        try:
            parts = ctx.inspection.check_path(rel_path)
            raw = ctx.inspection.read(parts, budget, MAX_FILE_BYTES)
            src = raw.decode("utf-8", errors="ignore")
        except (Boundary, OSError):
            return True  # fail-open for unreadable/over-budget file
    try:
        with _AST_WARNINGS, warnings.catch_warnings(action="ignore", category=SyntaxWarning):
            tree = ast.parse(src, filename="<entry>")
    except (SyntaxError, RecursionError, ValueError, MemoryError, OverflowError, SystemError):
        return True
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == func_name:
            return True
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and t.id == func_name:
                    return True
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == func_name:
            return True
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                if alias.name == "*":
                    return True
                if (alias.asname or alias.name.split(".")[0]) == func_name:
                    return True
    return False


def _check_pyproject(ctx: _DiagContext, path: str, data: Any, budget: Budget) -> str | None:
    if not isinstance(data, dict):
        return None
    base_dir = _rel_dir(path)
    proj = data.get("project")
    if isinstance(proj, dict):
        deps = proj.get("dependencies")
        if deps is not None and (not isinstance(deps, list) or not all(isinstance(x, str) for x in deps)):
            ctx.add(category="config", severity="error", code="invalid_config_schema", path=path, detail="project.dependencies must be a list of strings")
        readme = proj.get("readme")
        if isinstance(readme, str):
            target = _norm_rel(base_dir, readme)
            if not target or not ctx.file_exists(target):
                ctx.add(category="config", severity="error", code="missing_config_path", path=path, detail=f"project.readme missing: {_safe_text(readme, 64)}")
        elif isinstance(readme, dict) and isinstance(readme.get("file"), str):
            target = _norm_rel(base_dir, readme["file"])
            if not target or not ctx.file_exists(target):
                ctx.add(category="config", severity="error", code="missing_config_path", path=path, detail=f"project.readme.file missing: {_safe_text(readme['file'], 64)}")
        lic = proj.get("license")
        if isinstance(lic, dict) and isinstance(lic.get("file"), str):
            target = _norm_rel(base_dir, lic["file"])
            if not target or not ctx.file_exists(target):
                ctx.add(category="config", severity="error", code="missing_config_path", path=path, detail=f"project.license.file missing: {_safe_text(lic['file'], 64)}")
        # Entry points
        scripts = proj.get("scripts")
        if isinstance(scripts, dict):
            for sname, spec in scripts.items():
                if isinstance(spec, str) and ":" in spec:
                    mod_name, attr_name = spec.split(":", 1)
                    attr_name = attr_name.split(".", 1)[0].strip()
                    mod_rel = mod_name.strip().replace(".", "/")
                    candidates = [
                        f"{mod_rel}.py",
                        f"{mod_rel}/__init__.py",
                        f"src/{mod_rel}.py",
                        f"src/{mod_rel}/__init__.py",
                    ]
                    if base_dir:
                        candidates = [f"{base_dir}/{c}" for c in candidates]
                    found = next((c for c in candidates if ctx.file_exists(c)), None)
                    # Only report broken entrypoint if top-level package exists locally
                    top = mod_name.strip().split(".", 1)[0]
                    local_pkg = any(
                        ctx.path_exists(p) for p in (
                            [f"{base_dir}/{top}", f"{base_dir}/src/{top}", f"{base_dir}/{top}.py", f"{base_dir}/src/{top}.py"]
                            if base_dir else [top, f"src/{top}", f"{top}.py", f"src/{top}.py"]
                        )
                    )
                    if local_pkg:
                        if found is None:
                            ctx.add(category="config", severity="error", code="broken_entrypoint", path=path, detail=f"script '{_safe_text(sname, 24)}' module not found: {_safe_text(mod_name, 48)}")
                        elif attr_name and not _py_module_has_func(ctx, found, attr_name, budget):
                            ctx.add(category="config", severity="error", code="broken_entrypoint", path=path, detail=f"script '{_safe_text(sname, 24)}' missing symbol '{_safe_text(attr_name, 32)}' in {found}")
    tool = data.get("tool")
    if isinstance(tool, dict):
        pytest_cfg = tool.get("pytest")
        if isinstance(pytest_cfg, dict) and isinstance(pytest_cfg.get("ini_options"), dict):
            testpaths = pytest_cfg["ini_options"].get("testpaths")
            if isinstance(testpaths, list):
                for tp in testpaths:
                    if isinstance(tp, str):
                        target = _norm_rel(base_dir, tp)
                        if not target or not ctx.path_exists(target):
                            ctx.add(category="config", severity="warning", code="missing_config_path", path=path, detail=f"pytest testpath missing: {_safe_text(tp, 64)}")
    if isinstance(proj, dict) and isinstance(proj.get("version"), str) and proj["version"].strip():
        return proj["version"].strip()
    return None


# ---------------------------------------------------------------------------
# Test Report Parsing (JUnit XML & JSON)
# ---------------------------------------------------------------------------

def _check_test_report(ctx: _DiagContext, path: str, raw: bytes) -> None:
    name = PurePosixPath(path).name
    if _JUNIT_NAME_RE.search(name):
        try:
            text = raw.decode("utf-8", errors="replace")
        except Exception:
            return
        if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
            ctx.add(
                category="reports",
                severity="warning",
                code="unsafe_xml_doctype",
                path=path,
                detail="rejected XML containing DOCTYPE or ENTITY declaration",
            )
            return
        try:
            root = ET.fromstring(text)
            suites = [root] if root.tag == "testsuite" else list(root.findall(".//testsuite"))
        except (ET.ParseError, RecursionError, MemoryError):
            return
        if not suites:
            return
        total = failed = errors = skipped = 0
        failed_cases: list[str] = []
        for tc in root.findall(".//testcase"):
            total += 1
            cname = _safe_text(tc.attrib.get("name", "case"), 64)
            if tc.find("failure") is not None:
                failed += 1
                if len(failed_cases) < _MAX_FAILED_CASES:
                    failed_cases.append(cname)
            elif tc.find("error") is not None:
                errors += 1
                if len(failed_cases) < _MAX_FAILED_CASES:
                    failed_cases.append(cname)
            elif tc.find("skipped") is not None:
                skipped += 1
        passed = max(0, total - failed - errors - skipped)
        ctx.test_reports.append({
            "path": path, "format": "junit_xml", "total": total, "passed": passed,
            "failed": failed, "errors": errors, "skipped": skipped, "failed_cases": failed_cases,
        })
        if failed or errors:
            ctx.add(
                category="reports",
                severity="info",
                code="report_has_failures",
                path=path,
                detail=f"JUnit report shows {failed} failed, {errors} errors out of {total}",
            )
        return

    if _JSON_REPORT_NAME_RE.search(name):
        try:
            _admit(raw, "json")
            data = json.loads(raw.decode("utf-8"))
        except (Boundary, UnicodeError, ValueError, RecursionError, MemoryError):
            return
        if not isinstance(data, dict):
            return

        def _as_int(v: Any) -> int:
            if isinstance(v, bool) or v is None:
                return 0
            return int(v)

        total = passed = failed = errors = skipped = 0
        failed_cases = []
        try:
            if isinstance(data.get("summary"), dict):
                s = data["summary"]
                total = _as_int(s.get("total", 0))
                passed = _as_int(s.get("passed", 0))
                failed = _as_int(s.get("failed", 0))
                errors = _as_int(s.get("error", s.get("errors", 0)))
                skipped = _as_int(s.get("skipped", 0))
                for t in (data.get("tests") or [])[:128]:
                    if isinstance(t, dict) and t.get("outcome") in ("failed", "error"):
                        if len(failed_cases) < _MAX_FAILED_CASES:
                            failed_cases.append(_safe_text(t.get("nodeid", "case"), 64))
            elif "numTotalTests" in data:
                total = _as_int(data.get("numTotalTests", 0))
                passed = _as_int(data.get("numPassedTests", 0))
                failed = _as_int(data.get("numFailedTests", 0))
                skipped = _as_int(data.get("numPendingTests", 0))
            else:
                return
        except (ValueError, TypeError):
            return
        ctx.test_reports.append({
            "path": path, "format": "json", "total": total, "passed": passed,
            "failed": failed, "errors": errors, "skipped": skipped, "failed_cases": failed_cases,
        })
        if failed or errors:
            ctx.add(
                category="reports",
                severity="info",
                code="report_has_failures",
                path=path,
                detail=f"JSON test report shows {failed} failed, {errors} errors out of {total}",
            )


# ---------------------------------------------------------------------------
# Main Diagnostic Runner
# ---------------------------------------------------------------------------

def diagnose(
    projects: Any,
    project: str,
    paths: list[str] | None = None,
    categories: list[DiagCategory] | None = None,
    max_findings: int = 50,
) -> dict[str, Any]:
    """Run read-only multi-language static analysis and config diagnostics on one project."""
    cats = set(ALL_CATEGORIES) if categories is None else set(categories)
    limit = max(1, min(int(max_findings), MAX_FINDINGS_HARD))
    deadline = monotonic() + SCAN_TIMEOUT_SECONDS

    with _inspection(projects, project) as p:
        targets, all_files, all_dirs, skipped = _collect_project_paths(p, paths, deadline)
        ctx = _DiagContext(
            inspection=p,
            deadline=deadline,
            findings=[],
            skipped=skipped,
            test_reports=[],
            all_files=all_files,
            all_dirs=all_dirs,
            file_contents={},
            exists_cache={},
        )
        budget = Budget(MAX_TOTAL_BYTES)
        files_checked = 0
        pkg_types: dict[str, str | None] = {}
        js_ts_imports: list[tuple[str, str, list[dict[str, Any]], bool, bool]] = []
        root_pkg_version: str | None = None
        root_pyproject_version: str | None = None

        # Pre-pass: load root/nested package.json "type" if js_ts category enabled (shared budget + tick)
        if "js_ts" in cats:
            for rel in sorted(all_files):
                if PurePosixPath(rel).name == "package.json":
                    try:
                        ctx.tick()
                        parts = p.check_path(rel)
                        raw = p.read(parts, budget, MAX_FILE_BYTES)
                        _admit(raw, "json")
                        obj = json.loads(raw.decode("utf-8"))
                        if isinstance(obj, dict):
                            pkg_types[_rel_dir(rel)] = obj.get("type") if isinstance(obj.get("type"), str) else None
                    except (Boundary, OSError, ValueError, UnicodeError, RecursionError, MemoryError):
                        pass

        for rel in targets:
            try:
                ctx.tick()
            except Boundary:
                ctx.skipped.append({"path": rel, "reason": "time_budget"})
                break
            name = PurePosixPath(rel).name
            ext = PurePosixPath(rel).suffix.lower()
            is_report = bool(_JUNIT_NAME_RE.search(name) or _JSON_REPORT_NAME_RE.search(name))
            max_sz = _REPORT_MAX_BYTES if is_report else MAX_FILE_BYTES
            try:
                parts = p.check_path(rel)
                raw = p.read(parts, budget, max_sz)
            except (Boundary, OSError) as exc:
                ctx.skipped.append({"path": rel, "reason": _reason(exc)})
                continue

            if is_report and "reports" in cats:
                _check_test_report(ctx, rel, raw)
                files_checked += 1
                continue

            if ext not in _CODE_CONFIG_EXTS:
                continue

            try:
                encoding = _python_encoding(raw) if ext == ".py" else ("utf-8-sig" if raw.startswith(BOM_UTF8) else "utf-8")
                source = raw.decode(encoding)
            except (Boundary, UnicodeError) as exc:
                ctx.skipped.append({"path": rel, "reason": _reason(exc) if isinstance(exc, Boundary) else "not_utf8_text"})
                continue

            files_checked += 1
            ctx.file_contents[rel] = source

            if "integrity" in cats:
                _check_integrity(ctx, rel, source)

            # Python
            if ext == ".py":
                if "syntax" in cats:
                    try:
                        _admit(raw, "python")
                        with _AST_WARNINGS, warnings.catch_warnings(action="ignore", category=SyntaxWarning):
                            warnings.simplefilter("ignore", DeprecationWarning)
                            ast.parse(source, filename="<local-diag>", mode="exec")
                    except (Boundary, RecursionError, ValueError, MemoryError, OverflowError, SystemError) as exc:
                        ctx.skipped.append({"path": rel, "reason": _reason(exc) if isinstance(exc, Boundary) else "parser_capacity"})
                        continue
                    except SyntaxError as exc:
                        ctx.add(
                            category="syntax",
                            severity="error",
                            code="syntax_error",
                            path=rel,
                            line=exc.lineno,
                            column=exc.offset,
                            detail="invalid Python syntax",
                        )
                        continue
                if "python" in cats:
                    _check_python_ast(ctx, rel, source)
                continue

            # JSON / JSONC (covers tsconfig*.json & jsconfig*.json)
            if ext == ".json":
                low_name = name.lower()
                is_jsonc = (low_name.startswith("tsconfig") or low_name.startswith("jsconfig")) and low_name.endswith(".json")
                try:
                    _admit(raw, "json")
                    parse_src = _strip_jsonc(source) if is_jsonc else source
                except Boundary as exc:
                    ctx.skipped.append({"path": rel, "reason": _reason(exc)})
                    continue
                except ValueError:
                    if "syntax" in cats:
                        ctx.add(
                            category="syntax",
                            severity="error",
                            code="syntax_error",
                            path=rel,
                            detail="unterminated_comment",
                        )
                    continue
                if "syntax" in cats:
                    try:
                        res = _check_json(parse_src)
                    except (RecursionError, ValueError, MemoryError, OverflowError, SystemError):
                        ctx.skipped.append({"path": rel, "reason": "parser_capacity"})
                        continue
                    if res.get("status") != "parsed":
                        ctx.add(
                            category="syntax",
                            severity="error",
                            code="syntax_error",
                            path=rel,
                            line=res.get("line"),
                            column=res.get("column"),
                            detail=res.get("reason", "invalid_syntax"),
                        )
                        continue
                    for dup in _scan_json_duplicate_keys(parse_src):
                        ctx.add(
                            category="syntax",
                            severity="warning",
                            code="duplicate_json_key",
                            path=rel,
                            line=dup["line"],
                            detail=f"duplicate JSON key '{dup['key']}'",
                        )
                if "config" in cats:
                    try:
                        data = json.loads(parse_src)
                    except (ValueError, RecursionError, MemoryError, OverflowError):
                        ctx.skipped.append({"path": rel, "reason": "parser_capacity"})
                        continue
                    if name == "package.json":
                        ver = _check_package_json(ctx, rel, data)
                        if rel == "package.json":
                            root_pkg_version = ver
                    elif is_jsonc:
                        _check_tsconfig(ctx, rel, data)
                    else:
                        try:
                            _check_generic_config_paths(ctx, rel, data)
                        except Boundary as exc:
                            ctx.skipped.append({"path": rel, "reason": _reason(exc)})
                continue

            # TOML
            if ext == ".toml":
                try:
                    _admit(raw, "toml")
                except Boundary as exc:
                    ctx.skipped.append({"path": rel, "reason": _reason(exc)})
                    continue
                if "syntax" in cats:
                    try:
                        res = _check_toml(source)
                    except (RecursionError, ValueError, MemoryError, OverflowError, SystemError):
                        ctx.skipped.append({"path": rel, "reason": "parser_capacity"})
                        continue
                    if res.get("status") != "parsed":
                        ctx.add(
                            category="syntax",
                            severity="error",
                            code="syntax_error",
                            path=rel,
                            line=res.get("line"),
                            column=res.get("column"),
                            detail=res.get("reason", "invalid_syntax"),
                        )
                        continue
                if "config" in cats:
                    try:
                        data = tomllib.loads(source)
                    except (tomllib.TOMLDecodeError, RecursionError, ValueError, MemoryError):
                        ctx.skipped.append({"path": rel, "reason": "parser_capacity"})
                        continue
                    try:
                        if name == "pyproject.toml":
                            ver = _check_pyproject(ctx, rel, data, budget)
                            if rel == "pyproject.toml":
                                root_pyproject_version = ver
                        else:
                            _check_generic_config_paths(ctx, rel, data)
                    except Boundary as exc:
                        ctx.skipped.append({"path": rel, "reason": _reason(exc)})
                continue

            # YAML
            if ext in (".yaml", ".yml"):
                try:
                    _admit(raw, "yaml")
                    yres = parse_yaml(source, max_depth=MAX_NESTING)
                except Boundary as exc:
                    ctx.skipped.append({"path": rel, "reason": _reason(exc)})
                    continue
                if not yres.ok:
                    if "syntax" in cats:
                        err = yres.error or {}
                        ctx.add(
                            category="syntax",
                            severity="error",
                            code="syntax_error",
                            path=rel,
                            line=err.get("line"),
                            column=err.get("column"),
                            detail=err.get("reason", "invalid_syntax"),
                        )
                    continue
                if "syntax" in cats:
                    for dup in yres.duplicate_keys:
                        ctx.add(
                            category="syntax",
                            severity="warning",
                            code="duplicate_yaml_key",
                            path=rel,
                            line=dup.get("line"),
                            column=dup.get("column"),
                            detail=f"duplicate YAML key '{dup.get('key', '')}'",
                        )
                if "config" in cats:
                    for doc in yres.documents:
                        _check_generic_config_paths(ctx, rel, doc)
                continue

            # JS / TS / JSX / TSX
            if ext in _JS_TS_EXTS:
                dialect = _JS_TS_EXTS[ext]
                try:
                    _admit(raw, dialect)
                    jres = check_js_ts(source, dialect=dialect, max_depth=MAX_NESTING)
                except Boundary as exc:
                    ctx.skipped.append({"path": rel, "reason": _reason(exc)})
                    continue
                if not jres.ok:
                    if "syntax" in cats:
                        err = jres.error or {}
                        ctx.add(
                            category="syntax",
                            severity="error",
                            code="syntax_error",
                            path=rel,
                            line=err.get("line"),
                            column=err.get("column"),
                            detail=err.get("reason", "invalid_syntax"),
                        )
                    continue
                if "js_ts" in cats:
                    js_ts_imports.append((rel, dialect, jres.imports, jres.uses_commonjs, jres.uses_esm))
                continue

            # Web: HTML / CSS
            if ext in (".html", ".htm") and "web" in cats:
                _check_html(ctx, rel, source)
            elif ext == ".css" and "web" in cats:
                _check_css(ctx, rel, source)

        # Post-pass: JS/TS imports & ESM/CJS mismatch
        if "js_ts" in cats:
            for rel, dialect, imps, uses_cjs, uses_esm in js_ts_imports:
                ext = PurePosixPath(rel).suffix.lower()
                if ext == ".mjs" and uses_cjs:
                    ctx.add(category="js_ts", severity="warning", code="esm_cjs_mismatch", path=rel, detail=".mjs file uses CommonJS (require/module.exports)")
                elif ext == ".js" and uses_cjs and _nearest_pkg_type_module(pkg_types, rel):
                    ctx.add(category="js_ts", severity="warning", code="esm_cjs_mismatch", path=rel, detail=".js uses CommonJS under package.json type='module'")
                elif ext == ".cjs" and uses_esm:
                    ctx.add(category="js_ts", severity="warning", code="esm_cjs_mismatch", path=rel, detail=".cjs file uses ESM import/export")
                for imp in imps:
                    status = _resolve_js_ts_specifier(ctx, rel, imp["specifier"], dialect)
                    if status == "escapes":
                        ctx.add(category="js_ts", severity="error", code="relative_import_escapes_root", path=rel, line=imp.get("line"), detail=f"import escapes root: {_safe_text(imp['specifier'], 64)}")
                    elif status == "missing":
                        ctx.add(category="js_ts", severity="error", code="missing_relative_import", path=rel, line=imp.get("line"), detail=f"cannot resolve {_safe_text(imp['specifier'], 64)}")

        # Cross-file version consistency
        if "config" in cats and root_pkg_version and root_pyproject_version and root_pkg_version != root_pyproject_version:
            ctx.add(
                category="config",
                severity="warning",
                code="version_mismatch",
                path="pyproject.toml",
                detail=f"pyproject.toml ({_safe_text(root_pyproject_version, 24)}) != package.json ({_safe_text(root_pkg_version, 24)})",
            )

        # Sort findings: errors first, then warnings, then info; then path & line
        ctx.findings.sort(key=lambda f: (_SEVERITY_RANK.get(f["severity"], 9), f["path"], f.get("line") or 0, f["code"]))
        total_errors = sum(1 for f in ctx.findings if f["severity"] == "error")
        total_warnings = sum(1 for f in ctx.findings if f["severity"] == "warning")
        total_info = sum(1 for f in ctx.findings if f["severity"] == "info")
        total_count = len(ctx.findings)

        findings_out = ctx.findings[:limit]
        truncated = len(findings_out) < total_count
        static_status = "failed" if total_errors > 0 else ("warnings" if total_warnings > 0 else "passed")

        result: dict[str, Any] = {
            "project": p.name,
            "categories_checked": sorted(cats),
            "files_checked": files_checked,
            "summary": {
                "errors": total_errors,
                "warnings": total_warnings,
                "info": total_info,
                "total": total_count,
            },
            "verification_boundary": {
                "scope": "static_analysis_and_config_diagnostics",
                "static_check_status": static_status,
                "runtime_verified": False,
                "functional_tests_verified": False,
                "note": (
                    "Static diagnostics do NOT prove runtime startup or functional test success. "
                    "Run allowlisted tests via run_project_check for runtime verification."
                ),
            },
            "findings": findings_out,
            "findings_truncated": truncated,
            "skipped": ctx.skipped[:32],
            "test_reports": ctx.test_reports[:16],
        }
        # Enforce serialized size budget by trimming lowest-priority findings, then skipped/reports
        while _json_bytes(result) > MAX_RESULT_BYTES and result["findings"]:
            result["findings"].pop()
            result["findings_truncated"] = True
        while _json_bytes(result) > MAX_RESULT_BYTES and result["skipped"]:
            result["skipped"].pop()
        while _json_bytes(result) > MAX_RESULT_BYTES and result["test_reports"]:
            result["test_reports"].pop()
        return result


def register_local_diagnostics(mcp: Any, projects: Any) -> None:
    """Register `diagnose_project` read-only MCP tool."""
    capacity = asyncio.Semaphore(2)
    running: set[asyncio.Task[Any]] = set()

    def finished(worker: asyncio.Task[Any]) -> None:
        running.discard(worker)
        capacity.release()
        if not worker.cancelled():
            worker.exception()

    @mcp.tool(annotations=READ_ONLY)
    async def diagnose_project(
        project: Annotated[str, Field(pattern=r"^[a-zA-Z0-9_-]{1,64}$")],
        paths: Annotated[list[str], Field(min_length=1, max_length=32)] | None = None,
        categories: Annotated[list[DiagCategory], Field(min_length=1, max_length=7)] | None = None,
        max_findings: Annotated[int, Field(default=50, ge=1, le=MAX_FINDINGS_HARD)] = 50,
    ) -> dict[str, Any]:
        """Run zero-execution multi-language static analysis and config diagnostics on a registered project.
        Covers syntax (Python/JS/TS/JSX/TSX/JSON/TOML/YAML), Python AST checks, JS/TS relative imports,
        config consistency, HTML/CSS assets, integrity (merge conflicts/bidi/Markdown links), and existing
        JUnit/JSON test reports. Does NOT execute project code or verify runtime behavior.
        """
        try:
            await capacity.acquire()
            try:
                worker = asyncio.create_task(
                    asyncio.to_thread(diagnose, projects, project, paths, categories, max_findings)
                )
            except BaseException:
                capacity.release()
                raise
            running.add(worker)
            worker.add_done_callback(finished)
            return await asyncio.shield(worker)
        except Boundary as exc:
            raise ValueError(f"Local diagnostics could not complete: {exc}.") from None
