"""Owner-allowlisted preset commands & toolchain gateway for Personal Edit Mode (Gemini Bridge Local 0.8.1).

Features:
- Private locked storage (`personal-tasks.json` + `personal-tasks.lock`) separate from
  `bridge.lock` so task registration takes effect live without restarting Gemini Mac.
- Deterministic macOS developer toolchain discovery (`nvm`, `fnm`, `volta`, `mise`, `asdf`,
  `~/.bun/bin`, `~/.deno/bin`, Homebrew, user/system bins).
- Static read-only project auto-scanner (`scan_project_tasks`) recommending safe preset
  commands with plain-Chinese explanations, lockfile-aware PM selection, and anti-Bun-hijack.
- Fail-closed allowlist security policy & risk gate (`analyze_task_registration`) supporting
  controlled `node --test`, `oxlint`, `tsx`, `mocha`, `playwright test`, `stylelint`, `bandit`,
  `shellcheck`, `ctest`, `cmake --build`, and `deno` alongside existing Python/Node/Swift/Rust/Go tools.
- Safe bounded subprocess runner with head-40% + tail-60% streaming output truncation,
  optional `tail_lines`, process-group cleanup, clean environment, relative-path formatting,
  and secret redaction.
- Fixed-schema MCP tools: `inspect_toolchain`, `list_project_tasks`, `run_project_check`, `run_project_task`.
"""
from __future__ import annotations

import asyncio
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
import fcntl
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import tempfile
import threading
import time
from typing import Annotated, Any, Literal

from mcp.types import ToolAnnotations
from pydantic import Field

from .audit import redact_known_paths, redact_secrets, strip_control_chars
from .command_policy import analyze_shell_command
from .local_edit_personal import _Strict, _strict_personal_arguments, project_mutex
from .local_edit_trial import VerifiedProjectBusy, root_identity
from .local_runtime import (
    MACOS_DEFAULT_PATH_PREFIXES,
    discover_macos_dev_bin_dirs,
    macos_real_home,
    macos_stdio_env,
    resolve_executable,
    stop_session,
)
from .sensitive_files import is_sensitive_relpath

TASKS_FILE = "personal-tasks.json"
TASKS_LOCK = "personal-tasks.lock"
TASKS_FORMAT = 1
MAX_TASKS_FILE_BYTES = 256 * 1024
MAX_TASKS_PER_PROJECT = 32
MAX_ARGV_TOKENS = 32
MAX_ARG_BYTES = 512
DEFAULT_TIMEOUT_SECONDS = 60
MIN_TIMEOUT_SECONDS = 5
MAX_TIMEOUT_SECONDS = 300
MAX_STDOUT_BYTES = 24576
MAX_STDERR_BYTES = 16384
MAX_CONFIG_READ_BYTES = 65536
_TRUNC_MARGIN_BYTES = 256

_TASK_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
_MAKE_TARGET_RE = re.compile(r"^[a-zA-Z0-9_-]{1,32}$")
_PY_EXE_RE = re.compile(r"^python(?:3(?:\.\d+)?)?$")
_SHELL_META_RE = re.compile(r"[;|&\`><\$\(\)\r\n]")
_ANSI_CSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_BIDI_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u200e\u200f]")
_UNSAFE_SCRIPT_BODY_RE = re.compile(
    r"(?i)(?:\b(?:npm|pnpm|yarn|bun)\s+(?:i|ci|install|add|dlx|exec|publish)\b"
    r"|\b(?:pip|pip3)\s+install\b"
    r"|\buv\s+(?:sync|add|pip|tool|publish|lock)\b"
    r"|\b(?:curl|wget|npx|pnpx|bunx|uvx|brew|ssh|scp|rsync|sudo|su|rm|rmdir)\b"
    r"|\b(?:bash|sh|zsh|dash|fish|osascript)\b"
    r"|\bgit\s+(?:reset|clean|push|pull|fetch|clone|checkout|commit)\b"
    r"|\bpython3?\s+-c)"
)
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)

_ACTIVE_PROCS_LOCK = threading.Lock()
_ACTIVE_PROCS: dict[int, tuple[subprocess.Popen[bytes], threading.Lock, list[bool]]] = {}
_PROJECT_LOCKS_GUARD = threading.Lock()
_PROJECT_LOCKS: dict[str, threading.Lock] = {}

HARD_BLOCKED_EXECUTABLES = frozenset({
    # Shells & scripting OS automation
    "sh", "bash", "zsh", "dash", "fish", "ksh", "csh", "tcsh", "osascript",
    # Privilege escalation, wrappers, dynamic/batch execution
    "sudo", "su", "doas", "pkexec", "pfexec", "env", "eval", "exec",
    "xargs", "parallel", "nohup", "command", "builtin",
    # Destructive / filesystem / permission / system management
    "rm", "rmdir", "unlink", "shred", "srm", "dd", "mkfs", "fdisk", "diskpart",
    "chmod", "chown", "chgrp", "xattr", "chflags", "setfacl",
    "launchctl", "diskutil", "pmset", "systemctl", "service",
    "kill", "pkill", "killall", "shutdown", "reboot", "halt", "poweroff",
    "mv", "cp", "ln", "install", "truncate", "tee", "sed",
    # Network / remote / download-and-exec / package managers
    "curl", "wget", "fetch", "nc", "ncat", "netcat", "socat",
    "ssh", "scp", "sftp", "ftp", "telnet", "rsync",
    "npx", "pnpx", "bunx", "uvx", "brew", "pip", "pip3",
})

_BLOCKED_PYTHON_MODULES = frozenset({
    "pip", "ensurepip", "http.server", "webbrowser", "venv", "virtualenv",
    "urllib", "http", "ftplib", "smtplib", "socketserver", "shutil", "zipapp",
    "code", "pdb", "idlelib", "tkinter", "antigravity",
})

_READONLY_CHECK_PYTHON_MODULES = frozenset({
    "pytest", "unittest", "mypy", "pyright", "flake8", "pylint", "doctest",
})

_WRITE_PYTHON_MODULES = frozenset({
    "py_compile", "compileall",
})

_BLOCKED_NODE_PM_SUBCMDS = frozenset({
    "install", "i", "ci", "add", "remove", "rm", "uninstall", "publish",
    "login", "logout", "exec", "dlx", "create", "init", "upgrade", "update",
    "link", "unlink", "pack", "audit", "fund", "config", "set", "cache",
    "prune", "rebuild", "dedupe", "outdated",
})

_BLOCKED_NODE_PM_FLAGS = frozenset({
    "--prefix", "--cwd", "--dir", "--userconfig", "--script-shell",
    "--workspace", "--workspaces", "-C", "-w", "-c",
})

_DAEMON_SCRIPT_NAMES = frozenset({
    "dev", "start", "serve", "watch", "preview", "storybook",
    "server", "daemon", "repl", "console", "shell",
})

_CHECK_SCRIPT_NAMES = frozenset({
    "test", "tests", "unit", "unittest", "lint", "lint:check", "typecheck",
    "type-check", "types", "check", "verify", "format:check", "fmt:check",
    "prettier:check", "eslint", "style", "validate",
})

_SAFE_GIT_SUBCMDS = frozenset({
    "status", "diff", "log", "branch", "show", "rev-parse", "ls-files",
})

_BLOCKED_GIT_FLAGS = frozenset({
    "--output", "--no-index", "--ext-diff", "--textconv", "-c", "--config",
    "--exec-path", "--git-dir", "--work-tree", "--upload-pack", "--receive-pack",
    "--open-files-in-pager", "-O", "--diff-filter-exec",
})

_SAFE_GIT_BRANCH_FLAGS = frozenset({
    "--list", "-l", "-a", "--all", "-r", "--remotes", "-v", "-vv",
    "--show-current", "--no-color", "--color=never",
})

_BLOCKED_CARGO_SUBCMDS = frozenset({
    "install", "uninstall", "publish", "login", "logout", "yank", "owner",
    "add", "remove", "rm", "update", "upgrade", "fetch", "vendor", "new", "init",
})

_BLOCKED_GO_SUBCMDS = frozenset({
    "install", "get", "mod", "clean", "env", "bug", "telemetry", "work",
})

_BLOCKED_UV_SUBCMDS = frozenset({
    "add", "remove", "sync", "lock", "pip", "tool", "python", "publish",
    "venv", "init", "cache", "self", "auth", "export", "tree",
})

# Strict allowlist for node flags before the script path (blocks -e, --eval=, --env-file, etc.)
_NODE_SAFE_FLAGS = frozenset({
    "--no-warnings", "--enable-source-maps", "--experimental-strip-types",
    "--trace-warnings", "--no-deprecation",
})

_NODE_TEST_BOOL_FLAGS = _NODE_SAFE_FLAGS | frozenset({
    "--test", "--test-only", "--test-force-exit",
})

_NODE_TEST_SAFE_REPORTERS = frozenset({
    "spec", "tap", "dot", "junit", "lcov",
})

_NODE_TEST_BLOCKED_FLAGS = frozenset({
    "-e", "--eval", "-p", "--print", "-r", "--require", "--import",
    "--loader", "--experimental-loader", "--env-file", "--env-file-if-exists",
    "--inspect", "--inspect-brk", "--inspect-port", "--watch", "--watch-path",
    "--test-reporter-destination", "--test-shard", "--experimental-test-coverage",
})

_NODE_SCRIPT_EXTS = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts")
_GO_SCRIPT_EXTS = (".go",)
_CMAKE_SAFE_CONFIGS = frozenset({"Debug", "Release", "RelWithDebInfo", "MinSizeRel"})
_CMAKE_TARGET_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$")
_NAME_PATTERN_RE = re.compile(r"^[^\x00-\x1f\x7f;|&\`<>]{1,128}$")
_PACKAGE_SUBSCRIPT_RE = re.compile(r"^(test|unit|lint|typecheck|type-check|check|verify|format|fmt):[a-z0-9_.-]+$")
_NODE_TEST_BODY_RE = re.compile(r"(?:\bnode\b[^\n]*--test\b|\bnode:test\b)")
_MUTATING_SCRIPT_SEGMENTS = frozenset({"fix", "write", "format", "autofix", "clean", "update", "migrate", "build"})
_DAEMON_SCRIPT_SEGMENTS = frozenset({"watch", "dev", "serve", "ui", "debug"})
_SCRIPT_TOKEN_SPLIT_RE = re.compile(r"[:_.-]+")
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_ALPHA_NUM_ALPHA_RE = re.compile(r"^[a-z]+\d+([a-z]+)$")
_PM_RUN_REF_RE = re.compile(r"\b(?:npm|pnpm|yarn|bun)\s+run(?:\s+--?[A-Za-z0-9_-]+(?:=[^\s]+)?)?\s+([A-Za-z0-9_:.-]+)")
_HEAVY_OR_EXTERNAL_SCRIPT_TOKENS = frozenset({
    "live", "soak", "e2e", "stress", "load", "bench", "benchmark",
    "perf", "smoke", "real", "prod", "production", "canary", "chaos",
})
_MUTATING_SCRIPT_BODY_RE = re.compile(r"(?:^|\s)(?:--fix|--write|--update-snapshots|-u)(?:\s|=|$)")
_MOCHA_SAFE_REPORTERS = frozenset({"spec", "dot", "nyan", "tap", "landing", "list", "progress", "json", "json-stream", "min"})
_PLAYWRIGHT_SAFE_REPORTERS = frozenset({"list", "line", "dot", "json", "github"})
_DENO_SAFE_FLAGS_COMMON = frozenset({"--quiet", "-q", "--no-check", "--no-prompt", "--frozen", "--cached-only"})
_DENO_SAFE_FLAGS_TEST = _DENO_SAFE_FLAGS_COMMON | frozenset({"--fail-fast", "--no-run", "--doc", "--parallel", "--trace-leaks"})
_DENO_SAFE_FLAGS_FMT = _DENO_SAFE_FLAGS_COMMON | frozenset({"--check"})
_DENO_SAFE_FLAGS_LINT = _DENO_SAFE_FLAGS_COMMON | frozenset({"--compact"})
_SHELLCHECK_VALUE_FLAGS = frozenset({"-s", "--shell", "-e", "--exclude", "-i", "--include", "-f", "--format", "-S", "--severity", "-C", "--color"})
_MAX_SCANNED_PACKAGE_SCRIPTS = 12
_TOOLCHAIN_PROBE_TIMEOUT = 2.0
_TOOLCHAIN_WALL_BUDGET = 6.0


def _script_name_tokens(script_name: str) -> list[str]:
    expanded = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", script_name).casefold()
    out: list[str] = []
    for raw in _SCRIPT_TOKEN_SPLIT_RE.split(expanded):
        if not raw:
            continue
        out.append(raw)
        stripped = raw.rstrip("0123456789")
        if stripped and stripped != raw:
            out.append(stripped)
        if raw != "e2e":
            m = _ALPHA_NUM_ALPHA_RE.fullmatch(raw)
            if m:
                out.append(m.group(1))
    return out


def _is_heavy_or_external_script_name(script_name: str) -> bool:
    return any(tok in _HEAVY_OR_EXTERNAL_SCRIPT_TOKENS for tok in _script_name_tokens(script_name))


def _references_heavy_script(scripts: dict[str, Any], root_keys: tuple[str, ...]) -> str | None:
    """Bounded BFS checking if `scripts` entries invoke a heavy/external script via pm run."""
    visited: set[str] = set()
    queue: list[str] = [k for k in root_keys if k in scripts]
    while queue and len(visited) < 16:
        cur = queue.pop(0)
        if cur in visited:
            continue
        visited.add(cur)
        body = scripts.get(cur)
        if not isinstance(body, str):
            continue
        for ref in _PM_RUN_REF_RE.findall(body):
            if _is_heavy_or_external_script_name(ref):
                return ref
            if ref in scripts and ref not in visited:
                queue.append(ref)
    return None


def _is_test_named_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").strip("/")
    parts = norm.split("/")
    low_name = parts[-1].casefold()
    if any(seg.casefold() in ("test", "tests", "__tests__") for seg in parts[:-1]):
        return True
    if any(seg.casefold() in ("test", "tests", "__tests__") for seg in parts) and not any(low_name.endswith(ext) for ext in _NODE_SCRIPT_EXTS):
        return True
    return ".test." in low_name or ".spec." in low_name or low_name.startswith("test_")


_CHECK_DANGEROUS_FLAGS = frozenset({
    # Code-execution / plugin / config override
    "--init-hook", "--load-plugins", "-exec", "-vettool", "--rulesdir",
    "--plugin", "--config", "--config-file", "--rcfile", "--settings-path",
    "--override-ini", "-o", "-c", "--pythonpath", "--rootdir",
    # Arbitrary file output / cache redirection
    "--output", "--output-file", "--outputfile", "--junitxml", "--junit-xml",
    "--html-report", "--xml-report", "--txt-report", "--cobertura-xml-report",
    "--report", "--coverage-directory", "--basetemp", "--cache-dir",
    "--target-dir", "--tsbuildinfofile", "--logfile", "--log-file",
    # Interactive / daemon / watch
    "--watch", "--watchall", "--ui", "--serve", "--debug", "--pdb",
})

_CHECK_TOOL_ALLOW_DASH_C: frozenset[str] = frozenset()
_WATCH_DASH_W_TOOLS = frozenset({"ruff", "vitest", "jest", "tsc", "eslint", "pytest", "mypy", "mocha", "deno", "oxlint", "stylelint"})
_READONLY_SCRIPT_EXTS = (".py",)


@dataclass(frozen=True)
class TaskRiskDecision:
    allowed: bool
    risk_level: Literal["LOW", "MEDIUM", "BLOCKED"]
    recommended_tier: Literal["check", "task"] | None
    reasons: list[str] = field(default_factory=list)
    zh_summary: str = ""
    resolved_executable: str | None = None
    canonical_argv: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "risk_level": self.risk_level,
            "recommended_tier": self.recommended_tier,
            "reasons": list(self.reasons),
            "zh_summary": self.zh_summary,
            "resolved_executable": self.resolved_executable,
        }


# --- Strict MCP request models ---

PProject = Annotated[str, Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_-]+$", description="Registered project name.")]
PProjectOpt = Annotated[str, Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_-]+$", description="Optional registered project name (defaults to the default project).")] | None
PTaskId = Annotated[str, Field(min_length=1, max_length=48, pattern=r"^[a-z0-9][a-z0-9_-]{0,47}$", description="Preset task ID returned by list_project_tasks.")]
PTargetPath = Annotated[str, Field(min_length=1, max_length=512, description="Optional project-relative file or directory path for tasks that accept a target path.")] | None


PTailLines = Annotated[int, Field(ge=1, le=500, description="Optional: return only the last N lines of stdout/stderr.")] | None


class PListTasks(_Strict):
    project: PProjectOpt = None


class PToolchain(_Strict):
    project: PProjectOpt = None


class PRunTask(_Strict):
    project: PProject
    task: PTaskId
    target_path: PTargetPath = None
    tail_lines: PTailLines = None


# --- Deterministic environment & trusted bin helpers (B1 / B6 / v0.8.0 version managers) ---

def _trusted_bin_dirs() -> frozenset[Path]:
    home = macos_real_home()
    dirs: set[Path] = set()
    for entry in discover_macos_dev_bin_dirs(home):
        raw = Path(entry)
        dirs.add(raw)
        try:
            dirs.add(raw.resolve())
        except OSError:
            pass
    return frozenset(dirs)


def _task_search_env() -> dict[str, str]:
    """Deterministic macOS search environment identical in CLI and MCP server."""
    env = macos_stdio_env()
    # Rebuild PATH purely from discovered trusted developer prefixes (never ambient terminal PATH).
    env["PATH"] = os.pathsep.join(discover_macos_dev_bin_dirs(macos_real_home()))
    return env


def _clean_label(value: str, max_len: int) -> str:
    cleaned = _ANSI_CSI_RE.sub("", value)
    cleaned = _BIDI_RE.sub("", cleaned)
    cleaned = strip_control_chars(cleaned).replace("\r", " ").replace("\n", " ").strip()
    return cleaned[:max_len]


# --- File & lock helpers (L1) ---

def _check_private_regular(info: os.stat_result) -> bool:
    return (
        stat.S_ISREG(info.st_mode)
        and info.st_uid == os.getuid()
        and not (info.st_mode & 0o077)
        and info.st_nlink == 1
    )


@contextmanager
def _tasks_lock(state: Path, *, exclusive: bool):
    lock_path = state / TASKS_LOCK
    if not exclusive and not os.path.lexists(lock_path):
        yield
        return
    flags = (os.O_RDWR | os.O_CREAT | _NOFOLLOW) if exclusive else (os.O_RDONLY | _NOFOLLOW)
    fd = os.open(lock_path, flags, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
            raise ValueError("任务锁文件权限异常。")
        if exclusive and (info.st_mode & 0o077):
            os.fchmod(fd, 0o600)
        elif not exclusive and (info.st_mode & 0o077):
            raise ValueError("任务锁文件权限异常。")
        fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _empty_store(installation: str) -> dict[str, Any]:
    return {"format": TASKS_FORMAT, "installation": installation, "projects": {}}


def _read_store_unlocked(state: Path, installation: str) -> dict[str, Any]:
    path = state / TASKS_FILE
    if not os.path.lexists(path):
        return _empty_store(installation)
    fd = os.open(path, os.O_RDONLY | _NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not _check_private_regular(info) or not (0 < info.st_size <= MAX_TASKS_FILE_BYTES):
            raise ValueError("personal-tasks.json 权限或大小异常。")
        chunks: list[bytes] = []
        remaining = MAX_TASKS_FILE_BYTES + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        if len(raw) != info.st_size:
            raise ValueError("personal-tasks.json 读取期间发生变化。")
    finally:
        os.close(fd)
    data = json.loads(raw.decode("utf-8"))
    if (
        not isinstance(data, dict)
        or data.get("format") != TASKS_FORMAT
        or data.get("installation") != installation
        or not isinstance(data.get("projects"), dict)
    ):
        raise ValueError("personal-tasks.json 格式或安装标识不匹配。")
    return data


def _write_store_unlocked(state: Path, data: dict[str, Any]) -> None:
    encoded = (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    if len(encoded) > MAX_TASKS_FILE_BYTES:
        raise ValueError("任务配置文件超过 256 KiB 上限，请先删除不需要的命令。")
    target = state / TASKS_FILE
    fd, tmp_name = tempfile.mkstemp(prefix=".personal-tasks-", suffix=".tmp", dir=state)
    tmp_path = Path(tmp_name)
    wrapped = False
    try:
        os.fchmod(fd, 0o600)
        wrapped = True
        with os.fdopen(fd, "wb") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp_path, target)
    except BaseException:
        if not wrapped:
            try:
                os.close(fd)
            except OSError:
                pass
        tmp_path.unlink(missing_ok=True)
        raise
    dir_fd = os.open(state, os.O_RDONLY | os.O_DIRECTORY | _NOFOLLOW)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _valid_task_entry(entry: Any) -> bool:
    if not isinstance(entry, dict):
        return False
    required = {
        "id", "tier", "title", "description", "argv", "resolved_executable",
        "cwd_rel", "target_path_mode", "target_path_position", "timeout_seconds",
        "enabled", "source", "risk_level",
    }
    if not required <= set(entry):
        return False
    if not isinstance(entry["id"], str) or not _TASK_ID_RE.fullmatch(entry["id"]):
        return False
    if entry["tier"] not in ("check", "task"):
        return False
    if not isinstance(entry["title"], str) or not isinstance(entry["description"], str):
        return False
    argv = entry["argv"]
    if (
        not isinstance(argv, list)
        or not 1 <= len(argv) <= MAX_ARGV_TOKENS
        or not all(isinstance(a, str) and len(a.encode("utf-8")) <= MAX_ARG_BYTES for a in argv)
    ):
        return False
    if not isinstance(entry["resolved_executable"], str) or not entry["resolved_executable"].startswith("/"):
        return False
    if not isinstance(entry["cwd_rel"], str) or entry["cwd_rel"] == "":
        return False
    if entry["target_path_mode"] not in ("none", "optional_file", "optional_file_or_dir"):
        return False
    if entry["target_path_position"] not in ("append", "replace_last_dot"):
        return False
    timeout = entry["timeout_seconds"]
    if type(timeout) is not int or not MIN_TIMEOUT_SECONDS <= timeout <= MAX_TIMEOUT_SECONDS:
        return False
    if type(entry["enabled"]) is not bool:
        return False
    if entry["source"] not in ("auto_scan", "owner_added"):
        return False
    if entry["risk_level"] not in ("LOW", "MEDIUM"):
        return False
    return True


def _get_project_tasks_unlocked(
    store: dict[str, Any],
    project: str,
    generation: str,
) -> dict[str, dict[str, Any]]:
    record = store["projects"].get(project)
    if not isinstance(record, dict) or record.get("generation") != generation:
        return {}
    tasks = record.get("tasks")
    if not isinstance(tasks, dict):
        return {}
    return {
        tid: dict(entry)
        for tid, entry in tasks.items()
        if isinstance(tid, str) and _TASK_ID_RE.fullmatch(tid) and _valid_task_entry(entry) and entry["id"] == tid
    }


def load_project_tasks(state: Path, installation: str, project: str, generation: str) -> dict[str, dict[str, Any]]:
    """Read-only snapshot of registered tasks bound to (installation, project, generation)."""
    try:
        with _tasks_lock(state, exclusive=False):
            store = _read_store_unlocked(state, installation)
            return _get_project_tasks_unlocked(store, project, generation)
    except (OSError, ValueError, json.JSONDecodeError):
        return {}


def delete_project_tasks(state: Path, installation: str, project: str) -> None:
    """Remove all stored tasks for an unregistered project."""
    if not os.path.lexists(state / TASKS_FILE):
        return
    try:
        with _tasks_lock(state, exclusive=True):
            store = _read_store_unlocked(state, installation)
            if project in store["projects"]:
                del store["projects"][project]
                _write_store_unlocked(state, store)
    except (OSError, ValueError, json.JSONDecodeError):
        pass


# --- Safe project-local reads & path validation ---

def _read_project_small_text(project_root: Path, rel_path: str, max_bytes: int = MAX_CONFIG_READ_BYTES) -> str | None:
    parts = rel_path.split("/")
    if any(p in ("", ".", "..") for p in parts):
        return None
    if is_sensitive_relpath(rel_path)[0]:
        return None
    cur_fd = os.open(project_root, os.O_RDONLY | os.O_DIRECTORY | _NOFOLLOW)
    try:
        for part in parts[:-1]:
            nfd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | _NOFOLLOW, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nfd
        fd = os.open(parts[-1], os.O_RDONLY | _NOFOLLOW, dir_fd=cur_fd)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > max_bytes:
                return None
            data = os.read(fd, max_bytes + 1)
            if len(data) > max_bytes:
                return None
            return data.decode("utf-8", errors="replace")
        finally:
            os.close(fd)
    except OSError:
        return None
    finally:
        os.close(cur_fd)


def _validate_rel_inside_project(
    project_root: Path,
    rel_path: str,
    *,
    allow_dot: bool = False,
    require_kind: Literal["any", "file", "dir", "file_or_dir"] = "any",
    reject_leading_dash: bool = True,
    base_rel_prefix: str = "",
) -> Path:
    if not isinstance(rel_path, str) or not rel_path:
        raise ValueError("路径不能为空。")
    if len(rel_path.encode("utf-8")) > 512:
        raise ValueError("路径过长（超过 512 字节）。")
    if any(ord(c) < 32 or 127 <= ord(c) < 160 for c in rel_path):
        raise ValueError("路径包含非法控制字符。")
    if reject_leading_dash and rel_path.startswith("-"):
        raise ValueError("路径不能以 '-' 开头。")
    if rel_path.startswith(("/", "~")) or "\\" in rel_path:
        raise ValueError("只允许使用项目内相对路径（POSIX '/' 分隔）。")
    if rel_path == ".":
        if not allow_dot:
            raise ValueError("此处不能使用 '.' 作为目标路径。")
        root_real = project_root.resolve(strict=True)
        if require_kind == "file":
            raise ValueError("目标路径必须是文件。")
        return root_real
    parts = rel_path.split("/")
    if len(parts) > 32 or any(p in ("", ".", "..") for p in parts):
        raise ValueError("路径格式非法，禁止包含 '..' 或空段落。")
    if is_sensitive_relpath(rel_path)[0]:
        raise ValueError("目标路径属于受保护的敏感文件，已拒绝。")
    if base_rel_prefix and base_rel_prefix != ".":
        combined = f"{base_rel_prefix.strip('/')}/{rel_path}"
        if is_sensitive_relpath(combined)[0]:
            raise ValueError("目标路径属于受保护的敏感文件，已拒绝。")
    root_real = project_root.resolve(strict=True)
    candidate = root_real.joinpath(*parts)
    cur = root_real
    for idx, part in enumerate(parts):
        cur = cur / part
        try:
            info = cur.lstat()
        except FileNotFoundError as exc:
            raise ValueError(f"目标路径不存在: {rel_path}") from exc
        if stat.S_ISLNK(info.st_mode):
            raise ValueError("目标路径或其上级目录不能是符号链接。")
        if idx < len(parts) - 1 and not stat.S_ISDIR(info.st_mode):
            raise ValueError(f"上级路径不是目录: {rel_path}")
    resolved = candidate.resolve(strict=True)
    if not resolved.is_relative_to(root_real):
        raise ValueError("目标路径逃逸出项目目录，已拒绝。")
    st = resolved.stat()
    if require_kind == "file" and not stat.S_ISREG(st.st_mode):
        raise ValueError(f"目标路径不是普通文件: {rel_path}")
    if require_kind == "dir" and not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"目标路径不是目录: {rel_path}")
    if require_kind == "file_or_dir" and not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
        raise ValueError(f"目标路径不是普通文件或目录: {rel_path}")
    return resolved


def _is_safe_exe_stat(st: os.stat_result) -> bool:
    return stat.S_ISREG(st.st_mode) and not (st.st_mode & 0o002) and bool(st.st_mode & 0o111)


def _exe_basename(exe: str) -> str:
    return os.path.basename(exe).casefold()


def _resolve_task_executable(exe: str, cwd_path: Path, env: dict[str, str]) -> tuple[str, str] | None:
    """Resolve executable safely and return (pinned_realpath, launch_path).

    - Enforces that the RESOLVED target basename is never in HARD_BLOCKED_EXECUTABLES.
    - Restricts absolute paths to trusted system/developer bin directories owned by root/user.
    - Restricts `.venv/bin/<name>` and `node_modules/.bin/<name>` to exact depth 3 with no
      escaping parent symlinks.
    - Returns un-resolved `.venv/bin/<name>` as `launch_path` so Python activates pyvenv.cfg!
    """
    if not exe or "\x00" in exe or any(ord(c) < 32 for c in exe):
        return None
    base = _exe_basename(exe)
    if base in HARD_BLOCKED_EXECUTABLES or base.startswith("mkfs."):
        return None

    if "/" in exe:
        norm = exe.replace("\\", "/")
        if norm.startswith("./"):
            norm = norm[2:]
        if norm.startswith(".venv/bin/") or norm.startswith("node_modules/.bin/"):
            parts = norm.split("/")
            if len(parts) != 3 or any(p in ("", ".", "..") for p in parts):
                return None
            root_real = cwd_path.resolve(strict=True)
            top_dir = root_real / parts[0]
            bin_dir = top_dir / parts[1]
            if not top_dir.exists() or not bin_dir.exists():
                return None
            if top_dir.is_symlink() or bin_dir.is_symlink():
                return None
            if not top_dir.is_dir() or not bin_dir.is_dir():
                return None
            candidate = bin_dir / parts[2]
            if not candidate.exists():
                return None
            resolved = candidate.resolve(strict=True)
            resolved_base = _exe_basename(str(resolved))
            if resolved_base in HARD_BLOCKED_EXECUTABLES or resolved_base.startswith("mkfs."):
                return None
            if parts[0] == "node_modules":
                if not resolved.is_relative_to(root_real / "node_modules"):
                    return None
                if resolved_base != base and not resolved_base.endswith((".js", ".mjs", ".cjs")):
                    return None
            else:
                if _PY_EXE_RE.fullmatch(parts[2]):
                    if not _PY_EXE_RE.fullmatch(resolved_base):
                        return None
                elif not resolved.is_relative_to(root_real / ".venv"):
                    return None
            st = resolved.stat()
            if not _is_safe_exe_stat(st) or not os.access(resolved, os.X_OK):
                return None
            return str(resolved), str(candidate)

        if norm.startswith("/"):
            p = Path(norm)
            if p.parent not in _trusted_bin_dirs():
                return None
            if not p.exists():
                return None
            resolved = p.resolve(strict=True)
            resolved_base = _exe_basename(str(resolved))
            if resolved_base in HARD_BLOCKED_EXECUTABLES or resolved_base.startswith("mkfs."):
                return None
            st = resolved.stat()
            if st.st_uid not in (0, os.getuid()) or not _is_safe_exe_stat(st) or not os.access(resolved, os.X_OK):
                return None
            return str(resolved), str(resolved)
        return None

    found = resolve_executable(exe, env=env)
    if not found:
        return None
    resolved = Path(found).resolve(strict=True)
    resolved_base = _exe_basename(str(resolved))
    if resolved_base in HARD_BLOCKED_EXECUTABLES or resolved_base.startswith("mkfs."):
        return None
    st = resolved.stat()
    if st.st_uid not in (0, os.getuid()) or not _is_safe_exe_stat(st) or not os.access(resolved, os.X_OK):
        return None
    return str(resolved), str(found)


def _has_venv_tool(project_root: Path, name: str) -> str | None:
    rel = f".venv/bin/{name}"
    if _resolve_task_executable(rel, project_root, _task_search_env()):
        return rel
    return None


def _has_node_bin(project_root: Path, name: str) -> str | None:
    rel = f"node_modules/.bin/{name}"
    if _resolve_task_executable(rel, project_root, _task_search_env()):
        return rel
    return None


# --- Risk & Allowlist Security Gate (B1-B4, H1-H3, H5) ---

def _blocked(reason: str, zh: str) -> TaskRiskDecision:
    return TaskRiskDecision(
        allowed=False,
        risk_level="BLOCKED",
        recommended_tier=None,
        reasons=[reason],
        zh_summary=zh,
    )


def _flag_name(tok: str) -> str:
    return tok.split("=", 1)[0].casefold()


def _check_dangerous_tool_flags(tool: str, args: list[str]) -> TaskRiskDecision | None:
    for idx, tok in enumerate(args):
        if not tok.startswith("-"):
            continue
        low = _flag_name(tok)
        if low in _CHECK_DANGEROUS_FLAGS:
            if low == "-c" and tool in _CHECK_TOOL_ALLOW_DASH_C:
                continue
            return _blocked(
                f"dangerous_flag_blocked:{tool}:{low}",
                f"出于安全与只读保障，{tool} 禁止使用参数 '{tok.split('=', 1)[0]}'。",
            )
        if low == "-w" and tool in _WATCH_DASH_W_TOOLS:
            return _blocked(
                f"watch_flag_blocked:{tool}",
                f"{tool} 的 -w 参数会开启监听或改写模式，已拦截。",
            )
        if tool == "ruff" and low == "--add-noqa":
            return _blocked("ruff_mutating_flag", "ruff --add-noqa 会改写文件，已拦截。")
        if tool == "gofmt" and low.startswith("-") and not low.startswith("--") and "w" in low[1:]:
            # Handled directly by gofmt caller; this guard only blocks unexpected forms.
            continue
        if tool == "tsc" and low == "--noemit":
            if "=" in tok and tok.split("=", 1)[1].casefold() == "false":
                return _blocked("tsc_noemit_false", "tsc --noEmit=false 会输出构建文件。")
            if idx + 1 < len(args) and args[idx + 1].casefold() == "false":
                return _blocked("tsc_noemit_false", "tsc --noEmit false 会输出构建文件。")
    return None


def _analyze_script_body(label: str, body: str) -> tuple[bool, Literal["LOW", "MEDIUM", "BLOCKED"], str]:
    stripped = body.strip()
    if not stripped:
        return False, "BLOCKED", f"{label} 为空。"
    analysis = analyze_shell_command(stripped)
    if analysis.blocked or analysis.risk_level in ("HIGH", "CRITICAL"):
        reason_text = "；".join(analysis.reasons[:2]) or "包含高风险指令"
        return False, "BLOCKED", f"{label} 未通过安全安检（{analysis.risk_level}：{reason_text}）。"
    if _UNSAFE_SCRIPT_BODY_RE.search(stripped):
        return False, "BLOCKED", f"{label} 包含联网、装包、Shell 或破坏性指令，已拦截。"
    for head in analysis.segment_heads:
        hb = _exe_basename(head)
        if hb in HARD_BLOCKED_EXECUTABLES or hb.startswith("mkfs."):
            return False, "BLOCKED", f"{label} 调用了受限命令 '{hb}'，已拦截。"
    risk: Literal["LOW", "MEDIUM"] = "MEDIUM" if analysis.risk_level == "MEDIUM" else "LOW"
    return True, risk, ""


def _check_package_json_script(project_root: Path, script_name: str) -> TaskRiskDecision:
    if not script_name or script_name.startswith("-") or _SHELL_META_RE.search(script_name):
        return _blocked("invalid_script_name", f"脚本名 '{script_name}' 包含非法字符，已拦截。")
    if script_name.casefold() in _DAEMON_SCRIPT_NAMES or any(seg in _DAEMON_SCRIPT_SEGMENTS for seg in script_name.casefold().split(":")):
        return _blocked(
            "daemon_script_blocked",
            f"脚本 '{script_name}' 属于常驻服务/监听命令（会导致任务一直卡住），已拦截。",
        )
    text = _read_project_small_text(project_root, "package.json")
    if text is None:
        return _blocked("package_json_missing", "未找到可读的 package.json，无法验证脚本安全性。")
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return _blocked("package_json_invalid", "package.json 格式损坏，无法验证脚本安全性。")
    scripts = data.get("scripts") if isinstance(data, dict) else None
    if not isinstance(scripts, dict) or script_name not in scripts or not isinstance(scripts[script_name], str):
        return _blocked("script_not_found", f"package.json 中不存在脚本 '{script_name}'。")

    overall_risk: Literal["LOW", "MEDIUM"] = "LOW"
    # Validate the target script AND automatic npm/pnpm/yarn lifecycle hooks (pre*/post*).
    for key in (script_name, f"pre{script_name}", f"post{script_name}"):
        if key not in scripts:
            continue
        if not isinstance(scripts[key], str):
            return _blocked("script_invalid", f"package.json 脚本 '{key}' 格式无效。")
        ok, risk, msg = _analyze_script_body(f"package.json 脚本 '{key}'", scripts[key])
        if not ok:
            return _blocked(f"unsafe_npm_script:{key}", msg)
        if risk == "MEDIUM":
            overall_risk = "MEDIUM"

    low_name = script_name.casefold()
    tokens = _script_name_tokens(script_name)
    is_heavy_external = any(tok in _HEAVY_OR_EXTERNAL_SCRIPT_TOKENS for tok in tokens)
    heavy_ref = None if is_heavy_external else _references_heavy_script(
        scripts, (script_name, f"pre{script_name}", f"post{script_name}")
    )
    if is_heavy_external or heavy_ref is not None:
        detail = f"（引用外部/压测子脚本 '{heavy_ref}'）" if heavy_ref else ""
        return TaskRiskDecision(
            allowed=True,
            risk_level="MEDIUM",
            recommended_tier="task",
            reasons=[f"heavy_or_external_package_script:{script_name}"],
            zh_summary=f"中风险（外部联调/长耗时/压测脚本）{detail}：运行 package.json 脚本 '{script_name}'（默认建议关闭，按需手动开启）。",
        )
    has_mutating_seg = any(seg in _MUTATING_SCRIPT_SEGMENTS for seg in tokens)
    body_mutates = bool(_MUTATING_SCRIPT_BODY_RE.search(scripts.get(script_name, "")))
    is_check_name = (
        low_name in _CHECK_SCRIPT_NAMES
        or low_name.endswith(":check")
        or (
            not has_mutating_seg
            and low_name.startswith(("test:", "unit:", "lint:", "typecheck:", "type-check:", "check:", "verify:"))
        )
    )
    if overall_risk == "LOW" and is_check_name and not body_mutates and not has_mutating_seg and not is_heavy_external:
        return TaskRiskDecision(
            allowed=True,
            risk_level="LOW",
            recommended_tier="check",
            reasons=[f"safe_package_script:{script_name}"],
            zh_summary=f"低风险（只读验证）：运行 package.json 脚本 '{script_name}'。",
        )
    return TaskRiskDecision(
        allowed=True,
        risk_level="MEDIUM",
        recommended_tier="task",
        reasons=[f"safe_package_script_task:{script_name}"],
        zh_summary=f"中风险（本地构建/执行）：运行 package.json 脚本 '{script_name}'。",
    )


def _find_makefile(project_root: Path) -> tuple[str | None, str | None]:
    # Follow GNU make precedence: GNUmakefile > makefile > Makefile
    for name in ("GNUmakefile", "makefile", "Makefile"):
        p = project_root / name
        if os.path.lexists(p):
            text = _read_project_small_text(project_root, name)
            return name, text
    return None, None


def _extract_makefile_targets(text: str, target: str) -> tuple[bool, list[str], list[str]]:
    """Return (found, prereqs, recipe_lines) handling continuations and inline `;` recipes."""
    raw_lines = text.splitlines()
    # Join backslash continuations conservatively.
    lines: list[str] = []
    buf = ""
    for line in raw_lines:
        if buf:
            buf += " " + line.lstrip("\t ")
        else:
            buf = line
        if buf.endswith("\\") and not buf.endswith("\\\\"):
            buf = buf[:-1]
            continue
        lines.append(buf)
        buf = ""
    if buf:
        lines.append(buf)

    found = False
    prereqs: list[str] = []
    recipes: list[str] = []
    target_re = re.compile(rf"^{re.escape(target)}\s*:(?!=)(.*)$")
    in_target = False
    for line in lines:
        m = target_re.match(line)
        if m:
            found = True
            in_target = True
            after_colon = m.group(1)
            if ";" in after_colon:
                pr, inline = after_colon.split(";", 1)
                if pr.strip():
                    prereqs.extend(pr.strip().split())
                cleaned = inline.lstrip("@-+").strip()
                if cleaned:
                    recipes.append(cleaned)
            elif after_colon.strip():
                prereqs.extend(after_colon.strip().split())
            continue
        if in_target:
            if line.startswith("\t"):
                cleaned = line.lstrip("\t").lstrip("@-+").strip()
                if cleaned:
                    recipes.append(cleaned)
            elif line.strip() == "" or line.strip().startswith("#"):
                continue
            else:
                in_target = False
    return found, prereqs, recipes


def _check_makefile_target(project_root: Path, target: str) -> TaskRiskDecision:
    if not _MAKE_TARGET_RE.fullmatch(target):
        return _blocked("invalid_make_target", f"Makefile 目标名 '{target}' 不合法，已拦截。")
    fname, text = _find_makefile(project_root)
    if fname is None or text is None:
        return _blocked("make_target_not_found", f"未找到可读的 Makefile，无法验证目标 '{target}'。")
    low_text = text.casefold()
    for bad in ("$(shell", "`", "include ", "-include ", "sinclude ", "$(eval"):
        if bad in low_text:
            return _blocked("unsafe_makefile_directive", f"{fname} 包含动态指令 '{bad.strip()}'，已拦截。")
    found, prereqs, recipes = _extract_makefile_targets(text, target)
    if not found:
        return _blocked("make_target_not_found", f"{fname} 中未找到目标 '{target}'。")
    if prereqs:
        return _blocked(
            "make_prereqs_blocked",
            f"{fname} 目标 '{target}' 含有前置依赖目标（{' '.join(prereqs[:3])}），为防止间接执行未审核命令已拦截。",
        )
    if not recipes:
        return _blocked("make_target_empty", f"{fname} 目标 '{target}' 没有可执行步骤。")
    overall_risk: Literal["LOW", "MEDIUM"] = "LOW"
    for line in recipes:
        ok, risk, msg = _analyze_script_body(f"{fname} 目标 '{target}'", line)
        if not ok:
            return _blocked("unsafe_make_recipe", msg)
        if risk == "MEDIUM":
            overall_risk = "MEDIUM"
    low = target.casefold()
    if overall_risk == "LOW" and low in ("test", "check", "lint", "typecheck", "verify"):
        return TaskRiskDecision(
            allowed=True,
            risk_level="LOW",
            recommended_tier="check",
            reasons=[f"safe_make_check:{fname}:{target}"],
            zh_summary=f"低风险（只读验证）：运行 make -f {fname} {target}。",
        )
    return TaskRiskDecision(
        allowed=True,
        risk_level="MEDIUM",
        recommended_tier="task",
        reasons=[f"safe_make_task:{fname}:{target}"],
        zh_summary=f"中风险（本地构建/执行）：运行 make -f {fname} {target}。",
    )


def _validate_script_arg(project_root: Path, script_arg: str, exts: tuple[str, ...]) -> None:
    if script_arg.startswith("-"):
        raise ValueError("脚本路径不能以 '-' 开头。")
    if not any(script_arg.casefold().endswith(ext) for ext in exts):
        raise ValueError(f"脚本扩展名必须是 {'/'.join(exts)} 之一。")
    _validate_rel_inside_project(project_root, script_arg, allow_dot=False, require_kind="file")


def _validate_python_compile_args(project_root: Path, mod_args: list[str]) -> TaskRiskDecision | None:
    for tok in mod_args:
        if tok.startswith("-"):
            if tok in ("-q", "-f", "-j", "-b", "--quiet"):
                continue
            return _blocked("py_compile_flag_blocked", f"不支持的参数 '{tok}'。")
        if tok == ".":
            continue
        try:
            _validate_rel_inside_project(project_root, tok, allow_dot=True, require_kind="file_or_dir")
        except ValueError as exc:
            return _blocked("py_compile_outside_path", f"路径未通过校验：{exc}")
    return None


def _classify_argv_policy(
    argv: list[str],
    project_root: Path,
    env: dict[str, str],
    *,
    _depth: int = 0,
) -> TaskRiskDecision:
    if _depth > 2:
        return _blocked("nested_wrapper_limit", "禁止多层嵌套命令包装。")
    if not isinstance(argv, list) or not argv:
        return _blocked("empty_argv", "命令不能为空。")
    if len(argv) > MAX_ARGV_TOKENS:
        return _blocked("argv_too_long", f"命令参数过多（最多 {MAX_ARGV_TOKENS} 个）。")
    for idx, tok in enumerate(argv):
        if not isinstance(tok, str) or tok == "" or "\x00" in tok:
            return _blocked("invalid_token", "命令包含空参数或非法 NUL 字节。")
        if len(tok.encode("utf-8")) > MAX_ARG_BYTES:
            return _blocked("token_too_long", f"第 {idx + 1} 个参数过长（超过 {MAX_ARG_BYTES} 字节）。")
        if any(ord(c) < 32 or ord(c) == 127 for c in tok):
            return _blocked("control_char_in_token", "命令参数包含非法控制字符。")

    exe = argv[0]
    rest = argv[1:]
    base = _exe_basename(exe)

    if _SHELL_META_RE.search(exe):
        return _blocked("shell_syntax_in_exe", "可执行文件名包含 Shell 特殊字符，已拦截。")
    if base in HARD_BLOCKED_EXECUTABLES or base.startswith("mkfs."):
        return _blocked(
            f"blocked_executable:{base}",
            f"高风险命令 '{base}'（Shell/提权/删除/网络/装包）已被安全保镖拦截。",
        )
    if rest and rest[0] in ("|", "||", "&&", ";", ">", ">>", "<"):
        return _blocked("shell_operator_blocked", "不允许使用管道或 Shell 拼接符（不支持任意 Shell）。")

    resolved_pair = _resolve_task_executable(exe, project_root, env)
    if resolved_pair is None:
        return _blocked(
            "executable_not_found",
            f"在安全 PATH 或项目虚拟环境中找不到可执行文件 '{exe}'（或路径/权限不安全）。",
        )
    resolved_exe, _ = resolved_pair

    # 1. Python interpreter
    if _PY_EXE_RE.fullmatch(base):
        if not rest:
            return _blocked("python_repl_blocked", "不允许启动交互式 Python。")
        first = rest[0]
        if first in ("-c", "--command", "-") or first.startswith("-c"):
            return _blocked("python_inline_code_blocked", "不允许通过 python -c 执行内联代码，请写成项目内脚本文件再登记。")
        if first == "-m":
            if len(rest) < 2:
                return _blocked("python_missing_module", "python -m 缺少模块名。")
            mod = rest[1]
            mod_args = rest[2:]
            if mod in _BLOCKED_PYTHON_MODULES or mod.split(".")[0] in _BLOCKED_PYTHON_MODULES:
                return _blocked(f"python_module_blocked:{mod}", f"出于安全限制，不允许运行 Python 模块 '{mod}'（禁止装包/联网/服务）。")
            if mod in _READONLY_CHECK_PYTHON_MODULES:
                flag_err = _check_dangerous_tool_flags(mod, mod_args)
                if flag_err:
                    return flag_err
                return TaskRiskDecision(
                    allowed=True, risk_level="LOW", recommended_tier="check",
                    reasons=[f"python_check_module:{mod}"],
                    zh_summary=f"低风险（只读验证）：运行 Python 检查/测试模块 {mod}。",
                    resolved_executable=resolved_exe, canonical_argv=tuple(argv),
                )
            if mod in _WRITE_PYTHON_MODULES:
                err = _validate_python_compile_args(project_root, mod_args)
                if err:
                    return err
                return TaskRiskDecision(
                    allowed=True, risk_level="MEDIUM", recommended_tier="task",
                    reasons=[f"python_compile_module:{mod}"],
                    zh_summary=f"中风险（会生成 __pycache__/.pyc 字节码）：运行 Python {mod}。",
                    resolved_executable=resolved_exe, canonical_argv=tuple(argv),
                )
            if mod == "ruff":
                return _classify_ruff(mod_args, resolved_exe, argv)
            if mod == "black":
                return _classify_format_tool("black", mod_args, resolved_exe, argv)
            if mod == "isort":
                return _classify_format_tool("isort", mod_args, resolved_exe, argv)
            return _blocked(
                f"python_module_not_allowlisted:{mod}",
                f"Python 模块 '{mod}' 不在预设白名单内（可改用项目内 .py 脚本登记为 task 档）。",
            )
        idx = 0
        while idx < len(rest) and rest[idx].startswith("-"):
            flag = rest[idx]
            if flag in ("-c", "--command", "-") or flag.startswith("-c"):
                return _blocked("python_inline_code_blocked", "不允许通过 python -c 执行内联代码。")
            if flag in ("-B", "-u", "-O", "-OO", "-s", "-S", "-E", "-I", "-q"):
                idx += 1
                continue
            if flag == "-W" and idx + 1 < len(rest):
                idx += 2
                continue
            if flag == "-m":
                return _classify_argv_policy([exe, *rest[idx:]], project_root, env, _depth=_depth + 1)
            return _blocked(f"python_flag_blocked:{flag}", f"不支持的 Python 启动参数 '{flag}'。")
        if idx >= len(rest):
            return _blocked("python_missing_script", "请指定要运行的项目内 .py 脚本路径。")
        script_arg = rest[idx]
        try:
            _validate_script_arg(project_root, script_arg, _READONLY_SCRIPT_EXTS)
        except ValueError as exc:
            return _blocked("invalid_python_script", f"Python 脚本路径未通过校验：{exc}")
        return TaskRiskDecision(
            allowed=True, risk_level="MEDIUM", recommended_tier="task",
            reasons=["python_project_script"],
            zh_summary=f"中风险（执行项目脚本）：运行项目内 Python 脚本 '{script_arg}'。",
            resolved_executable=resolved_exe, canonical_argv=tuple(argv),
        )

    # 2. Direct Python tools
    if base in ("pytest", "mypy", "pyright", "flake8", "pylint"):
        flag_err = _check_dangerous_tool_flags(base, rest)
        if flag_err:
            return flag_err
        return TaskRiskDecision(
            allowed=True, risk_level="LOW", recommended_tier="check",
            reasons=[f"direct_check_tool:{base}"],
            zh_summary=f"低风险（只读验证）：运行 {base} 测试/检查。",
            resolved_executable=resolved_exe, canonical_argv=tuple(argv),
        )
    if base == "ruff":
        return _classify_ruff(rest, resolved_exe, argv)
    if base in ("black", "isort"):
        return _classify_format_tool(base, rest, resolved_exe, argv)

    # 3. Node / JS / TS package managers
    if base in ("npm", "pnpm", "yarn", "bun"):
        if not rest:
            return _blocked("pm_missing_subcmd", f"请指定 {base} 子命令（如 test 或 run build）。")
        sub = rest[0].casefold()
        if sub in _BLOCKED_NODE_PM_SUBCMDS:
            return _blocked(
                f"pm_subcmd_blocked:{sub}",
                f"禁止通过 {base} {sub} 安装/卸载/发布依赖或联网下载执行。",
            )
        extra_args = rest[1:] if sub == "test" else rest[2:]
        for tok in extra_args:
            if _flag_name(tok) in _BLOCKED_NODE_PM_FLAGS:
                return _blocked("pm_flag_blocked", f"出于安全限制，{base} 不允许使用参数 '{tok.split('=', 1)[0]}'。")
        if sub == "test":
            decision = _check_package_json_script(project_root, "test")
            if not decision.allowed:
                return decision
            return TaskRiskDecision(
                allowed=True, risk_level=decision.risk_level, recommended_tier=decision.recommended_tier,
                reasons=decision.reasons, zh_summary=decision.zh_summary,
                resolved_executable=resolved_exe, canonical_argv=tuple(argv),
            )
        if sub == "run" and len(rest) >= 2:
            script_name = rest[1]
            decision = _check_package_json_script(project_root, script_name)
            if not decision.allowed:
                return decision
            return TaskRiskDecision(
                allowed=True, risk_level=decision.risk_level, recommended_tier=decision.recommended_tier,
                reasons=decision.reasons, zh_summary=decision.zh_summary,
                resolved_executable=resolved_exe, canonical_argv=tuple(argv),
            )
        return _blocked(
            f"pm_subcmd_not_allowed:{sub}",
            f"{base} 仅支持 test 或 run <package.json安全脚本>。",
        )

    if base == "node":
        if not rest:
            return _blocked("node_repl_blocked", "不允许启动交互式 Node.js。")
        if "--test" in rest:
            return _classify_node_test(rest, project_root, resolved_exe, argv)
        idx = 0
        while idx < len(rest) and rest[idx].startswith("-"):
            if rest[idx] in _NODE_SAFE_FLAGS:
                idx += 1
                continue
            return _blocked(f"node_flag_blocked:{rest[idx]}", f"出于安全限制，不允许使用 Node 参数 '{rest[idx]}'。")
        if idx >= len(rest):
            return _blocked("node_missing_script", "请指定要运行的项目内 .js/.mjs/.cjs/.ts/.mts/.cts 脚本。")
        script_arg = rest[idx]
        try:
            _validate_script_arg(project_root, script_arg, _NODE_SCRIPT_EXTS)
        except ValueError as exc:
            return _blocked("invalid_node_script", f"Node 脚本路径未通过校验：{exc}")
        return TaskRiskDecision(
            allowed=True, risk_level="MEDIUM", recommended_tier="task",
            reasons=["node_project_script"],
            zh_summary=f"中风险（执行项目脚本）：运行项目内 Node 脚本 '{script_arg}'。",
            resolved_executable=resolved_exe, canonical_argv=tuple(argv),
        )

    if base == "oxlint":
        flag_err = _check_dangerous_tool_flags(base, rest)
        if flag_err:
            return flag_err
        is_fix = any(_flag_name(t) in ("--fix", "--fix-suggestions", "--fix-dangerously") for t in rest)
        return TaskRiskDecision(
            allowed=True,
            risk_level="MEDIUM" if is_fix else "LOW",
            recommended_tier="task" if is_fix else "check",
            reasons=["oxlint_fix" if is_fix else "oxlint_check"],
            zh_summary="中风险（可能改写文件）：运行 oxlint 自动修复。" if is_fix else "低风险（只读验证）：运行 oxlint 快速代码检查。",
            resolved_executable=resolved_exe, canonical_argv=tuple(argv),
        )

    if base == "tsx":
        if not rest:
            return _blocked("tsx_repl_blocked", "不允许启动交互式 tsx。")
        idx = 0
        while idx < len(rest) and rest[idx].startswith("-"):
            low = _flag_name(rest[idx])
            if rest[idx] in _NODE_SAFE_FLAGS:
                idx += 1
                continue
            return _blocked(f"tsx_flag_blocked:{low}", f"出于安全限制，不允许使用 tsx 参数 '{low}'。")
        if idx < len(rest) and rest[idx].casefold() == "watch":
            return _blocked("tsx_watch_blocked", "tsx watch 会持续监听不退出，已拦截。")
        if idx >= len(rest):
            return _blocked("tsx_missing_script", "请指定要运行的项目内脚本路径。")
        script_arg = rest[idx]
        try:
            _validate_script_arg(project_root, script_arg, _NODE_SCRIPT_EXTS)
        except ValueError as exc:
            return _blocked("invalid_tsx_script", f"tsx 脚本路径未通过校验：{exc}")
        return TaskRiskDecision(
            allowed=True, risk_level="MEDIUM", recommended_tier="task",
            reasons=["tsx_project_script"],
            zh_summary=f"中风险（执行项目脚本）：运行 tsx 脚本 '{script_arg}'。",
            resolved_executable=resolved_exe, canonical_argv=tuple(argv),
        )

    if base == "mocha":
        flag_err = _check_dangerous_tool_flags(base, rest)
        if flag_err:
            return flag_err
        blocked_mocha = {
            "--watch", "-w", "--require", "-r", "--file", "--eval", "--reporter-option",
            "--reporter-options", "--watch-files", "--watch-ignore", "--node-option", "-n",
            "--import", "--loader", "--experimental-loader", "-e", "--env-file",
            "--env-file-if-exists", "--package", "--inspect", "--inspect-brk", "--inspect-port",
        }
        idx = 0
        while idx < len(rest):
            tok = rest[idx]
            low = _flag_name(tok)
            if low in blocked_mocha or low.startswith("--inspect"):
                return _blocked(f"mocha_flag_blocked:{low}", f"出于安全限制，mocha 不允许使用参数 '{low}'。")
            if tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
                if any(ch in "rwne" for ch in tok[1:]):
                    return _blocked(f"mocha_flag_blocked:{tok}", f"出于安全限制，mocha 不允许使用短参数 '{tok}'。")
                if tok.startswith("-R"):
                    rep = tok[2:] if len(tok) > 2 else (rest[idx + 1] if idx + 1 < len(rest) else "")
                    if rep not in _MOCHA_SAFE_REPORTERS:
                        return _blocked("mocha_reporter_blocked", f"mocha 不允许使用 reporter '{rep}'。")
                    idx += 1 if len(tok) > 2 else 2
                    continue
            if low == "--reporter":
                if "=" in tok:
                    rep = tok.split("=", 1)[1]
                    idx += 1
                elif idx + 1 < len(rest):
                    rep = rest[idx + 1]
                    idx += 2
                else:
                    return _blocked("mocha_reporter_blocked", "mocha --reporter 缺少值。")
                if rep not in _MOCHA_SAFE_REPORTERS:
                    return _blocked("mocha_reporter_blocked", f"mocha 不允许使用 reporter '{rep}'。")
                continue
            idx += 1
        return TaskRiskDecision(
            allowed=True, risk_level="LOW", recommended_tier="check",
            reasons=["mocha_test"],
            zh_summary="低风险（只读验证）：运行 Mocha 测试。",
            resolved_executable=resolved_exe, canonical_argv=tuple(argv),
        )

    if base == "playwright":
        if not rest or rest[0] != "test":
            return _blocked("playwright_subcmd_blocked", "playwright 仅允许 test 子命令（禁止 install/codegen/show-report 等）。")
        flag_err = _check_dangerous_tool_flags(base, rest[1:])
        if flag_err:
            return flag_err
        pargs = rest[1:]
        idx = 0
        while idx < len(pargs):
            tok = pargs[idx]
            low = _flag_name(tok)
            if low in ("--ui", "--debug", "--headed", "--trace", "-u", "--update-snapshots"):
                return _blocked(f"playwright_flag_blocked:{low}", f"playwright test 不允许使用参数 '{low}'。")
            if low == "--reporter":
                if "=" in tok:
                    val = tok.split("=", 1)[1].casefold()
                    idx += 1
                elif idx + 1 < len(pargs):
                    val = pargs[idx + 1].casefold()
                    idx += 2
                else:
                    return _blocked("playwright_reporter_blocked", "playwright --reporter 缺少值。")
                if val not in _PLAYWRIGHT_SAFE_REPORTERS:
                    return _blocked("playwright_reporter_blocked", f"playwright 不允许使用 reporter '{val}'。")
                continue
            if tok.startswith("-") and not tok.startswith("--") and "u" in tok[1:]:
                return _blocked("playwright_flag_blocked:-u", "playwright test 不允许使用 -u 更新快照。")
            idx += 1
        return TaskRiskDecision(
            allowed=True, risk_level="LOW", recommended_tier="check",
            reasons=["playwright_test"],
            zh_summary="低风险（只读验证）：运行 Playwright 测试。",
            resolved_executable=resolved_exe, canonical_argv=tuple(argv),
        )

    if base == "stylelint":
        flag_err = _check_dangerous_tool_flags(base, rest)
        if flag_err:
            return flag_err
        blocked_stylelint = {"--custom-formatter", "--custom-syntax", "--config-basedir", "--cache", "--cache-location"}
        for tok in rest:
            low = _flag_name(tok)
            if low in blocked_stylelint:
                return _blocked(f"stylelint_flag_blocked:{low}", f"出于安全限制，stylelint 不允许使用参数 '{low}'。")
        is_fix = any(_flag_name(t) == "--fix" for t in rest)
        return TaskRiskDecision(
            allowed=True,
            risk_level="MEDIUM" if is_fix else "LOW",
            recommended_tier="task" if is_fix else "check",
            reasons=["stylelint_fix" if is_fix else "stylelint_check"],
            zh_summary="中风险（可能改写文件）：运行 stylelint 自动修复。" if is_fix else "低风险（只读验证）：运行 stylelint 样式检查。",
            resolved_executable=resolved_exe, canonical_argv=tuple(argv),
        )

    if base == "bandit":
        flag_err = _check_dangerous_tool_flags(base, rest)
        if flag_err:
            return flag_err
        for tok in rest:
            low = _flag_name(tok)
            if low in ("--configfile", "-i", "--ini"):
                return _blocked(f"bandit_flag_blocked:{low}", f"出于安全限制，bandit 不允许使用参数 '{low}'。")
            if tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
                if any(ch in "oci" for ch in tok[1:]):
                    return _blocked(f"bandit_flag_blocked:{tok}", f"出于安全限制，bandit 不允许使用短参数 '{tok}'。")
            elif not tok.startswith("-"):
                try:
                    _validate_rel_inside_project(project_root, tok, allow_dot=True, require_kind="file_or_dir")
                except ValueError as exc:
                    return _blocked("bandit_invalid_path", f"bandit 目标路径未通过校验：{exc}")
        return TaskRiskDecision(
            allowed=True, risk_level="LOW", recommended_tier="check",
            reasons=["bandit_scan"],
            zh_summary="低风险（只读验证）：运行 Bandit Python 安全扫描。",
            resolved_executable=resolved_exe, canonical_argv=tuple(argv),
        )

    if base == "shellcheck":
        flag_err = _check_dangerous_tool_flags(base, rest)
        if flag_err:
            return flag_err
        idx = 0
        while idx < len(rest):
            tok = rest[idx]
            low = _flag_name(tok)
            if low in ("-p", "--source-path", "-x", "--external-sources"):
                return _blocked(f"shellcheck_flag_blocked:{low}", f"出于安全限制，shellcheck 不允许使用参数 '{low}'。")
            if tok.startswith("-") and not tok.startswith("--"):
                if any(ch in "Px" for ch in tok[1:]):
                    return _blocked(f"shellcheck_flag_blocked:{tok}", f"出于安全限制，shellcheck 不允许使用短参数 '{tok}'。")
                if tok in _SHELLCHECK_VALUE_FLAGS:
                    idx += 2
                    continue
                idx += 1
                continue
            if tok.startswith("--"):
                if "=" not in tok and low in _SHELLCHECK_VALUE_FLAGS:
                    idx += 2
                    continue
                idx += 1
                continue
            try:
                _validate_rel_inside_project(project_root, tok, allow_dot=False, require_kind="file")
            except ValueError as exc:
                return _blocked("shellcheck_invalid_path", f"shellcheck 目标路径未通过校验：{exc}")
            idx += 1
        return TaskRiskDecision(
            allowed=True, risk_level="LOW", recommended_tier="check",
            reasons=["shellcheck_lint"],
            zh_summary="低风险（只读验证）：运行 ShellCheck 检查 Shell 脚本隐患。",
            resolved_executable=resolved_exe, canonical_argv=tuple(argv),
        )

    if base == "ctest":
        flag_err = _check_dangerous_tool_flags(base, rest)
        if flag_err:
            return flag_err
        blocked_ctest = {
            "-s", "--script", "-sp", "--script-new-process", "-d", "--dashboard",
            "-t", "--test-action", "--build-and-test", "--output-log", "--output-junit",
            "-m", "--test-model", "--test-dir", "-a", "--add-notes",
        }
        for tok in rest:
            low = _flag_name(tok)
            if low in blocked_ctest:
                return _blocked(f"ctest_flag_blocked:{low}", f"出于安全限制，ctest 不允许使用参数 '{low}'。")
            if tok.startswith("-") and not tok.startswith("--") and any(ch in "SDTMA" for ch in tok[1:]):
                return _blocked(f"ctest_flag_blocked:{tok}", f"出于安全限制，ctest 不允许使用短参数 '{tok}'。")
        return TaskRiskDecision(
            allowed=True, risk_level="LOW", recommended_tier="check",
            reasons=["ctest_run"],
            zh_summary="低风险（只读验证）：运行 CTest 测试。",
            resolved_executable=resolved_exe, canonical_argv=tuple(argv),
        )

    if base == "cmake":
        return _classify_cmake(rest, project_root, resolved_exe, argv)

    if base == "deno":
        return _classify_deno(rest, project_root, resolved_exe, argv)

    if base == "tsc":
        flag_err = _check_dangerous_tool_flags(base, rest)
        if flag_err:
            return flag_err
        no_emit = False
        for i, tok in enumerate(rest):
            if tok.casefold() == "--noemit":
                no_emit = not (i + 1 < len(rest) and rest[i + 1].casefold() == "false")
            elif tok.casefold().startswith("--noemit="):
                no_emit = tok.split("=", 1)[1].casefold() != "false"
        return TaskRiskDecision(
            allowed=True,
            risk_level="LOW" if no_emit else "MEDIUM",
            recommended_tier="check" if no_emit else "task",
            reasons=["tsc_check" if no_emit else "tsc_build"],
            zh_summary="低风险（只读验证）：TypeScript 类型检查。" if no_emit else "中风险（本地构建）：运行 TypeScript 编译。",
            resolved_executable=resolved_exe, canonical_argv=tuple(argv),
        )
    if base == "eslint":
        flag_err = _check_dangerous_tool_flags(base, rest)
        if flag_err:
            return flag_err
        is_fix = any(_flag_name(t) in ("--fix", "--fix-dry-run", "--fix-type") for t in rest)
        return TaskRiskDecision(
            allowed=True,
            risk_level="MEDIUM" if is_fix else "LOW",
            recommended_tier="task" if is_fix else "check",
            reasons=["eslint_fix" if is_fix else "eslint_check"],
            zh_summary="中风险（可能改写文件）：运行 ESLint 自动修复。" if is_fix else "低风险（只读验证）：运行 ESLint 规范检查。",
            resolved_executable=resolved_exe, canonical_argv=tuple(argv),
        )
    if base == "prettier":
        flag_err = _check_dangerous_tool_flags(base, rest)
        if flag_err:
            return flag_err
        is_write = any(_flag_name(t) in ("--write", "-w") for t in rest)
        if is_write:
            return TaskRiskDecision(
                allowed=True, risk_level="MEDIUM", recommended_tier="task",
                reasons=["prettier_write"],
                zh_summary="中风险（会改写文件）：运行 Prettier 自动格式化。",
                resolved_executable=resolved_exe, canonical_argv=tuple(argv),
            )
        return TaskRiskDecision(
            allowed=True, risk_level="LOW", recommended_tier="check",
            reasons=["prettier_check"],
            zh_summary="低风险（只读验证）：检查代码格式（Prettier）。",
            resolved_executable=resolved_exe, canonical_argv=tuple(argv),
        )
    if base == "vitest":
        flag_err = _check_dangerous_tool_flags(base, rest)
        if flag_err:
            return flag_err
        if rest and rest[0] == "watch":
            return _blocked("vitest_watch_blocked", "vitest watch 会持续监听不退出，请改用 vitest run。")
        if "run" in rest or "--run" in rest:
            return TaskRiskDecision(
                allowed=True, risk_level="LOW", recommended_tier="check",
                reasons=["vitest_run"],
                zh_summary="低风险（只读验证）：运行 Vitest 单次测试。",
                resolved_executable=resolved_exe, canonical_argv=tuple(argv),
            )
        return _blocked("vitest_requires_run", "为防止卡死，vitest 必须包含 'run' 参数（例如 vitest run）。")
    if base == "jest":
        flag_err = _check_dangerous_tool_flags(base, rest)
        if flag_err:
            return flag_err
        return TaskRiskDecision(
            allowed=True, risk_level="LOW", recommended_tier="check",
            reasons=["jest_run"],
            zh_summary="低风险（只读验证）：运行 Jest 测试。",
            resolved_executable=resolved_exe, canonical_argv=tuple(argv),
        )
    if base == "biome":
        flag_err = _check_dangerous_tool_flags(base, rest)
        if flag_err:
            return flag_err
        is_write = any(_flag_name(t) in ("--write", "--apply", "--apply-unsafe") for t in rest)
        if is_write:
            return TaskRiskDecision(
                allowed=True, risk_level="MEDIUM", recommended_tier="task",
                reasons=["biome_write"],
                zh_summary="中风险（会改写文件）：运行 Biome 自动格式化/修复。",
                resolved_executable=resolved_exe, canonical_argv=tuple(argv),
            )
        if rest and rest[0] in ("check", "lint", "format"):
            return TaskRiskDecision(
                allowed=True, risk_level="LOW", recommended_tier="check",
                reasons=["biome_check"],
                zh_summary="低风险（只读验证）：运行 Biome 检查。",
                resolved_executable=resolved_exe, canonical_argv=tuple(argv),
            )
        return _blocked("biome_subcmd_blocked", "biome 仅支持 check / lint / format。")

    # 4. Swift
    if base == "swift":
        if rest and rest[0] == "test":
            flag_err = _check_dangerous_tool_flags(base, rest[1:])
            if flag_err:
                return flag_err
            return TaskRiskDecision(
                allowed=True, risk_level="LOW", recommended_tier="check",
                reasons=["swift_test"],
                zh_summary="低风险（只读验证）：运行 swift test。",
                resolved_executable=resolved_exe, canonical_argv=tuple(argv),
            )
        if rest and rest[0] == "build":
            return TaskRiskDecision(
                allowed=True, risk_level="MEDIUM", recommended_tier="task",
                reasons=["swift_build"],
                zh_summary="中风险（本地构建）：运行 swift build。",
                resolved_executable=resolved_exe, canonical_argv=tuple(argv),
            )
        return _blocked("swift_subcmd_blocked", "swift 仅支持 test 和 build（禁止拉取/更新依赖）。")

    # 5. Rust (cargo)
    if base == "cargo":
        if not rest:
            return _blocked("cargo_missing_subcmd", "请指定 cargo 子命令（如 test / check / clippy / build）。")
        sub = rest[0].casefold()
        if sub in _BLOCKED_CARGO_SUBCMDS:
            return _blocked(f"cargo_subcmd_blocked:{sub}", f"禁止 cargo {sub}（联网装包/发布操作）。")
        flag_err = _check_dangerous_tool_flags("cargo", rest[1:])
        if flag_err:
            return flag_err
        if sub == "clippy":
            is_fix = any(_flag_name(t) in ("--fix", "--allow-dirty", "--allow-staged") for t in rest[1:])
            return TaskRiskDecision(
                allowed=True,
                risk_level="MEDIUM" if is_fix else "LOW",
                recommended_tier="task" if is_fix else "check",
                reasons=["cargo_clippy_fix" if is_fix else "cargo_clippy"],
                zh_summary="中风险（可能改写文件）：运行 cargo clippy --fix。" if is_fix else "低风险（只读验证）：运行 cargo clippy。",
                resolved_executable=resolved_exe, canonical_argv=tuple(argv),
            )
        if sub in ("test", "check"):
            return TaskRiskDecision(
                allowed=True, risk_level="LOW", recommended_tier="check",
                reasons=[f"cargo_{sub}"],
                zh_summary=f"低风险（只读验证）：运行 cargo {sub}。",
                resolved_executable=resolved_exe, canonical_argv=tuple(argv),
            )
        if sub == "fmt":
            is_check = "--check" in rest
            return TaskRiskDecision(
                allowed=True,
                risk_level="LOW" if is_check else "MEDIUM",
                recommended_tier="check" if is_check else "task",
                reasons=["cargo_fmt_check" if is_check else "cargo_fmt"],
                zh_summary="低风险（只读验证）：检查 Rust 格式。" if is_check else "中风险（会改写文件）：格式化 Rust 代码。",
                resolved_executable=resolved_exe, canonical_argv=tuple(argv),
            )
        if sub == "build":
            return TaskRiskDecision(
                allowed=True, risk_level="MEDIUM", recommended_tier="task",
                reasons=["cargo_build"],
                zh_summary="中风险（本地构建）：运行 cargo build。",
                resolved_executable=resolved_exe, canonical_argv=tuple(argv),
            )
        return _blocked(f"cargo_subcmd_not_allowed:{sub}", "cargo 仅支持 test / check / clippy / fmt / build。")

    # 6. Go
    if base == "go":
        if not rest:
            return _blocked("go_missing_subcmd", "请指定 go 子命令（如 test / vet / build）。")
        sub = rest[0].casefold()
        if sub in _BLOCKED_GO_SUBCMDS:
            return _blocked(f"go_subcmd_blocked:{sub}", f"禁止 go {sub}（联网或依赖修改操作）。")
        if sub in ("test", "vet"):
            flag_err = _check_dangerous_tool_flags("go", rest[1:])
            if flag_err:
                return flag_err
            return TaskRiskDecision(
                allowed=True, risk_level="LOW", recommended_tier="check",
                reasons=[f"go_{sub}"],
                zh_summary=f"低风险（只读验证）：运行 go {sub}。",
                resolved_executable=resolved_exe, canonical_argv=tuple(argv),
            )
        if sub == "build":
            return TaskRiskDecision(
                allowed=True, risk_level="MEDIUM", recommended_tier="task",
                reasons=["go_build"],
                zh_summary="中风险（本地构建）：运行 go build。",
                resolved_executable=resolved_exe, canonical_argv=tuple(argv),
            )
        if sub == "run" and len(rest) >= 2:
            try:
                _validate_script_arg(project_root, rest[1], _GO_SCRIPT_EXTS)
            except ValueError as exc:
                return _blocked("invalid_go_script", f"Go 文件路径未通过校验：{exc}")
            return TaskRiskDecision(
                allowed=True, risk_level="MEDIUM", recommended_tier="task",
                reasons=["go_run_script"],
                zh_summary=f"中风险（执行项目脚本）：运行 Go 文件 '{rest[1]}'。",
                resolved_executable=resolved_exe, canonical_argv=tuple(argv),
            )
        return _blocked(f"go_subcmd_not_allowed:{sub}", "go 仅支持 test / vet / build 或运行项目内 .go 文件。")

    if base == "gofmt":
        is_write = any(
            (_flag_name(t) == "-w") or (t.startswith("-") and not t.startswith("--") and "w" in t[1:])
            for t in rest
        )
        return TaskRiskDecision(
            allowed=True,
            risk_level="MEDIUM" if is_write else "LOW",
            recommended_tier="task" if is_write else "check",
            reasons=["gofmt_write" if is_write else "gofmt_check"],
            zh_summary="中风险（会改写文件）：运行 gofmt 格式化代码。" if is_write else "低风险（只读验证）：运行 gofmt 格式检查。",
            resolved_executable=resolved_exe, canonical_argv=tuple(argv),
        )

    # 7. uv (strict offline run --no-sync only, H3)
    if base == "uv":
        if not rest:
            return _blocked("uv_missing_subcmd", "请指定 uv run --no-sync <安全命令>。")
        sub = rest[0].casefold()
        if sub in _BLOCKED_UV_SUBCMDS:
            return _blocked(f"uv_subcmd_blocked:{sub}", f"禁止 uv {sub}（联网/装包/修改环境操作）。")
        if sub == "run":
            inner_idx = 1
            while inner_idx < len(rest) and rest[inner_idx].startswith("-"):
                if rest[inner_idx] in ("--no-sync", "--offline", "--quiet", "-q"):
                    inner_idx += 1
                else:
                    return _blocked(f"uv_flag_blocked:{rest[inner_idx]}", f"uv run 不支持参数 '{rest[inner_idx]}'。")
            if "--no-sync" not in rest[1:inner_idx]:
                return _blocked("uv_requires_no_sync", "为防止联网装包，uv run 后必须在命令前加上 --no-sync 参数。")
            if inner_idx >= len(rest):
                return _blocked("uv_missing_inner", "uv run --no-sync 后缺少实际要运行的命令。")
            inner_env = dict(env)
            venv_bin = project_root / ".venv" / "bin"
            if venv_bin.is_dir() and not venv_bin.is_symlink():
                inner_env["PATH"] = f"{venv_bin}{os.pathsep}{inner_env.get('PATH', '')}"
            inner = _classify_argv_policy(rest[inner_idx:], project_root, inner_env, _depth=_depth + 1)
            if not inner.allowed:
                return inner
            return TaskRiskDecision(
                allowed=True,
                risk_level=inner.risk_level,
                recommended_tier=inner.recommended_tier,
                reasons=["uv_offline_run", *inner.reasons],
                zh_summary=f"离线 uv run：{inner.zh_summary}",
                resolved_executable=resolved_exe,
                canonical_argv=tuple(argv),
            )
        return _blocked(f"uv_subcmd_not_allowed:{sub}", "uv 仅支持离线的 uv run --no-sync <白名单命令>。")

    # 8. git (strictly read-only, B2)
    if base == "git":
        if not rest:
            return _blocked("git_missing_subcmd", "请指定只读 git 子命令（如 status / diff / log）。")
        sub = rest[0].casefold()
        if sub not in _SAFE_GIT_SUBCMDS:
            return _blocked(f"git_subcmd_blocked:{sub}", f"git 仅允许只读查询（status/diff/log/branch/show），已拦截 '{sub}'。")
        for tok in rest[1:]:
            low = _flag_name(tok)
            if low in _BLOCKED_GIT_FLAGS:
                return _blocked(f"git_flag_blocked:{low}", f"出于安全限制，git 禁止使用参数 '{tok.split('=', 1)[0]}'。")
        if sub == "branch":
            for tok in rest[1:]:
                if tok not in _SAFE_GIT_BRANCH_FLAGS:
                    return _blocked("git_branch_mutation_blocked", f"git branch 仅允许只读查看参数，已拦截 '{tok}'。")
        return TaskRiskDecision(
            allowed=True, risk_level="LOW", recommended_tier="check",
            reasons=[f"git_readonly:{sub}"],
            zh_summary=f"低风险（只读验证）：运行 git {sub}。",
            resolved_executable=resolved_exe, canonical_argv=tuple(argv),
        )

    # 9. make (single verified target, H2)
    if base == "make":
        if len(rest) != 1:
            return _blocked("make_requires_single_target", "make 每次只允许登记一个明确的目标名（如 make test）。")
        decision = _check_makefile_target(project_root, rest[0])
        if not decision.allowed:
            return decision
        return TaskRiskDecision(
            allowed=True, risk_level=decision.risk_level, recommended_tier=decision.recommended_tier,
            reasons=decision.reasons, zh_summary=decision.zh_summary,
            resolved_executable=resolved_exe, canonical_argv=tuple(argv),
        )

    return _blocked(
        f"executable_not_allowlisted:{base}",
        f"未知命令 '{base}' 不在白名单内。为安全起见，Bridge 只允许登记常见测试/检查/构建工具或项目内 .py/.js/.go 脚本。",
    )


def _classify_node_test(args: list[str], project_root: Path, resolved_exe: str, argv: list[str]) -> TaskRiskDecision:
    idx = 0
    saw_positional = False
    saw_test_flag = False
    non_test_target = False
    while idx < len(args):
        tok = args[idx]
        if not saw_positional and tok.startswith("-"):
            low = _flag_name(tok)
            if low in _NODE_TEST_BLOCKED_FLAGS:
                return _blocked(f"node_flag_blocked:{low}", f"出于安全限制，node --test 不允许使用参数 '{low}'。")
            if tok in _NODE_TEST_BOOL_FLAGS:
                if tok == "--test":
                    saw_test_flag = True
                idx += 1
                continue
            if low == "--test-name-pattern":
                if "=" in tok:
                    pat = tok.split("=", 1)[1]
                    idx += 1
                elif idx + 1 < len(args):
                    pat = args[idx + 1]
                    if pat.startswith("-"):
                        return _blocked("node_invalid_pattern", "--test-name-pattern 的值不能以 '-' 开头。")
                    idx += 2
                else:
                    return _blocked("node_missing_pattern", "--test-name-pattern 缺少匹配值。")
                if not _NAME_PATTERN_RE.fullmatch(pat):
                    return _blocked("node_invalid_pattern", "--test-name-pattern 包含非法字符或过长（最多 128 字符）。")
                continue
            if low == "--test-reporter":
                if "=" in tok:
                    rep = tok.split("=", 1)[1]
                    idx += 1
                elif idx + 1 < len(args):
                    rep = args[idx + 1]
                    idx += 2
                else:
                    return _blocked("node_missing_reporter", "--test-reporter 缺少值。")
                if rep not in _NODE_TEST_SAFE_REPORTERS:
                    return _blocked(
                        "node_reporter_blocked",
                        f"出于安全限制，--test-reporter 仅允许内置格式（{', '.join(sorted(_NODE_TEST_SAFE_REPORTERS))}）。",
                    )
                continue
            if low == "--test-concurrency":
                if "=" in tok:
                    val = tok.split("=", 1)[1]
                    idx += 1
                elif idx + 1 < len(args):
                    val = args[idx + 1]
                    idx += 2
                else:
                    return _blocked("node_invalid_concurrency", "--test-concurrency 缺少整数值。")
                if not val.isdecimal() or not (1 <= int(val) <= 16):
                    return _blocked("node_invalid_concurrency", "--test-concurrency 必须是 1–16 的整数。")
                continue
            if low == "--test-timeout":
                if "=" in tok:
                    val = tok.split("=", 1)[1]
                    idx += 1
                elif idx + 1 < len(args):
                    val = args[idx + 1]
                    idx += 2
                else:
                    return _blocked("node_invalid_timeout", "--test-timeout 缺少毫秒数。")
                if not val.isdecimal() or not (100 <= int(val) <= 300000):
                    return _blocked("node_invalid_timeout", "--test-timeout 必须是 100–300000 之间的整数（毫秒）。")
                continue
            return _blocked(f"node_flag_blocked:{low}", f"出于安全限制，node --test 不允许使用参数 '{low}'。")
        if tok.startswith("-"):
            return _blocked(f"node_flag_blocked:{_flag_name(tok)}", f"node --test 的文件路径参数不能以 '-' 开头：{tok}")
        saw_positional = True
        try:
            _validate_rel_inside_project(project_root, tok, allow_dot=False, require_kind="file_or_dir")
        except ValueError as exc:
            return _blocked("node_invalid_test_path", f"node --test 目标路径未通过校验：{exc}")
        if not _is_test_named_path(tok):
            non_test_target = True
        idx += 1
    if not saw_test_flag:
        return _blocked("node_missing_test_flag", "node --test 必须作为独立标志出现（不能作为其他参数的值）。")
    if non_test_target:
        return TaskRiskDecision(
            allowed=True, risk_level="MEDIUM", recommended_tier="task",
            reasons=["node_test_non_test_path"],
            zh_summary="中风险（执行非测试命名的脚本文件）：node --test 目标不在 test/tests 目录且文件名不含 .test./.spec.。",
            resolved_executable=resolved_exe, canonical_argv=tuple(argv),
        )
    return TaskRiskDecision(
        allowed=True, risk_level="LOW", recommended_tier="check",
        reasons=["node_test_runner"],
        zh_summary="低风险（只读验证）：运行 Node 内置测试运行器（node --test）。",
        resolved_executable=resolved_exe, canonical_argv=tuple(argv),
    )


def _classify_cmake(args: list[str], project_root: Path, resolved_exe: str, argv: list[str]) -> TaskRiskDecision:
    if not args or args[0] != "--build" or len(args) < 2:
        return _blocked("cmake_subcmd_blocked", "cmake 仅允许 --build <项目内构建目录>（禁止 -P/-E/--install/--workflow）。")
    build_dir = args[1]
    try:
        _validate_rel_inside_project(project_root, build_dir, allow_dot=True, require_kind="dir")
    except ValueError as exc:
        return _blocked("cmake_invalid_build_dir", f"cmake 构建目录未通过校验：{exc}")
    idx = 2
    while idx < len(args):
        tok = args[idx]
        low = _flag_name(tok)
        if low in ("--verbose", "-v"):
            idx += 1
            continue
        if low == "--target":
            if "=" in tok:
                val = tok.split("=", 1)[1]
                idx += 1
            elif idx + 1 < len(args):
                val = args[idx + 1]
                idx += 2
            else:
                return _blocked("cmake_invalid_target", "cmake --target 缺少目标名。")
            if not _CMAKE_TARGET_RE.fullmatch(val):
                return _blocked("cmake_invalid_target", f"cmake --target 名称不合法：{val}")
            continue
        if low in ("--parallel", "-j"):
            if "=" in tok:
                val = tok.split("=", 1)[1]
                idx += 1
            elif idx + 1 < len(args) and not args[idx + 1].startswith("-"):
                val = args[idx + 1]
                idx += 2
            else:
                idx += 1
                continue
            if not val.isdecimal() or not (1 <= int(val) <= 32):
                return _blocked("cmake_invalid_parallel", "cmake --parallel / -j 必须是 1–32 的整数。")
            continue
        if low == "--config":
            if "=" in tok:
                val = tok.split("=", 1)[1]
                idx += 1
            elif idx + 1 < len(args):
                val = args[idx + 1]
                idx += 2
            else:
                return _blocked("cmake_invalid_config", "cmake --config 缺少配置名。")
            if val not in _CMAKE_SAFE_CONFIGS:
                return _blocked("cmake_invalid_config", f"cmake --config 仅允许 {', '.join(sorted(_CMAKE_SAFE_CONFIGS))}。")
            continue
        return _blocked(f"cmake_flag_blocked:{low}", f"出于安全限制，cmake --build 不允许使用参数 '{low}'。")
    return TaskRiskDecision(
        allowed=True, risk_level="MEDIUM", recommended_tier="task",
        reasons=["cmake_build"],
        zh_summary=f"中风险（本地构建）：运行 cmake --build '{build_dir}'。",
        resolved_executable=resolved_exe, canonical_argv=tuple(argv),
    )


def _classify_deno(args: list[str], project_root: Path, resolved_exe: str, argv: list[str]) -> TaskRiskDecision:
    if not args:
        return _blocked("deno_missing_subcmd", "deno 仅支持 test / check / lint / fmt。")
    sub = args[0].casefold()
    if sub not in ("test", "check", "lint", "fmt"):
        return _blocked(f"deno_subcmd_blocked:{sub}", f"出于安全限制，deno 仅允许 test / check / lint / fmt，已拦截 '{sub}'。")
    allowed_flags = (
        _DENO_SAFE_FLAGS_TEST if sub == "test"
        else _DENO_SAFE_FLAGS_FMT if sub == "fmt"
        else _DENO_SAFE_FLAGS_LINT if sub == "lint"
        else _DENO_SAFE_FLAGS_COMMON
    )
    is_lint_fix = False
    is_fmt_check = False
    for tok in args[1:]:
        if tok.startswith("-"):
            low = _flag_name(tok)
            if sub == "lint" and low == "--fix":
                is_lint_fix = True
                continue
            if sub == "fmt" and low == "--check":
                is_fmt_check = True
                continue
            if tok in allowed_flags or low in allowed_flags:
                continue
            return _blocked(
                f"deno_flag_blocked:{low}",
                f"出于安全限制，deno {sub} 不允许使用参数 '{low}'（禁止网络/写入/环境/权限放宽/监听/远程重载）。",
            )
        # Positional argument: disallow URLs and validate inside project root.
        if "://" in tok or tok.startswith(("npm:", "jsr:", "node:", "data:", "file:")):
            return _blocked("deno_remote_arg_blocked", f"出于安全限制，deno {sub} 不允许远程 URL 或模块说明符：{tok}")
        try:
            _validate_rel_inside_project(project_root, tok, allow_dot=True, require_kind="file_or_dir")
        except ValueError as exc:
            return _blocked("deno_invalid_path", f"deno 目标路径未通过校验：{exc}")
    if sub == "fmt":
        return TaskRiskDecision(
            allowed=True,
            risk_level="LOW" if is_fmt_check else "MEDIUM",
            recommended_tier="check" if is_fmt_check else "task",
            reasons=["deno_fmt_check" if is_fmt_check else "deno_fmt"],
            zh_summary="低风险（只读验证）：检查 Deno 代码格式。" if is_fmt_check else "中风险（会改写文件）：运行 deno fmt 格式化代码。",
            resolved_executable=resolved_exe, canonical_argv=tuple(argv),
        )
    if sub == "lint" and is_lint_fix:
        return TaskRiskDecision(
            allowed=True, risk_level="MEDIUM", recommended_tier="task",
            reasons=["deno_lint_fix"],
            zh_summary="中风险（会改写文件）：运行 deno lint --fix。",
            resolved_executable=resolved_exe, canonical_argv=tuple(argv),
        )
    return TaskRiskDecision(
        allowed=True, risk_level="LOW", recommended_tier="check",
        reasons=[f"deno_{sub}"],
        zh_summary=f"低风险（只读验证）：运行 deno {sub}。",
        resolved_executable=resolved_exe, canonical_argv=tuple(argv),
    )


def _classify_ruff(args: list[str], resolved_exe: str, argv: list[str]) -> TaskRiskDecision:
    flag_err = _check_dangerous_tool_flags("ruff", args)
    if flag_err:
        return flag_err
    if not args:
        return _blocked("ruff_subcmd_blocked", "ruff 仅支持 check / format 子命令。")
    sub = args[0]
    if sub == "check":
        mutating = any(_flag_name(t) in ("--fix", "--fix-only", "--unsafe-fixes", "--add-noqa") for t in args[1:])
        return TaskRiskDecision(
            allowed=True,
            risk_level="MEDIUM" if mutating else "LOW",
            recommended_tier="task" if mutating else "check",
            reasons=["ruff_write" if mutating else "ruff_check"],
            zh_summary="中风险（可能改写文件）：运行 ruff 自动修复。" if mutating else "低风险（只读验证）：运行 ruff 代码规范检查。",
            resolved_executable=resolved_exe, canonical_argv=tuple(argv),
        )
    if sub == "format":
        is_check = "--check" in args[1:] or "--diff" in args[1:]
        return TaskRiskDecision(
            allowed=True,
            risk_level="LOW" if is_check else "MEDIUM",
            recommended_tier="check" if is_check else "task",
            reasons=["ruff_format_check" if is_check else "ruff_format"],
            zh_summary="低风险（只读验证）：检查代码格式（ruff format --check）。" if is_check else "中风险（会改写文件）：运行 ruff 自动格式化。",
            resolved_executable=resolved_exe, canonical_argv=tuple(argv),
        )
    return _blocked("ruff_subcmd_blocked", "ruff 仅支持 check / format 子命令。")


def _classify_format_tool(name: str, args: list[str], resolved_exe: str, argv: list[str]) -> TaskRiskDecision:
    flag_err = _check_dangerous_tool_flags(name, args)
    if flag_err:
        return flag_err
    is_check = any(_flag_name(t) in ("--check", "--check-only", "--diff") for t in args)
    return TaskRiskDecision(
        allowed=True,
        risk_level="LOW" if is_check else "MEDIUM",
        recommended_tier="check" if is_check else "task",
        reasons=[f"{name}_{'check' if is_check else 'format'}"],
        zh_summary=(
            f"低风险（只读验证）：检查代码格式（{name}）。"
            if is_check else
            f"中风险（会改写文件）：运行 {name} 自动格式化。"
        ),
        resolved_executable=resolved_exe, canonical_argv=tuple(argv),
    )


def analyze_task_registration(
    argv: list[str],
    project_root: Path,
    *,
    requested_tier: str = "auto",
    editable: bool = True,
    cwd_rel: str = ".",
) -> TaskRiskDecision:
    """Validate and classify a candidate preset task against the security policy."""
    if requested_tier not in ("auto", "check", "task"):
        return _blocked("invalid_tier", f"无效的分档 '{requested_tier}'（仅支持 auto/check/task）。")
    try:
        cwd_path = _validate_rel_inside_project(project_root, cwd_rel, allow_dot=True, require_kind="dir")
    except ValueError as exc:
        return _blocked("invalid_cwd", f"工作目录不合法：{exc}")

    env = _task_search_env()
    decision = _classify_argv_policy(argv, cwd_path, env)
    if not decision.allowed:
        return decision

    assert decision.recommended_tier is not None
    if requested_tier == "check" and decision.recommended_tier == "task":
        return _blocked(
            "tier_downgrade_blocked",
            "该命令会修改文件或执行项目脚本，不能登记为只读检查档（check）。请改用 --tier task 或省略 --tier。",
        )
    effective_tier: Literal["check", "task"] = (
        decision.recommended_tier if requested_tier == "auto" else requested_tier  # type: ignore[assignment]
    )
    if effective_tier == "task" and not editable:
        return _blocked(
            "project_read_only",
            "该项目为只读项目，仅允许登记只读检查类（check）命令，不允许登记构建/修改/脚本执行类（task）命令。",
        )
    return TaskRiskDecision(
        allowed=True,
        risk_level=decision.risk_level,
        recommended_tier=effective_tier,
        reasons=decision.reasons,
        zh_summary=decision.zh_summary,
        resolved_executable=decision.resolved_executable,
        canonical_argv=decision.canonical_argv,
    )


# --- Static Read-Only Auto-Scanner (M5, L1) ---

def _regular_file(path: Path) -> bool:
    try:
        st = path.lstat()
        return stat.S_ISREG(st.st_mode)
    except OSError:
        return False


def _detect_package_manager(project_root: Path, env: dict[str, str]) -> str | None:
    if _regular_file(project_root / "package-lock.json") and _resolve_task_executable("npm", project_root, env):
        return "npm"
    if _regular_file(project_root / "pnpm-lock.yaml") and _resolve_task_executable("pnpm", project_root, env):
        return "pnpm"
    if _regular_file(project_root / "yarn.lock") and _resolve_task_executable("yarn", project_root, env):
        return "yarn"
    if (_regular_file(project_root / "bun.lockb") or _regular_file(project_root / "bun.lock")) and _resolve_task_executable("bun", project_root, env):
        return "bun"
    for pm in ("npm", "pnpm", "yarn", "bun"):
        if _resolve_task_executable(pm, project_root, env):
            return pm
    return None


def _has_node_tests(project_root: Path) -> bool:
    for cand in ("tests", "test"):
        d = project_root / cand
        if d.is_dir() and not d.is_symlink():
            for p, _ in _walk_limited(d, max_depth=3):
                low = p.name.casefold()
                if (".test." in low or ".spec." in low) and p.suffix.casefold() in _NODE_SCRIPT_EXTS:
                    return True
    return False


def _has_shell_scripts(project_root: Path) -> bool:
    for p, _ in _walk_limited(project_root, max_depth=2):
        if p.suffix.casefold() == ".sh":
            return True
    return False


def _walk_limited(root: Path, max_depth: int = 3):
    skip_dirs = {".git", ".venv", "node_modules", "__pycache__", "dist", "build", ".mypy_cache", ".ruff_cache"}
    stack: list[tuple[Path, int]] = [(root, 0)]
    while stack:
        cur, depth = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    if entry.is_symlink():
                        continue
                    if entry.is_file(follow_symlinks=False):
                        yield Path(entry.path), depth
                    elif depth < max_depth and entry.is_dir(follow_symlinks=False) and entry.name not in skip_dirs:
                        stack.append((Path(entry.path), depth + 1))
        except OSError:
            continue


def _has_python_tests(project_root: Path) -> tuple[bool, str | None]:
    for cand in ("tests", "test"):
        d = project_root / cand
        if d.is_dir() and not d.is_symlink():
            for p, _ in _walk_limited(d, max_depth=3):
                if p.name.startswith("test") and p.name.endswith(".py"):
                    return True, cand
    for p, depth in _walk_limited(project_root, max_depth=2):
        if depth == 0 and p.name.startswith("test_") and p.name.endswith(".py"):
            return True, None
    return False, None


def _has_any_py_file(project_root: Path) -> bool:
    for p, _ in _walk_limited(project_root, max_depth=3):
        if p.suffix == ".py":
            return True
    return False


def _sanitize_task_id(raw: str) -> str:
    cleaned = re.sub(r"[^a-z0-9_-]+", "_", raw.casefold()).strip("_-")
    if not cleaned or not cleaned[0].isalnum():
        cleaned = "t_" + cleaned
    return cleaned[:48]


def _pick_unique_id(base_id: str, prefix: str, seen_ids: set[str]) -> str | None:
    tid = _sanitize_task_id(base_id)
    if tid not in seen_ids:
        return tid
    prefixed = _sanitize_task_id(f"{prefix}_{base_id}")
    if prefixed not in seen_ids:
        return prefixed
    return None


def scan_project_tasks(project_root: Path, *, editable: bool = True) -> dict[str, Any]:
    """Read-only static scan recommending safe preset tasks with plain-Chinese explanations."""
    env = _task_search_env()
    detected_stacks: list[str] = []
    candidates: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    seen_ids: set[str] = set()

    def _consider(
        task_id: str,
        stack_prefix: str,
        argv: list[str],
        *,
        title: str,
        description: str,
        target_path_mode: str = "none",
        target_path_position: str = "append",
        timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
        expected_tier: str = "auto",
        default_enabled: bool | None = None,
    ) -> None:
        tid = _pick_unique_id(task_id, stack_prefix, seen_ids)
        if tid is None:
            return
        decision = analyze_task_registration(argv, project_root, requested_tier=expected_tier, editable=editable)
        if not decision.allowed:
            skipped.append({"id": _sanitize_task_id(task_id), "command": shlex.join(argv), "reason": decision.zh_summary})
            return
        is_heavy = any(r.startswith("heavy_or_external_package_script:") for r in decision.reasons)
        eff_default_enabled = (not is_heavy) if default_enabled is None else default_enabled
        eff_desc = description
        if is_heavy and "默认保持关闭" not in eff_desc:
            eff_desc += "（涉及外部联调或长耗时压测，默认保持关闭，按需手动开启）"
        eff_timeout = max(timeout_seconds, 180) if is_heavy else timeout_seconds
        seen_ids.add(tid)
        candidates.append({
            "id": tid,
            "tier": decision.recommended_tier,
            "risk_level": decision.risk_level,
            "title": title,
            "description": eff_desc,
            "argv": argv,
            "command_summary": shlex.join(argv),
            "resolved_executable": decision.resolved_executable,
            "cwd_rel": ".",
            "target_path_mode": target_path_mode,
            "target_path_position": target_path_position,
            "timeout_seconds": eff_timeout,
            "source": "auto_scan",
            "available": True,
            "default_enabled": eff_default_enabled,
        })

    # --- Python ---
    pyproject_text = _read_project_small_text(project_root, "pyproject.toml") or ""
    has_py_marker = any(
        _regular_file(project_root / m)
        for m in ("pyproject.toml", "pytest.ini", "requirements.txt", "setup.py", "setup.cfg", "conftest.py")
    ) or _has_any_py_file(project_root)

    if has_py_marker:
        detected_stacks.append("Python")
        py_exe = _has_venv_tool(project_root, "python") or _has_venv_tool(project_root, "python3") or "python3"
        pytest_exe = _has_venv_tool(project_root, "pytest") or ("pytest" if _resolve_task_executable("pytest", project_root, env) else None)
        ruff_exe = _has_venv_tool(project_root, "ruff") or ("ruff" if _resolve_task_executable("ruff", project_root, env) else None)
        mypy_exe = _has_venv_tool(project_root, "mypy") or ("mypy" if _resolve_task_executable("mypy", project_root, env) else None)
        pyright_exe = _has_venv_tool(project_root, "pyright") or ("pyright" if _resolve_task_executable("pyright", project_root, env) else None)
        has_tests, test_dir = _has_python_tests(project_root)
        pytest_configured = "pytest" in pyproject_text.casefold() or _regular_file(project_root / "pytest.ini") or _regular_file(project_root / "conftest.py")

        if pytest_exe and (pytest_configured or has_tests):
            _consider(
                "test", "py",
                [pytest_exe, "-q"],
                title="运行测试（pytest）",
                description="运行 Python 自动化测试，支持可选指定单个测试文件或目录。",
                target_path_mode="optional_file_or_dir",
                target_path_position="append",
                timeout_seconds=120,
            )
        elif has_tests:
            argv = [py_exe, "-m", "unittest", "discover", "-s", test_dir, "-v"] if test_dir else [py_exe, "-m", "unittest", "discover", "-v"]
            _consider(
                "test", "py",
                argv,
                title="运行测试（unittest）",
                description="使用 Python 内置 unittest 自动发现并运行项目测试。",
                target_path_mode="none",
                timeout_seconds=120,
            )

        if ruff_exe:
            _consider(
                "lint", "py",
                [ruff_exe, "check", "."],
                title="代码规范检查（ruff）",
                description="只读扫描 Python 常见错误和代码风格问题，支持指定单个文件。",
                target_path_mode="optional_file_or_dir",
                target_path_position="replace_last_dot",
            )
            if editable:
                _consider(
                    "format", "py",
                    [ruff_exe, "format", "."],
                    title="代码格式化（ruff）",
                    description="自动排版 Python 代码（会改写文件）。",
                    target_path_mode="optional_file_or_dir",
                    target_path_position="replace_last_dot",
                )

        if mypy_exe and "mypy" in pyproject_text.casefold():
            _consider(
                "typecheck", "py",
                [mypy_exe, "."],
                title="类型检查（mypy）",
                description="只读检查 Python 类型标注是否正确。",
                target_path_mode="optional_file_or_dir",
                target_path_position="replace_last_dot",
                timeout_seconds=120,
            )
        elif pyright_exe and ("pyright" in pyproject_text.casefold() or _regular_file(project_root / "pyrightconfig.json")):
            _consider(
                "typecheck", "py",
                [pyright_exe],
                title="类型检查（pyright）",
                description="只读检查 Python 类型标注是否正确。",
                target_path_mode="optional_file_or_dir",
                target_path_position="append",
                timeout_seconds=120,
            )

        if editable and not any(c["id"] in ("test", "lint") for c in candidates):
            _consider(
                "pycheck", "py",
                [py_exe, "-m", "compileall", "-q", "."],
                title="Python 语法批量检查",
                description="检查项目里的 Python 文件是否存在语法错误（会生成 __pycache__）。",
                target_path_mode="optional_file_or_dir",
                target_path_position="replace_last_dot",
            )

    # --- Node / JS / TS ---
    pkg_text = _read_project_small_text(project_root, "package.json")
    any_script_uses_node_test = False
    if pkg_text is not None:
        detected_stacks.append("Node/JS/TS")
        pm = _detect_package_manager(project_root, env)
        alt_node_pm = None
        for cand_pm in ("npm", "pnpm"):
            if _resolve_task_executable(cand_pm, project_root, env):
                alt_node_pm = cand_pm
                break
        if pm:
            try:
                pkg = json.loads(pkg_text)
            except json.JSONDecodeError:
                pkg = {}
            scripts = pkg.get("scripts") if isinstance(pkg, dict) and isinstance(pkg.get("scripts"), dict) else {}
            labels = {
                "test": ("运行测试", "运行 package.json 中定义的测试脚本。"),
                "lint": ("代码规范检查", "运行 package.json 中的规范检查脚本。"),
                "typecheck": ("类型检查", "运行 package.json 中的类型检查脚本。"),
                "type-check": ("类型检查", "运行 package.json 中的类型检查脚本。"),
                "check": ("综合检查", "运行 package.json 中的检查脚本。"),
                "format:check": ("格式检查", "只读检查代码格式。"),
                "build": ("本地打包构建", "运行 package.json 中的构建脚本（可能生成产物文件）。"),
                "format": ("代码格式化", "运行代码格式化脚本（会改写文件）。"),
                "lint:fix": ("规范检查并自动修复", "自动修复部分代码规范问题（会改写文件）。"),
            }
            scanned_scripts = 0
            for sname, sbody in scripts.items():
                if not isinstance(sname, str) or not isinstance(sbody, str):
                    continue
                low = sname.casefold()
                uses_node_test = bool(_NODE_TEST_BODY_RE.search(sbody))
                if uses_node_test:
                    any_script_uses_node_test = True
                if low in _DAEMON_SCRIPT_NAMES or any(seg in low.split(":") for seg in ("watch", "dev", "serve", "ui", "debug")):
                    skipped.append({"id": _sanitize_task_id(sname), "command": f"{pm} run {sname}", "reason": "常驻服务/监听命令，已自动跳过。"})
                    continue
                if "no test specified" in sbody.casefold():
                    skipped.append({"id": _sanitize_task_id(sname), "command": f"{pm} run {sname}", "reason": "npm 默认占位脚本，未配置实际测试。"})
                    continue
                is_subscript = bool(_PACKAGE_SUBSCRIPT_RE.fullmatch(low))
                if low not in labels and not is_subscript:
                    continue
                if scanned_scripts >= _MAX_SCANNED_PACKAGE_SCRIPTS:
                    continue
                effective_pm = pm
                anti_bun_note = ""
                if pm == "bun" and uses_node_test and alt_node_pm:
                    effective_pm = alt_node_pm
                    anti_bun_note = f"（使用 {alt_node_pm} 避免 Bun 劫持 node --test）"
                argv = [effective_pm, "test"] if sname == "test" else [effective_pm, "run", sname]
                if low in labels:
                    title, desc = labels[low]
                else:
                    title = f"运行脚本 {sname}"
                    desc = f"运行 package.json 中的子脚本 '{sname}'。"
                scanned_scripts += 1
                _consider(
                    sname.replace(":", "_").replace("-", "_").replace(".", "_"), "node",
                    argv,
                    title=f"{title}（{effective_pm}）",
                    description=desc + anti_bun_note,
                    timeout_seconds=180 if low == "build" else 120,
                )

        # Single-file-capable JS/TS tool candidates
        if _resolve_task_executable("node", project_root, env) and (_has_node_tests(project_root) or any_script_uses_node_test):
            _consider(
                "node_test", "node",
                ["node", "--test"],
                title="Node 原生测试（支持单文件）",
                description="使用宿主 Node 内置测试运行器执行测试，可通过 target_path 指定单个测试文件或目录。",
                target_path_mode="optional_file_or_dir",
                target_path_position="append",
                timeout_seconds=120,
            )
        oxlint_exe = _has_node_bin(project_root, "oxlint") or ("oxlint" if _resolve_task_executable("oxlint", project_root, env) else None)
        if oxlint_exe:
            _consider(
                "oxlint", "node",
                [oxlint_exe],
                title="快速代码检查（oxlint）",
                description="只读运行 oxlint，支持通过 target_path 指定单个文件或目录。",
                target_path_mode="optional_file_or_dir",
                target_path_position="append",
                timeout_seconds=60,
            )
        eslint_exe = _has_node_bin(project_root, "eslint")
        if eslint_exe:
            _consider(
                "eslint", "node",
                [eslint_exe],
                title="规范检查（eslint）",
                description="只读运行 ESLint，支持通过 target_path 指定单个文件或目录。",
                target_path_mode="optional_file_or_dir",
                target_path_position="append",
                timeout_seconds=120,
            )
        biome_exe = _has_node_bin(project_root, "biome")
        if biome_exe:
            _consider(
                "biome_check", "node",
                [biome_exe, "check", "."],
                title="代码与格式检查（biome）",
                description="只读运行 Biome 检查，支持通过 target_path 指定单个文件或目录。",
                target_path_mode="optional_file_or_dir",
                target_path_position="replace_last_dot",
                timeout_seconds=120,
            )
        vitest_exe = _has_node_bin(project_root, "vitest")
        if vitest_exe:
            _consider(
                "vitest", "node",
                [vitest_exe, "run"],
                title="单元测试（vitest run）",
                description="单次运行 Vitest 测试，支持通过 target_path 指定单个测试文件或目录。",
                target_path_mode="optional_file_or_dir",
                target_path_position="append",
                timeout_seconds=120,
            )
        jest_exe = _has_node_bin(project_root, "jest")
        if jest_exe:
            _consider(
                "jest", "node",
                [jest_exe],
                title="单元测试（jest）",
                description="只读运行 Jest 测试，支持通过 target_path 指定单个测试文件或目录。",
                target_path_mode="optional_file_or_dir",
                target_path_position="append",
                timeout_seconds=120,
            )
        if _regular_file(project_root / "tsconfig.json"):
            tsc_exe = _has_node_bin(project_root, "tsc") or ("tsc" if _resolve_task_executable("tsc", project_root, env) else None)
            if tsc_exe and not any(c["id"] in ("typecheck", "type_check", "node_typecheck") for c in candidates):
                _consider(
                    "typecheck", "node",
                    [tsc_exe, "--noEmit"],
                    title="TypeScript 类型检查（tsc）",
                    description="只读检查 TypeScript 类型是否正确（不输出构建文件）。",
                    timeout_seconds=120,
                )

    # --- Shell scripts ---
    if _resolve_task_executable("shellcheck", project_root, env) and _has_shell_scripts(project_root):
        _consider(
            "shellcheck", "sh",
            ["shellcheck"],
            title="Shell 脚本检查（shellcheck）",
            description="只读检查 .sh 脚本隐患，请通过 target_path 指定要检查的脚本文件。",
            target_path_mode="optional_file",
            target_path_position="append",
            timeout_seconds=60,
        )

    # --- Swift ---
    if _regular_file(project_root / "Package.swift"):
        detected_stacks.append("Swift")
        if _resolve_task_executable("swift", project_root, env):
            _consider("test", "swift", ["swift", "test"], title="运行测试（swift test）", description="运行 Swift Package 单元测试。", timeout_seconds=180)
            if editable:
                _consider("build", "swift", ["swift", "build"], title="本地编译（swift build）", description="编译 Swift Package 项目。", timeout_seconds=180)

    # --- Rust ---
    if _regular_file(project_root / "Cargo.toml"):
        detected_stacks.append("Rust")
        if _resolve_task_executable("cargo", project_root, env):
            _consider("test", "rust", ["cargo", "test"], title="运行测试（cargo test）", description="运行 Rust 单元测试。", timeout_seconds=180)
            _consider("check", "rust", ["cargo", "check"], title="编译检查（cargo check）", description="快速检查 Rust 代码能否通过编译。", timeout_seconds=180)
            _consider("clippy", "rust", ["cargo", "clippy"], title="代码建议检查（cargo clippy）", description="只读检查 Rust 常见隐患和改进建议。", timeout_seconds=180)
            if editable:
                _consider("fmt", "rust", ["cargo", "fmt"], title="代码格式化（cargo fmt）", description="自动格式化 Rust 代码（会改写文件）。")

    # --- Go ---
    if _regular_file(project_root / "go.mod"):
        detected_stacks.append("Go")
        if _resolve_task_executable("go", project_root, env):
            _consider("test", "go", ["go", "test", "./..."], title="运行测试（go test）", description="运行 Go 项目全部测试。", timeout_seconds=180)
            _consider("vet", "go", ["go", "vet", "./..."], title="静态检查（go vet）", description="只读检查 Go 常见错误。", timeout_seconds=120)
            if editable:
                _consider("build", "go", ["go", "build", "./..."], title="本地编译（go build）", description="验证 Go 项目能否编译通过。", timeout_seconds=180)

    # --- Makefile fallback ---
    fname, mtext = _find_makefile(project_root)
    if not candidates and fname is not None and mtext is not None:
        detected_stacks.append("Makefile")
        if _resolve_task_executable("make", project_root, env):
            for target, title in (("test", "运行测试（make test）"), ("check", "运行检查（make check）"), ("lint", "代码检查（make lint）"), ("build", "本地构建（make build）")):
                found, _, _ = _extract_makefile_targets(mtext, target)
                if found:
                    _consider(target, "make", ["make", target], title=title, description=f"运行 {fname} 中的 {target} 目标。", timeout_seconds=120)

    return {
        "detected_stacks": detected_stacks,
        "recommended": candidates,
        "skipped": skipped,
    }


# --- Owner Mutation Helpers ---

def register_task(
    state: Path,
    installation: str,
    project: str,
    generation: str,
    project_root: Path,
    *,
    task_id: str,
    argv: list[str],
    requested_tier: str = "auto",
    title: str | None = None,
    description: str | None = None,
    allow_target: str = "none",
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    cwd_rel: str = ".",
    editable: bool = True,
    source: str = "owner_added",
    replace: bool = False,
    assume_yes: bool = False,
) -> dict[str, Any]:
    if not _TASK_ID_RE.fullmatch(task_id):
        return {"status": "rejected", "reason": "invalid_task_id", "zh_message": "任务 ID 只能使用小写字母、数字、'-' 和 '_'，长度 1–48。"}
    target_map = {"none": "none", "file": "optional_file", "path": "optional_file_or_dir"}
    if allow_target not in target_map:
        return {"status": "rejected", "reason": "invalid_allow_target", "zh_message": "--allow-target 仅支持 none / file / path。"}
    if type(timeout_seconds) is not int or not MIN_TIMEOUT_SECONDS <= timeout_seconds <= MAX_TIMEOUT_SECONDS:
        return {"status": "rejected", "reason": "invalid_timeout", "zh_message": f"超时时间必须在 {MIN_TIMEOUT_SECONDS}–{MAX_TIMEOUT_SECONDS} 秒之间。"}

    decision = analyze_task_registration(
        argv,
        project_root,
        requested_tier=requested_tier,
        editable=editable,
        cwd_rel=cwd_rel,
    )
    if not decision.allowed:
        return {
            "status": "blocked",
            "reason": decision.reasons[0] if decision.reasons else "policy_blocked",
            "risk": decision.to_dict(),
            "zh_message": decision.zh_summary,
        }
    if decision.risk_level == "MEDIUM" and not assume_yes:
        return {
            "status": "confirmation_required",
            "reason": "medium_risk_requires_confirm",
            "risk": decision.to_dict(),
            "zh_message": f"{decision.zh_summary} 该操作属于中风险（可能改写文件或执行项目脚本），请加 --yes 确认登记。",
        }

    assert decision.recommended_tier is not None and decision.resolved_executable is not None
    target_mode = target_map[allow_target]
    target_pos = "replace_last_dot" if (target_mode != "none" and "." in argv[1:]) else "append"
    safe_title = _clean_label(title or f"自定义命令：{task_id}", 80) or f"自定义命令：{task_id}"
    safe_desc = _clean_label(description or decision.zh_summary, 240) or decision.zh_summary
    entry = {
        "id": task_id,
        "tier": decision.recommended_tier,
        "title": safe_title,
        "description": safe_desc,
        "argv": list(argv),
        "resolved_executable": decision.resolved_executable,
        "cwd_rel": cwd_rel,
        "target_path_mode": target_mode,
        "target_path_position": target_pos,
        "timeout_seconds": timeout_seconds,
        "enabled": True,
        "source": source,
        "risk_level": decision.risk_level,
    }

    with _tasks_lock(state, exclusive=True):
        store = _read_store_unlocked(state, installation)
        existing_tasks = _get_project_tasks_unlocked(store, project, generation)
        if task_id in existing_tasks and not replace:
            return {"status": "rejected", "reason": "task_exists", "zh_message": f"命令 '{task_id}' 已存在，如需覆盖请加 --replace。"}
        if task_id not in existing_tasks and len(existing_tasks) >= MAX_TASKS_PER_PROJECT:
            return {"status": "rejected", "reason": "too_many_tasks", "zh_message": f"每个项目最多登记 {MAX_TASKS_PER_PROJECT} 条白名单命令。"}
        existing_tasks[task_id] = entry
        store["projects"][project] = {"generation": generation, "tasks": existing_tasks}
        _write_store_unlocked(state, store)

    return {
        "status": "ok",
        "project": project,
        "task": entry,
        "risk": decision.to_dict(),
        "zh_message": f"已登记命令 '{task_id}'（档位：{entry['tier']}，风险：{entry['risk_level']}），立即生效，无需重启 Gemini。",
    }


def apply_scanned_tasks(
    state: Path,
    installation: str,
    project: str,
    generation: str,
    project_root: Path,
    *,
    editable: bool = True,
    checks_only: bool = False,
    replace: bool = False,
) -> dict[str, Any]:
    scan = scan_project_tasks(project_root, editable=editable)
    selected = [
        item for item in scan["recommended"]
        if not checks_only or item["tier"] == "check"
    ]
    added: list[str] = []
    added_enabled: list[str] = []
    added_disabled: list[str] = []
    skipped_existing: list[str] = []
    with _tasks_lock(state, exclusive=True):
        store = _read_store_unlocked(state, installation)
        existing_tasks = _get_project_tasks_unlocked(store, project, generation)
        for item in selected:
            tid = item["id"]
            if tid in existing_tasks and not replace:
                skipped_existing.append(tid)
                continue
            if tid not in existing_tasks and len(existing_tasks) >= MAX_TASKS_PER_PROJECT:
                break
            enabled_flag = bool(item.get("default_enabled", True))
            existing_tasks[tid] = {
                "id": tid,
                "tier": item["tier"],
                "title": item["title"],
                "description": item["description"],
                "argv": item["argv"],
                "resolved_executable": item["resolved_executable"],
                "cwd_rel": item["cwd_rel"],
                "target_path_mode": item["target_path_mode"],
                "target_path_position": item["target_path_position"],
                "timeout_seconds": item["timeout_seconds"],
                "enabled": enabled_flag,
                "source": "auto_scan",
                "risk_level": item["risk_level"],
            }
            added.append(tid)
            if enabled_flag:
                added_enabled.append(tid)
            else:
                added_disabled.append(tid)
        if added:
            store["projects"][project] = {"generation": generation, "tasks": existing_tasks}
            _write_store_unlocked(state, store)
    return {
        "status": "ok",
        "project": project,
        "detected_stacks": scan["detected_stacks"],
        "added": added,
        "added_enabled": added_enabled,
        "added_disabled": added_disabled,
        "skipped_existing": skipped_existing,
        "skipped_unsafe": scan["skipped"],
    }


def set_task_enabled(
    state: Path,
    installation: str,
    project: str,
    generation: str,
    task_id: str,
    enabled: bool,
) -> dict[str, Any]:
    with _tasks_lock(state, exclusive=True):
        store = _read_store_unlocked(state, installation)
        existing = _get_project_tasks_unlocked(store, project, generation)
        if task_id not in existing:
            return {"status": "rejected", "reason": "task_not_found", "zh_message": f"未找到命令 '{task_id}'。"}
        existing[task_id]["enabled"] = enabled
        store["projects"][project] = {"generation": generation, "tasks": existing}
        _write_store_unlocked(state, store)
    return {
        "status": "ok",
        "project": project,
        "task": task_id,
        "enabled": enabled,
        "zh_message": f"已{'启用' if enabled else '禁用'}命令 '{task_id}'，立即生效。",
    }


def remove_task(
    state: Path,
    installation: str,
    project: str,
    generation: str,
    task_id: str,
) -> dict[str, Any]:
    with _tasks_lock(state, exclusive=True):
        store = _read_store_unlocked(state, installation)
        existing = _get_project_tasks_unlocked(store, project, generation)
        if task_id not in existing:
            return {"status": "rejected", "reason": "task_not_found", "zh_message": f"未找到命令 '{task_id}'。"}
        del existing[task_id]
        store["projects"][project] = {"generation": generation, "tasks": existing}
        _write_store_unlocked(state, store)
    return {
        "status": "ok",
        "project": project,
        "task": task_id,
        "zh_message": f"已删除命令 '{task_id}'，立即生效。",
    }


# --- Subprocess Runner (B2, B5, H3, H4, H6, M1) ---

def _project_lock(key: str) -> threading.Lock:
    with _PROJECT_LOCKS_GUARD:
        lock = _PROJECT_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _PROJECT_LOCKS[key] = lock
        return lock


class _HeadTailBuffer:
    """Strictly bounded streaming buffer preserving the first 40% and last 60% of output."""

    def __init__(self, cap: int, head_ratio: float = 0.40) -> None:
        self.cap = cap
        self.head_cap = max(1, int(cap * head_ratio))
        self.tail_cap = max(1, cap - self.head_cap)
        self.head = bytearray()
        self.tail = bytearray()
        self.total_bytes = 0
        self.lock = threading.Lock()

    def append(self, chunk: bytes) -> None:
        if not chunk:
            return
        with self.lock:
            self.total_bytes += len(chunk)
            if len(self.head) < self.head_cap:
                take = min(len(chunk), self.head_cap - len(self.head))
                self.head.extend(chunk[:take])
                chunk = chunk[take:]
            if chunk:
                self.tail.extend(chunk)
                # Keep tail bounded to avoid unbounded memory usage on huge outputs.
                if len(self.tail) > self.tail_cap:
                    del self.tail[: len(self.tail) - self.tail_cap]

    def finish(self) -> tuple[bytes, bytes, int, bool]:
        with self.lock:
            if self.total_bytes <= self.cap:
                combined = bytes(self.head) + bytes(self.tail)
                return combined, b"", 0, False
            omitted = max(0, self.total_bytes - len(self.head) - len(self.tail))
            return bytes(self.head), bytes(self.tail), omitted, True


def _drain_pipe_ht(stream, buf: _HeadTailBuffer) -> None:
    try:
        while True:
            chunk = stream.read(4096)
            if not chunk:
                break
            buf.append(chunk)
    except OSError:
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass


def _decode_trim_utf8_start(raw: bytes, *, was_truncated: bool) -> str:
    if was_truncated and raw:
        start = 0
        # Skip any leading UTF-8 continuation bytes (0x80..0xBF) from a cut codepoint.
        while start < len(raw) and (raw[start] & 0xC0) == 0x80:
            start += 1
        raw = raw[start:]
    return raw.decode("utf-8", errors="replace")


def _decode_trim_utf8(raw: bytes, *, was_truncated: bool) -> str:
    if was_truncated and raw:
        # Trim trailing incomplete multi-byte UTF-8 sequence if cut mid-codepoint.
        trim = len(raw)
        while trim > 0 and (raw[trim - 1] & 0xC0) == 0x80:
            trim -= 1
        if trim > 0 and raw[trim - 1] >= 0xC0:
            lead = raw[trim - 1]
            expected = 4 if lead >= 0xF0 else (3 if lead >= 0xE0 else 2)
            if len(raw) - (trim - 1) < expected:
                raw = raw[: trim - 1]
    return raw.decode("utf-8", errors="replace")


def _sanitize_text_fragment(text: str, project_root: Path | None, state: Path | None) -> str:
    if not text:
        return ""
    text = _ANSI_CSI_RE.sub("", text)
    if project_root is not None:
        root_real_str = str(project_root.resolve())
        root_raw_str = str(project_root)
        for r in sorted({root_real_str, root_raw_str}, key=len, reverse=True):
            text = text.replace(r + "/", "").replace(r, ".")
    known_list = [str(macos_real_home())]
    if state is not None:
        known_list.append(str(state.resolve()))
    text = redact_known_paths(text, known_paths=tuple(known_list))
    text = redact_secrets(text, max_chars=None)
    text = strip_control_chars(text)
    return text


def _sanitize_head_tail(
    head_b: bytes,
    tail_b: bytes,
    omitted_bytes: int,
    project_root: Path,
    state: Path,
    *,
    max_chars: int,
    was_truncated: bool,
    tail_lines: int | None = None,
) -> tuple[str, bool]:
    actually_truncated = was_truncated
    if not was_truncated:
        text = _sanitize_text_fragment(
            _decode_trim_utf8(head_b, was_truncated=False),
            project_root,
            state,
        )
        if tail_lines is not None:
            if tail_lines <= 0:
                return "", actually_truncated
            lines = text.splitlines()
            if len(lines) > tail_lines:
                text = "\n".join(lines[-tail_lines:])
    else:
        head_raw = _decode_trim_utf8(head_b, was_truncated=True)
        tail_raw = _decode_trim_utf8_start(tail_b, was_truncated=True)
        # Drop partial lines cut across the truncation boundary so split secrets/paths/ANSI never leak.
        last_nl = head_raw.rfind("\n")
        if last_nl > 0:
            head_raw = head_raw[:last_nl]
        first_nl = tail_raw.find("\n")
        if 0 <= first_nl < len(tail_raw) - 1:
            tail_raw = tail_raw[first_nl + 1:]

        head_text = _sanitize_text_fragment(head_raw, project_root, state)
        tail_text = _sanitize_text_fragment(tail_raw, project_root, state)

        if tail_lines is not None:
            if tail_lines <= 0:
                return "", True
            tlines = tail_text.splitlines()
            if len(tlines) > tail_lines:
                tlines = tlines[-tail_lines:]
            text = "\n".join(tlines)
        else:
            marker = f"\n\n... [output truncated: omitted {omitted_bytes} bytes; kept first 40% + last 60%] ...\n\n"
            budget = max(0, max_chars - len(marker))
            if len(head_text) + len(tail_text) > budget:
                hc = int(budget * 0.40)
                tc = budget - hc
                head_text = head_text[:hc]
                tail_text = tail_text[-tc:] if tc > 0 else ""
            text = head_text + marker + tail_text

    if len(text) > max_chars:
        actually_truncated = True
        if tail_lines is not None:
            text = text[-max_chars:]
        else:
            fallback_marker = "\n\n... [output truncated] ...\n\n"
            budget = max(0, max_chars - len(fallback_marker))
            hc = int(budget * 0.40)
            tc = budget - hc
            text = (text[:hc] + fallback_marker + (text[-tc:] if tc > 0 else ""))[:max_chars]
    return text, actually_truncated


def _redact_home_path(path_str: str, project_root: Path | None = None) -> str:
    if project_root is not None:
        try:
            rr = str(project_root.resolve())
            if path_str == rr:
                return "."
            if path_str.startswith(rr + "/"):
                return path_str[len(rr) + 1:]
        except OSError:
            pass
    try:
        home_str = str(macos_real_home())
        if path_str == home_str:
            return "~"
        if path_str.startswith(home_str + "/"):
            return "~" + path_str[len(home_str):]
    except OSError:
        pass
    return path_str


def _probe_tool_version(launch_exe: str, name: str, env: dict[str, str]) -> str | None:
    """Run a trusted host-only version probe with session cleanup and safe cwd='/'."""
    if name == "go":
        cmd = [launch_exe, "version"]
    elif name == "java":
        cmd = [launch_exe, "-version"]
    else:
        cmd = [launch_exe, "--version"]
    proc: subprocess.Popen[bytes] | None = None
    out_buf = bytearray()
    err_buf = bytearray()
    lock = threading.Lock()
    cleaned = [False]
    try:
        proc = subprocess.Popen(
            cmd,
            cwd="/",
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            shell=False,
        )

        def _read_small(stream, dst):
            try:
                data = stream.read(1024)
                if data:
                    dst.extend(data)
            except OSError:
                pass
            finally:
                try:
                    stream.close()
                except OSError:
                    pass

        t1 = threading.Thread(target=_read_small, args=(proc.stdout, out_buf), daemon=True)
        t2 = threading.Thread(target=_read_small, args=(proc.stderr, err_buf), daemon=True)
        t1.start()
        t2.start()
        try:
            proc.wait(timeout=_TOOLCHAIN_PROBE_TIMEOUT)
        except subprocess.TimeoutExpired:
            _stop_proc_once(proc, lock, cleaned)
            return None
        finally:
            _stop_proc_once(proc, lock, cleaned)
            t1.join(timeout=0.5)
            t2.join(timeout=0.5)
        raw = bytes(out_buf) or bytes(err_buf)
        if not raw:
            return None
        text = _sanitize_text_fragment(raw.decode("utf-8", errors="replace"), None, None)
        for line in text.splitlines():
            cleaned_line = line.strip()
            if cleaned_line:
                return cleaned_line[:120]
    except OSError:
        return None
    return None


_NODE_BIN_PACKAGE_MAP: dict[str, tuple[str, ...]] = {
    "tsc": ("typescript",),
    "biome": ("@biomejs/biome", "biome"),
    "playwright": ("@playwright/test", "playwright", "playwright-core"),
}


def _read_static_local_tool_version(
    project_root: Path,
    name: str,
    source: str,
    *,
    resolved_exe: str | None = None,
) -> str | None:
    """Never execute project-local binaries; read version metadata statically only."""
    if source == "node_modules":
        candidates = tuple(dict.fromkeys((*_NODE_BIN_PACKAGE_MAP.get(name, ()), name)))
        for pkg in candidates:
            pkg_text = _read_project_small_text(project_root, f"node_modules/{pkg}/package.json", max_bytes=16384)
            if pkg_text:
                try:
                    ver = json.loads(pkg_text).get("version")
                    if isinstance(ver, str) and ver.strip():
                        return _clean_label(ver.strip(), 48)
                except (json.JSONDecodeError, AttributeError):
                    pass
        if resolved_exe:
            try:
                root_real = project_root.resolve(strict=True)
                nm_root = root_real / "node_modules"
                if nm_root.is_symlink() or not nm_root.is_dir():
                    return None
                res_path = Path(resolved_exe).resolve(strict=True)
                if res_path.is_relative_to(nm_root):
                    cur = res_path.parent
                    for _ in range(3):
                        if cur == nm_root or not cur.is_relative_to(nm_root):
                            break
                        rel = (cur / "package.json").relative_to(root_real).as_posix()
                        pkg_text = _read_project_small_text(root_real, rel, max_bytes=16384)
                        if pkg_text:
                            try:
                                ver = json.loads(pkg_text).get("version")
                                if isinstance(ver, str) and ver.strip():
                                    return _clean_label(ver.strip(), 48)
                            except (json.JSONDecodeError, AttributeError):
                                pass
                        cur = cur.parent
            except (OSError, ValueError):
                pass
        return None
    if source == "project_venv" and name in ("python", "python3"):
        cfg_text = _read_project_small_text(project_root, ".venv/pyvenv.cfg", max_bytes=4096)
        if cfg_text:
            for line in cfg_text.splitlines():
                if line.lower().startswith("version"):
                    _, _, rhs = line.partition("=")
                    if rhs.strip():
                        return _clean_label(rhs.strip(), 48)
    return None


_TOOLCHAIN_CANDIDATES = (
    "node", "npm", "pnpm", "yarn", "bun", "deno",
    "oxlint", "biome", "eslint", "prettier", "stylelint", "tsc", "tsx", "vitest", "jest", "mocha", "playwright",
    "python3", "uv", "pytest", "ruff", "mypy", "pyright", "bandit",
    "swift", "cargo", "rustc", "go", "cmake", "ctest", "make", "shellcheck", "git",
)

_NODE_LOCAL_BINS = frozenset({"oxlint", "biome", "eslint", "prettier", "tsc", "tsx", "vitest", "jest", "mocha", "playwright", "stylelint"})
_VENV_LOCAL_BINS = frozenset({"python", "python3", "pytest", "ruff", "mypy", "pyright", "bandit"})


def probe_host_toolchain(
    project_root: Path | None = None,
    *,
    state: Path | None = None,
    project_name: str | None = None,
    editable: bool | None = None,
    registered_tasks: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Read-only probe of host developer runtimes & optional project toolchain metadata.

    Security: NEVER executes binaries inside `project_root` (neither `node_modules/.bin/*`
    nor `.venv/bin/*`). Project-local binaries are detected statically only. Trusted host
    binaries from `discover_macos_dev_bin_dirs()` are probed concurrently with `cwd='/'`
    and a bounded wall-clock budget.
    """
    from concurrent.futures import ThreadPoolExecutor, as_completed

    env = _task_search_env()
    home = macos_real_home()
    discovered_dirs = discover_macos_dev_bin_dirs(home)
    redacted_dirs = [_redact_home_path(d, project_root) for d in discovered_dirs]
    probe_env = dict(env)
    probe_env.update({"CI": "1", "NO_COLOR": "1", "TERM": "dumb", "GIT_TERMINAL_PROMPT": "0"})

    resolved_items: list[dict[str, Any]] = []
    host_to_probe: list[tuple[int, str, str]] = []
    for name in _TOOLCHAIN_CANDIDATES:
        source = "system"
        resolved_pair: tuple[str, str] | None = None
        is_project_local = False
        if project_root is not None:
            if name in _NODE_LOCAL_BINS:
                local_rel = f"node_modules/.bin/{name}"
                local_pair = _resolve_task_executable(local_rel, project_root, env)
                if local_pair is not None:
                    resolved_pair = local_pair
                    source = "node_modules"
                    is_project_local = True
            elif name in _VENV_LOCAL_BINS:
                local_rel = f".venv/bin/{name}"
                local_pair = _resolve_task_executable(local_rel, project_root, env)
                if local_pair is not None:
                    resolved_pair = local_pair
                    source = "project_venv"
                    is_project_local = True
        if resolved_pair is None:
            # Resolve host tools from home/trusted dirs only (never project_root).
            resolved_pair = _resolve_task_executable(name, home, env)
            if resolved_pair is not None:
                launch_path = resolved_pair[1]
                if any(tag in launch_path for tag in ("/.nvm/", "/fnm/", "/.volta/", "/mise/", "/.asdf/", "/.bun/", "/.deno/")):
                    source = "version_manager"
        if resolved_pair is None:
            continue
        _, launch_exe = resolved_pair
        display_path = _redact_home_path(launch_exe, project_root)
        idx = len(resolved_items)
        entry: dict[str, Any] = {
            "name": name,
            "available": True,
            "version": (
                _read_static_local_tool_version(project_root, name, source, resolved_exe=resolved_pair[0])
                if (is_project_local and project_root is not None)
                else None
            ),
            "path": display_path,
            "source": source,
        }
        resolved_items.append(entry)
        if not is_project_local:
            host_to_probe.append((idx, launch_exe, name))

    if host_to_probe:
        deadline = time.monotonic() + _TOOLCHAIN_WALL_BUDGET
        with ThreadPoolExecutor(max_workers=6) as pool:
            futs = {
                pool.submit(_probe_tool_version, launch_exe, name, probe_env): idx
                for idx, launch_exe, name in host_to_probe
            }
            remaining = max(0.2, deadline - time.monotonic())
            try:
                for fut in as_completed(futs, timeout=remaining):
                    idx = futs[fut]
                    try:
                        resolved_items[idx]["version"] = fut.result()
                    except Exception:
                        resolved_items[idx]["version"] = None
            except TimeoutError:
                pass

    runtimes = resolved_items

    result: dict[str, Any] = {
        "status": "ok",
        "project": project_name,
        "editable": editable,
        "discovered_bin_dirs": redacted_dirs,
        "runtimes": runtimes,
    }

    if project_root is not None:
        detected_stacks: list[str] = []
        if _read_project_small_text(project_root, "package.json") is not None:
            detected_stacks.append("Node/JS/TS")
        if any(_regular_file(project_root / m) for m in ("pyproject.toml", "pytest.ini", "requirements.txt", "setup.py", "setup.cfg")):
            detected_stacks.append("Python")
        if _regular_file(project_root / "Package.swift"):
            detected_stacks.append("Swift")
        if _regular_file(project_root / "Cargo.toml"):
            detected_stacks.append("Rust")
        if _regular_file(project_root / "go.mod"):
            detected_stacks.append("Go")
        if _regular_file(project_root / "CMakeLists.txt"):
            detected_stacks.append("CMake")

        lockfiles = [
            lf for lf in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb", "uv.lock", "poetry.lock", "Cargo.lock")
            if _regular_file(project_root / lf)
        ]
        pm_detected = _detect_package_manager(project_root, env)
        pkg_scripts: dict[str, dict[str, Any]] = {}
        pkg_text = _read_project_small_text(project_root, "package.json")
        if pkg_text is not None:
            try:
                pkg = json.loads(pkg_text)
            except json.JSONDecodeError:
                pkg = {}
            scripts = pkg.get("scripts") if isinstance(pkg, dict) and isinstance(pkg.get("scripts"), dict) else {}
            for sname, sbody in list(scripts.items())[:32]:
                if isinstance(sname, str) and isinstance(sbody, str):
                    safe_key = _clean_label(sname, 80)
                    if not safe_key:
                        continue
                    cleaned_body = _sanitize_text_fragment(sbody, project_root, state)[:200]
                    pkg_scripts[safe_key] = {
                        "command": cleaned_body,
                        "uses_node_test": bool(_NODE_TEST_BODY_RE.search(sbody)),
                    }
        result["detected_stacks"] = detected_stacks
        result["package_manager"] = {"detected": pm_detected, "lockfiles": lockfiles}
        result["package_scripts"] = pkg_scripts
        result["registered_tasks"] = registered_tasks or []
    return result


def inspect_toolchain_view(projects, state: Path, project: str | None = None) -> dict[str, Any]:
    target = project if project is not None else projects._install_mode.get("default_project")
    if target is None or target not in projects._install_mode.get("personal_projects", {}):
        if project is not None:
            return {"status": "rejected", "reason": "project_not_registered", "hint": "Call workspace_status to see registered projects."}
        return probe_host_toolchain(None, state=state)
    try:
        mode, reg = projects.personal_edit_registration(target)
    except PermissionError:
        return {"status": "rejected", "reason": "registration_unavailable"}
    project_root = Path(reg["root"])
    tasks_map = load_project_tasks(state, mode["installation"], target, reg["generation"])
    reg_tasks = [
        {
            "id": tid,
            "tier": entry["tier"],
            "enabled": entry["enabled"],
            "target_path_mode": entry["target_path_mode"],
            "command_summary": _redact_command_summary(entry["argv"], project_root, state),
        }
        for tid, entry in sorted(tasks_map.items())
    ]
    return probe_host_toolchain(
        project_root,
        state=state,
        project_name=target,
        editable=bool(reg.get("editable")),
        registered_tasks=reg_tasks,
    )


def _redact_command_summary(argv: list[str], project_root: Path, state: Path) -> str:
    raw = shlex.join(argv)
    known = (str(project_root.resolve()), str(project_root), str(macos_real_home()), str(state.resolve()))
    return redact_secrets(redact_known_paths(raw, known_paths=known), max_chars=512)


def _stop_proc_once(proc: subprocess.Popen[bytes], lock: threading.Lock, cleaned: list[bool]) -> None:
    with lock:
        if cleaned[0]:
            return
        cleaned[0] = True
    try:
        stop_session(proc)
    except Exception:
        pass


def shutdown_active_tasks() -> None:
    """Terminate all active personal task subprocess sessions (called on MCP shutdown)."""
    with _ACTIVE_PROCS_LOCK:
        items = list(_ACTIVE_PROCS.values())
    for proc, lock, cleaned in items:
        _stop_proc_once(proc, lock, cleaned)


def list_project_tasks_view(projects, state: Path, project: str | None = None) -> dict[str, Any]:
    try:
        target = project if project is not None else projects._install_mode.get("default_project")
        if target is None or target not in projects._install_mode.get("personal_projects", {}):
            return {"status": "rejected", "reason": "project_not_registered", "hint": "Call workspace_status to see registered projects."}
        mode, reg = projects.personal_edit_registration(target)
    except PermissionError:
        return {"status": "rejected", "reason": "registration_unavailable"}
    tasks_map = load_project_tasks(state, mode["installation"], target, reg["generation"])
    project_root = Path(reg["root"])
    items = []
    for tid in sorted(tasks_map):
        entry = tasks_map[tid]
        decision = analyze_task_registration(
            entry["argv"],
            project_root,
            requested_tier=entry["tier"],
            editable=bool(reg.get("editable")),
            cwd_rel=entry["cwd_rel"],
        )
        ready = bool(
            entry["enabled"]
            and decision.allowed
            and decision.resolved_executable == entry["resolved_executable"]
        )
        items.append({
            "id": tid,
            "tier": entry["tier"],
            "title": entry["title"],
            "description": entry["description"],
            "command_summary": _redact_command_summary(entry["argv"], project_root, state),
            "target_path_mode": entry["target_path_mode"],
            "timeout_seconds": entry["timeout_seconds"],
            "enabled": entry["enabled"],
            "ready": ready,
            "tool": "run_project_check" if entry["tier"] == "check" else "run_project_task",
        })
    return {
        "status": "ok",
        "project": target,
        "editable": bool(reg.get("editable")),
        "tasks": items,
        "how_to_add_hint": (
            f"Run locally: bridge task scan {target} --apply  "
            f"OR: bridge task add {target} <task_id> -- <command...>"
        ),
    }


def _apply_target_path(
    argv: list[str],
    target_path: str,
    position: str,
    *,
    exe_base: str | None = None,
) -> list[str]:
    out = list(argv)
    if position == "replace_last_dot":
        for i in range(len(out) - 1, 0, -1):
            if out[i] == ".":
                out[i] = target_path
                return out
    base = exe_base if exe_base is not None else (_exe_basename(out[0]) if out else "")
    if base in ("npm", "pnpm") and "--" not in out:
        out.append("--")
    out.append(target_path)
    return out


def run_personal_task(
    projects,
    state: Path,
    project: str,
    task_id: str,
    target_path: str | None,
    *,
    expected_tier: Literal["check", "task"],
    tail_lines: int | None = None,
) -> dict[str, Any]:
    if not _TASK_ID_RE.fullmatch(task_id):
        return {"status": "rejected", "reason": "invalid_task_id"}
    try:
        from . import local_rc
        local_rc.check_install()
        mode = local_rc.install_mode()
        if not local_rc.enabled(mode):
            return {"status": "rejected", "reason": "connector_disabled"}
        mode, reg = projects.personal_edit_registration(project)
    except (PermissionError, ValueError, OSError):
        return {"status": "rejected", "reason": "registration_unavailable"}

    project_root = Path(reg["root"])
    try:
        if root_identity(project_root, allow_group_write=True) != reg["root_identity"]:
            return {"status": "rejected", "reason": "project_directory_changed"}
    except (OSError, ValueError):
        return {"status": "rejected", "reason": "project_directory_changed"}

    tasks_map = load_project_tasks(state, mode["installation"], project, reg["generation"])
    entry = tasks_map.get(task_id)
    if entry is None:
        return {
            "status": "rejected",
            "reason": "task_not_found",
            "hint": f"Task '{task_id}' is not registered for '{project}'. Call list_project_tasks first, or ask the user to register it via `bridge task add {project} {task_id} -- <cmd...>`.",
        }
    if not entry["enabled"]:
        return {"status": "rejected", "reason": "task_disabled", "hint": f"Task '{task_id}' is disabled locally."}
    if entry["tier"] != expected_tier:
        other = "run_project_check" if entry["tier"] == "check" else "run_project_task"
        return {
            "status": "rejected",
            "reason": "wrong_tool_tier",
            "hint": f"Task '{task_id}' is tier='{entry['tier']}'. Use {other} instead.",
        }
    if expected_tier == "task" and not reg.get("editable"):
        return {"status": "rejected", "reason": "project_read_only", "hint": "Read-only projects only allow check-tier commands."}

    decision = analyze_task_registration(
        entry["argv"],
        project_root,
        requested_tier=expected_tier,
        editable=bool(reg.get("editable")),
        cwd_rel=entry["cwd_rel"],
    )
    if not decision.allowed or decision.resolved_executable != entry["resolved_executable"]:
        return {
            "status": "rejected",
            "reason": "task_integrity_or_policy_failed",
            "hint": decision.zh_summary if not decision.allowed else "The executable binary changed since registration; re-register the task locally.",
        }

    try:
        cwd_path = _validate_rel_inside_project(project_root, entry["cwd_rel"], allow_dot=True, require_kind="dir")
    except ValueError as exc:
        return {"status": "rejected", "reason": "invalid_cwd", "hint": str(exc)}

    env = _task_search_env()
    resolved_pair = _resolve_task_executable(entry["argv"][0], cwd_path, env)
    if resolved_pair is None or resolved_pair[0] != entry["resolved_executable"]:
        return {"status": "rejected", "reason": "task_integrity_or_policy_failed", "hint": "Executable changed or disappeared."}
    resolved_exe, launch_exe = resolved_pair

    argv = list(entry["argv"])
    base = _exe_basename(argv[0])
    exec_argv = [launch_exe, *argv[1:]]

    cleaned_target: str | None = None
    if target_path is not None:
        mode_opt = entry["target_path_mode"]
        if mode_opt == "none":
            return {"status": "rejected", "reason": "target_not_supported", "hint": f"Task '{task_id}' does not accept target_path."}
        req_kind: Literal["file", "file_or_dir"] = "file" if mode_opt == "optional_file" else "file_or_dir"
        try:
            _validate_rel_inside_project(
                cwd_path, target_path, allow_dot=False, require_kind=req_kind,
                base_rel_prefix=entry["cwd_rel"],
            )
        except ValueError as exc:
            return {"status": "rejected", "reason": "invalid_target_path", "hint": str(exc)}
        cleaned_target = target_path
        if base == "node" and "--test" in argv[1:] and not _is_test_named_path(cleaned_target):
            return {
                "status": "rejected",
                "reason": "invalid_target_path",
                "hint": "node --test target_path must be under test/tests or contain .test. / .spec. in its filename.",
            }
        exec_argv = _apply_target_path(exec_argv, cleaned_target, entry["target_path_position"], exe_base=base)

    # Hardened runtime flags for git & make (B2, H2).
    if base == "git":
        exec_argv = [
            launch_exe, "--no-optional-locks",
            "-c", "core.fsmonitor=false",
            "-c", "core.pager=cat",
            "-c", "diff.external=",
            "-c", "color.ui=never",
            "-c", f"core.excludesFile={os.devnull}",
            *exec_argv[1:],
        ]
    elif base == "make":
        fname, _ = _find_makefile(cwd_path)
        if fname is None:
            return {"status": "rejected", "reason": "makefile_missing"}
        exec_argv = [launch_exe, "-f", fname, *exec_argv[1:]]

    env.update({
        "CI": "1",
        "NO_COLOR": "1",
        "TERM": "dumb",
        "PYTHONUNBUFFERED": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
        "UV_NO_SYNC": "1",
        "UV_OFFLINE": "1",
    })
    norm_exe = argv[0].replace("\\", "/").removeprefix("./")
    if norm_exe.startswith(".venv/bin/"):
        venv_root = cwd_path / ".venv"
        env["VIRTUAL_ENV"] = str(venv_root)
        env["PATH"] = f"{venv_root / 'bin'}{os.pathsep}{env.get('PATH', '')}"

    run_lock = _project_lock(f"{mode['installation']}:{project}:{reg['generation']}")
    if not run_lock.acquire(blocking=False):
        return {"status": "busy", "reason": "task_already_running", "hint": "Another preset task is already running in this project."}

    stdout_buf = _HeadTailBuffer(MAX_STDOUT_BYTES)
    stderr_buf = _HeadTailBuffer(MAX_STDERR_BYTES)
    start = time.monotonic()
    status = "error"
    exit_code: int | None = None
    proc: subprocess.Popen[bytes] | None = None
    cleanup_lock = threading.Lock()
    cleaned_flag = [False]

    try:
        with ExitStack() as stack:
            # Coordinate cross-process and edit-vs-task exclusivity on editable projects (H6).
            if reg.get("editable"):
                try:
                    stack.enter_context(project_mutex(state, reg))
                except VerifiedProjectBusy:
                    return {
                        "status": "busy",
                        "reason": "project_busy",
                        "hint": "An edit or another task is currently running on this project.",
                    }
                except ValueError:
                    return {"status": "rejected", "reason": "registration_unavailable"}

            proc = subprocess.Popen(
                exec_argv,
                cwd=cwd_path,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
                shell=False,
            )
            with _ACTIVE_PROCS_LOCK:
                _ACTIVE_PROCS[proc.pid] = (proc, cleanup_lock, cleaned_flag)

            t_out = threading.Thread(target=_drain_pipe_ht, args=(proc.stdout, stdout_buf), daemon=True)
            t_err = threading.Thread(target=_drain_pipe_ht, args=(proc.stderr, stderr_buf), daemon=True)
            t_out.start()
            t_err.start()

            try:
                exit_code = proc.wait(timeout=entry["timeout_seconds"])
                status = "succeeded" if exit_code == 0 else "failed"
            except subprocess.TimeoutExpired:
                status = "timed_out"
                exit_code = None
            finally:
                with _ACTIVE_PROCS_LOCK:
                    _ACTIVE_PROCS.pop(proc.pid, None)
                _stop_proc_once(proc, cleanup_lock, cleaned_flag)
                t_out.join(timeout=2.0)
                t_err.join(timeout=2.0)
    except OSError as exc:
        status = "error"
        stderr_buf.append(str(exc).encode("utf-8", errors="replace")[:512])
    finally:
        if proc is not None:
            with _ACTIVE_PROCS_LOCK:
                _ACTIVE_PROCS.pop(proc.pid, None)
        run_lock.release()

    out_head, out_tail, out_omitted, out_trunc = stdout_buf.finish()
    err_head, err_tail, err_omitted, err_trunc = stderr_buf.finish()

    duration_ms = int((time.monotonic() - start) * 1000)
    summary_argv = _apply_target_path(argv, cleaned_target, entry["target_path_position"], exe_base=base) if cleaned_target else argv
    cmd_summary = _redact_command_summary(summary_argv, project_root, state)

    out_text, out_trunc_final = _sanitize_head_tail(
        out_head, out_tail, out_omitted, project_root, state,
        max_chars=MAX_STDOUT_BYTES, was_truncated=out_trunc, tail_lines=tail_lines,
    )
    err_text, err_trunc_final = _sanitize_head_tail(
        err_head, err_tail, err_omitted, project_root, state,
        max_chars=MAX_STDERR_BYTES, was_truncated=err_trunc, tail_lines=tail_lines,
    )

    payload: dict[str, Any] = {
        "status": status,
        "project": project,
        "task": task_id,
        "tier": expected_tier,
        "command_summary": cmd_summary,
        "target_path": cleaned_target,
        "exit_code": exit_code,
        "duration_ms": duration_ms,
        "stdout": out_text,
        "stderr": err_text,
        "stdout_truncated": out_trunc_final,
        "stderr_truncated": err_trunc_final,
        "truncation_policy": "head_40_tail_60",
    }
    if tail_lines is not None:
        payload["tail_lines_applied"] = tail_lines
    return payload


# --- MCP Tool Registration (Fixed Schema, Live-Reloaded from disk) ---

def register_personal_task_tools(mcp, projects, state: Path) -> None:
    reading = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False)
    mutating = ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=False)

    @mcp.tool(annotations=reading)
    async def inspect_toolchain(project: PProjectOpt = None) -> dict[str, Any]:
        """Read-only probe of host developer runtimes (node, npm, pnpm, bun, python3, uv, swift, oxlint, etc. including nvm/fnm/volta/mise), discovered bin dirs, project stacks, lockfiles, package.json scripts, and registered task summaries. Never executes project code."""
        return await asyncio.to_thread(inspect_toolchain_view, projects, state, project)

    @mcp.tool(annotations=reading)
    def list_project_tasks(project: PProjectOpt = None) -> dict[str, Any]:
        """List owner-allowlisted preset commands registered for a project (live-reloaded; no restart needed). Shows each task's id, tier ('check' or 'task'), tool name to call, description, and whether it accepts target_path."""
        return list_project_tasks_view(projects, state, project)

    @mcp.tool(annotations=reading)
    async def run_project_check(
        project: PProject,
        task: PTaskId,
        target_path: PTargetPath = None,
        tail_lines: PTailLines = None,
    ) -> dict[str, Any]:
        """Run one owner-allowlisted read-only verification command (tier='check': tests, lint, typecheck, git status/diff). Never modifies project files. Optional target_path must be a safe project-relative path (only when target_path_mode != 'none'). Optional tail_lines returns only the last N lines. Truncated outputs preserve first 40% + last 60%."""
        return await asyncio.to_thread(
            run_personal_task, projects, state, project, task, target_path,
            expected_tier="check", tail_lines=tail_lines,
        )

    @mcp.tool(annotations=mutating)
    async def run_project_task(
        project: PProject,
        task: PTaskId,
        target_path: PTargetPath = None,
        tail_lines: PTailLines = None,
    ) -> dict[str, Any]:
        """Run one owner-allowlisted local build/format/script command (tier='task'). No arbitrary shell or network installs. Optional target_path must be a safe project-relative path (only when target_path_mode != 'none'). Optional tail_lines returns only the last N lines. Truncated outputs preserve first 40% + last 60%."""
        return await asyncio.to_thread(
            run_personal_task, projects, state, project, task, target_path,
            expected_tier="task", tail_lines=tail_lines,
        )

    for name, model in (
        ("inspect_toolchain", PToolchain),
        ("list_project_tasks", PListTasks),
        ("run_project_check", PRunTask),
        ("run_project_task", PRunTask),
    ):
        _strict_personal_arguments(mcp, name, model)
