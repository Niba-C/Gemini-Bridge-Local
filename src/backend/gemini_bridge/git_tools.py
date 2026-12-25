import asyncio
import os
import subprocess
from pathlib import Path
from typing import Annotated, Literal

from mcp.types import ToolAnnotations
from pydantic import Field

from .files import build_path_guard
from .project_registry import require_git
from .sensitive_files import filter_git_diff, filter_git_grep, is_sensitive_relpath


MAX_GIT_OUTPUT_CHARS = 32000

_READ_SUBCOMMANDS = {
    "status": ["status"],
    "log": ["log"],
    "diff": ["diff"],
    "show": ["show"],
    "rev-parse": ["rev-parse"],
    "ls-files": ["ls-files"],
    "grep": ["grep"],
    "blame": ["blame"],
    "branches": ["branch", "-a", "-vv"],
    "remotes": ["remote", "-v"],
    "tags": ["tag", "--list"],
    "stash_list": ["stash", "list"],
}

_EXEC_SUBCOMMANDS = {
    "add",
    "branch",
    "checkout",
    "cherry-pick",
    "clone",
    "commit",
    "fetch",
    "init",
    "merge",
    "pull",
    "push",
    "rebase",
    "reset",
    "restore",
    "rm",
    "stash",
    "switch",
    "tag",
}

_BLOCKED_FLAG_PREFIXES = (
    "-c",
    "--config",
    "--config-env",
    "--exec-path",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--super-prefix",
    "--template",
    "--upload-pack",
    "--receive-pack",
    "--exec",
    "--ext-diff",
    "--textconv",
    "--gui",
    "--no-index",
    "--no-prefix",
    "--src-prefix",
    "--dst-prefix",
    "--line-prefix",
    "--output",
    "-O",
    "--contents",
    "--pathspec-from-file",
    "-C",
    "--color",
    "--color-words",
    "--color-moved",
    "--cc",
    "--combined-all-paths",
)

_GREP_BLOCKED_LONG_FLAGS = (
    "--no-filename",
    "--heading",
    "--null",
    "--after-context",
    "--before-context",
    "--context",
    "--function-context",
    "--show-function",
)
_GREP_BLOCKED_SHORT_CHARS = frozenset({"h", "z", "A", "B", "C", "W", "p"})


def _build_git_env() -> dict[str, str]:
    env = os.environ.copy()
    extra_bins = [str(Path.home() / "bin"), str(Path.home() / ".local/bin")]
    path_parts = [p for p in env.get("PATH", "").split(os.pathsep) if p]
    for b in reversed(extra_bins):
        if b not in path_parts:
            path_parts.insert(0, b)
    env["PATH"] = os.pathsep.join(path_parts)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env.setdefault("LC_ALL", "C.UTF-8")
    return env


def _strip_pathspec_magic(arg: str) -> str:
    if not arg.startswith(":("):
        return arg
    close_idx = arg.find(")")
    if close_idx == -1:
        raise ValueError(f"Malformed or unclosed git pathspec: {arg}")
    return arg[close_idx + 1:]


def _check_sensitive_git_arg(arg: str) -> None:
    stripped = _strip_pathspec_magic(arg)
    candidates = [stripped]
    if ":" in stripped:
        _, first_after = stripped.split(":", 1)
        _, last_after = stripped.rsplit(":", 1)
        candidates.extend([first_after, last_after])
    for cand in candidates:
        if not cand:
            continue
        if ".." in Path(cand.replace("\\", "/")).parts:
            raise PermissionError(f"Parent traversal ('..') is not allowed in git path: {arg}")
        bad, reason = is_sensitive_relpath(cand)
        if bad:
            raise PermissionError(reason)


def _validate_args(args: list[str], blocked: tuple[Path, ...], *, check_sensitive: bool = False) -> None:
    after_double_dash = False
    for arg in args:
        if arg == "--":
            after_double_dash = True
            continue
        if not after_double_dash and any(
            arg == p or arg.startswith(p + "=") or (len(p) == 2 and arg.startswith(p))
            for p in _BLOCKED_FLAG_PREFIXES
        ):
            raise ValueError(f"Disallowed git flag for security reasons: {arg}")
        low = arg.lower()
        if "file://" in low:
            raise ValueError("file:// remotes are not allowed.")
        for b in blocked:
            if str(b) in arg:
                raise PermissionError(f"Argument references a protected path: {arg}")
        if check_sensitive and (after_double_dash or not arg.startswith("-")):
            _check_sensitive_git_arg(arg)


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n...(truncated {len(text) - limit} chars)..."


def _run_git_sync(
    git_bin: str,
    repo_dir: Path,
    cmd_args: list[str],
    timeout_seconds: float,
    output_limit: int,
    *,
    disable_color: bool = False,
) -> dict:
    prefix = ["-c", "color.ui=never"] if disable_color else []
    command = [git_bin, "-C", str(repo_dir), *prefix, *cmd_args]
    try:
        extra = {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)} if os.name == "nt" else {}
        proc = subprocess.run(
            command,
            cwd=str(repo_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            env=_build_git_env(),
            **extra,
        )
        return {
            "repo_path": str(repo_dir),
            "command": ["git", *cmd_args],
            "exit_code": proc.returncode,
            "timed_out": False,
            "stdout": _truncate(proc.stdout, output_limit),
            "stderr": _truncate(proc.stderr, output_limit),
        }
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return {
            "repo_path": str(repo_dir),
            "command": ["git", *cmd_args],
            "exit_code": None,
            "timed_out": True,
            "stdout": _truncate(out, output_limit),
            "stderr": _truncate(err, output_limit),
        }


def add_git_tools(mcp, root: Path, bridge_dir: Path, projects) -> None:
    """Register safe read-only and user-approved mutating Git tools."""
    _, blocked = build_path_guard(root, bridge_dir)
    read_only = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False)
    mutating = ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=True)

    @mcp.tool(annotations=read_only)
    async def git_read(
        repo_path: str,
        action: Literal[
            "status",
            "log",
            "diff",
            "show",
            "rev-parse",
            "ls-files",
            "grep",
            "blame",
            "branches",
            "remotes",
            "tags",
            "stash_list",
        ] = "status",
        args: list[str] = [],
        timeout_seconds: Annotated[float, Field(ge=1.0, le=60.0)] = 15.0,
        max_output_chars: Annotated[int, Field(ge=500, le=MAX_GIT_OUTPUT_CHARS)] = 16000,
    ) -> dict:
        """Run read-only Git inspection commands on a local repository (查看本机 Git 仓库状态、提交日志、diff、分支、blame 等: status, log, diff, show, branches, remotes, etc.). Relative repo_path starts in the default project checkout."""
        repo_dir = projects.file_path(repo_path)
        if not repo_dir.is_dir():
            raise FileNotFoundError(f"Repository directory does not exist: {repo_dir}")
        _validate_args(
            args,
            blocked,
            check_sensitive=(action in ("diff", "show", "grep", "blame", "log", "ls-files", "rev-parse")),
        )
        if action == "grep":
            skip_next = False
            for arg in args:
                if skip_next:
                    skip_next = False
                    continue
                if arg == "--":
                    break
                if arg in ("-e", "-f"):
                    skip_next = True
                    continue
                if arg in _GREP_BLOCKED_LONG_FLAGS or any(arg.startswith(p + "=") for p in _GREP_BLOCKED_LONG_FLAGS):
                    raise ValueError(f"Disallowed git grep flag for security reasons: {arg}")
                if arg.startswith("-") and not arg.startswith("--"):
                    short = arg[1:]
                    if short.isdigit() or any(c in _GREP_BLOCKED_SHORT_CHARS for c in short):
                        raise ValueError(f"Disallowed git grep flag for security reasons: {arg}")
        base_args = list(_READ_SUBCOMMANDS[action])
        # Keep branches/remotes/tags/stash_list strictly read-only by ignoring extra mutating flags unless simple refs/format
        if action in ("branches", "remotes", "tags", "stash_list") and args:
            raise ValueError(f"Action {action!r} does not accept extra args.")
        git_bin = require_git()
        result = await asyncio.to_thread(
            _run_git_sync,
            git_bin,
            repo_dir,
            [*base_args, *args],
            timeout_seconds,
            max_output_chars,
            disable_color=True,
        )
        if action in ("diff", "show", "log") and result.get("stdout"):
            filtered, redacted = filter_git_diff(
                result["stdout"],
                allow_non_diff_header=(action in ("show", "log")),
            )
            result["stdout"] = filtered
            if redacted:
                result["redacted_sensitive_files"] = redacted
        elif action == "grep" and result.get("stdout"):
            filtered, redacted = filter_git_grep(result["stdout"])
            result["stdout"] = filtered
            if redacted:
                result["redacted_sensitive_files"] = redacted
        return result

    @mcp.tool(annotations=mutating)
    async def git_exec(
        repo_path: str,
        subcommand: Literal[
            "add",
            "branch",
            "checkout",
            "cherry-pick",
            "clone",
            "commit",
            "fetch",
            "init",
            "merge",
            "pull",
            "push",
            "rebase",
            "reset",
            "restore",
            "rm",
            "stash",
            "switch",
            "tag",
        ],
        args: list[str] = [],
        timeout_seconds: Annotated[float, Field(ge=1.0, le=180.0)] = 60.0,
        max_output_chars: Annotated[int, Field(ge=500, le=MAX_GIT_OUTPUT_CHARS)] = 16000,
    ) -> dict:
        """Run a state-changing or network Git command on a local repository (对本机 Git 仓库执行提交、切换分支、拉取、推送等操作: fetch, pull, push, switch, checkout, commit, merge, etc.). Relative repo_path starts in the default project checkout. Never passes through a shell."""
        if subcommand not in _EXEC_SUBCOMMANDS:
            raise ValueError(f"Unsupported git subcommand: {subcommand}")
        repo_dir = projects.file_path(repo_path)
        if not repo_dir.is_dir():
            raise FileNotFoundError(f"Repository directory does not exist: {repo_dir}")
        _validate_args(args, blocked)
        git_bin = require_git()
        return await asyncio.to_thread(
            _run_git_sync, git_bin, repo_dir, [subcommand, *args], timeout_seconds, max_output_chars
        )
