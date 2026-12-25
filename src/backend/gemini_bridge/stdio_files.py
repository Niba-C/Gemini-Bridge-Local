"""Phase 3 stdio tools: Tier 1 read-only tools and independent file modification tools."""
from __future__ import annotations

import asyncio
import base64
import codecs
import hashlib
import json
import os
import platform
import re
import stat
import subprocess
import sys
from functools import wraps
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

from mcp.server.fastmcp import FastMCP, Image
from mcp.types import ToolAnnotations
from pydantic import Field

from . import local_git
from .audit import format_safe_error
from .files import MAX_IMAGE_BYTES, MAX_READ_BYTES, READ_SIZE, image_format, write_bytes_atomic
from .git_tools import (
    MAX_GIT_OUTPUT_CHARS,
    _GREP_BLOCKED_LONG_FLAGS,
    _GREP_BLOCKED_SHORT_CHARS,
    _READ_SUBCOMMANDS,
    _truncate,
    _validate_args,
)
from .local_runtime import macos_real_home, macos_stdio_env, resolve_executable
from .platform_files import (
    open_dir_nofollow,
    open_project_file_read,
    open_read,
    pin_parents,
    read_project_bytes_safe,
    verify_dir_fd_unchanged,
    write_project_bytes_atomic,
)
from .project_edit import Edit, MAX_FILE, _edit_checkout, lines_at, patch_at
from .project_registry import Projects, require_git
from .project_tree import search as tree_search
from .sensitive_files import filter_git_diff, filter_git_grep, is_protected_state_path, is_sensitive_relpath

_READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False)
_MUTATING = ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=False)

ALLOWED_INSPECT_TOOLS: tuple[str, ...] = (
    "python3",
    "python",
    "uv",
    "git",
    "node",
    "npm",
    "pnpm",
    "yarn",
    "swift",
    "swiftc",
    "cargo",
    "rustc",
    "go",
)


def _stdio_tool_env() -> dict[str, str]:
    if sys.platform == "darwin":
        return macos_stdio_env()
    env: dict[str, str] = {
        "HOME": str(Path.home().expanduser().resolve()),
        "PATH": os.environ.get("PATH", os.defpath),
    }
    for key in ("USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", "UV_CACHE_DIR", "UV_PYTHON_INSTALL_DIR"):
        value = os.environ.get(key)
        if value:
            env[key] = value
    return env


def _validate_rel_dir_input(rel_dir: str) -> Path:
    if not isinstance(rel_dir, str) or not rel_dir or "\0" in rel_dir:
        raise PermissionError("Directory path must be a non-empty project-relative string without NUL characters.")
    if rel_dir.startswith("~"):
        raise PermissionError("Home directory expansion is not allowed in project-relative paths.")
    rel = Path(rel_dir)
    if rel.is_absolute():
        raise PermissionError("Absolute paths are not allowed; use a project-relative path.")
    if ".." in rel.parts:
        raise PermissionError("Parent traversal ('..') is not allowed.")
    if any(part.casefold() == ".git" for part in rel.parts):
        raise PermissionError("Git metadata is not accessible via project file tools.")
    return rel


def _resolve_project_dir(
    projects: Projects,
    rel_dir: str,
    project: str | None = None,
    worktree: str | None = None,
) -> tuple[str, Path, Path, str]:
    name, _, checkout = projects.select(project, worktree)
    rel = _validate_rel_dir_input(rel_dir)
    if str(rel) in ("", "."):
        return name, checkout, checkout, "."
    target = projects.path(checkout, rel)
    if target != checkout / rel:
        raise PermissionError("Symlinks outside or inside the project path are not allowed.")
    if is_protected_state_path(target, extra_protected=projects.protected):
        raise PermissionError("Protected bridge state files cannot be accessed.")
    rel_posix = target.relative_to(checkout).as_posix()
    blocked, reason = is_sensitive_relpath(rel_posix)
    if blocked:
        raise PermissionError(reason)
    return name, checkout, target, rel_posix


def _list_project_files_sync(
    projects: Projects,
    path: str,
    project: str | None,
    worktree: str | None,
    offset: int,
    limit: int,
) -> dict[str, Any]:
    name, checkout, target, rel_posix = _resolve_project_dir(projects, path, project, worktree)
    rel_for_open = "." if rel_posix == "." else rel_posix
    if os.name != "nt":
        dir_fd = open_dir_nofollow(checkout, rel_for_open)
        try:
            with os.scandir(dir_fd) as entries:
                raw_entries = sorted(entries, key=lambda item: item.name)
                listing: list[dict[str, Any]] = []
                visible: list[tuple[os.DirEntry[str], os.stat_result]] = []
                for entry in raw_entries:
                    entry_rel = entry.name if rel_posix == "." else f"{rel_posix}/{entry.name}"
                    if entry.name.casefold() == ".git" or is_sensitive_relpath(entry_rel)[0]:
                        continue
                    if is_protected_state_path(target / entry.name, extra_protected=projects.protected):
                        continue
                    info = entry.stat(follow_symlinks=False)
                    visible.append((entry, info))
            verify_dir_fd_unchanged(checkout, rel_for_open, dir_fd)
        finally:
            os.close(dir_fd)
        page = visible[offset : offset + limit + 1]
        for entry, info in page[:limit]:
            kind = (
                "symlink"
                if stat.S_ISLNK(info.st_mode)
                else "directory"
                if stat.S_ISDIR(info.st_mode)
                else "file"
                if stat.S_ISREG(info.st_mode)
                else "special"
            )
            listing.append({"name": entry.name, "type": kind, "bytes": info.st_size})
        return {
            "project": name,
            "checkout": str(checkout),
            "path": rel_posix,
            "entries": listing,
            "next_offset": offset + limit if len(page) > limit else None,
        }

    with pin_parents(target, include_leaf=True):
        with os.scandir(target) as entries:
            visible_win: list[tuple[os.DirEntry[str], os.stat_result]] = []
            for entry in sorted(entries, key=lambda item: item.name):
                entry_rel = entry.name if rel_posix == "." else f"{rel_posix}/{entry.name}"
                if entry.name.casefold() == ".git" or is_sensitive_relpath(entry_rel)[0]:
                    continue
                if is_protected_state_path(target / entry.name, extra_protected=projects.protected):
                    continue
                info = entry.stat(follow_symlinks=False)
                visible_win.append((entry, info))
        page_win = visible_win[offset : offset + limit + 1]
    listing_win = []
    for entry, info in page_win[:limit]:
        is_reparse = bool(getattr(info, "st_file_attributes", 0) & 0x400)
        kind = (
            "symlink"
            if stat.S_ISLNK(info.st_mode) or is_reparse
            else "directory"
            if stat.S_ISDIR(info.st_mode)
            else "file"
            if stat.S_ISREG(info.st_mode)
            else "special"
        )
        listing_win.append({"name": entry.name, "type": kind, "bytes": info.st_size})
    return {
        "project": name,
        "checkout": str(checkout),
        "path": rel_posix,
        "entries": listing_win,
        "next_offset": offset + limit if len(page_win) > limit else None,
    }


def _read_project_file_sync(
    projects: Projects,
    path: str,
    project: str | None,
    worktree: str | None,
    start_line: int | None,
    max_lines: int,
    offset: int,
    max_bytes: int,
    encoding: Literal["utf8", "base64"],
) -> dict[str, Any]:
    name, _, checkout, target, rel_posix = projects.resolve_project_relative(path, project, worktree)
    if start_line is not None:
        if encoding != "utf8":
            raise ValueError("start_line mode only supports utf8 encoding.")
        token = _edit_checkout.set(checkout)
        try:
            page = lines_at(target, start_line, max_lines, checkout=checkout)
        finally:
            _edit_checkout.reset(token)
        return {
            "project": name,
            "checkout": str(checkout),
            "path": rel_posix,
            "encoding": "utf8",
            **{k: v for k, v in page.items() if k != "path"},
        }

    if os.name != "nt":
        rel_parent = Path(rel_posix).parent
        rel_parent_arg = "." if str(rel_parent) in ("", ".") else rel_parent
        with open_project_file_read(checkout, rel_posix) as (stream, parent_fd, _st):
            stream.seek(offset)
            data = stream.read(max_bytes + 1)
            verify_dir_fd_unchanged(checkout, rel_parent_arg, parent_fd)
    else:
        with pin_parents(target), os.fdopen(open_read(target), "rb") as stream:
            st = os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("Only regular files are supported.")
            stream.seek(offset)
            data = stream.read(max_bytes + 1)

    more = len(data) > max_bytes
    data = data[:max_bytes]
    if encoding == "base64":
        rendered = base64.b64encode(data).decode("ascii")
    else:
        decoder = codecs.getincrementaldecoder("utf-8")()
        rendered = decoder.decode(data, final=not more)
        data = data[: len(data) - len(decoder.getstate()[0])]
        if more and not data:
            raise ValueError("Increase max_bytes or use base64 for this byte range.")
    result: dict[str, Any] = {
        "project": name,
        "checkout": str(checkout),
        "path": rel_posix,
        "encoding": encoding,
        "content": rendered,
        "bytes": len(data),
        "next_offset": offset + len(data) if more else None,
    }
    if encoding == "utf8" and offset == 0 and not more:
        result["sha256"] = hashlib.sha256(data).hexdigest()
    return result


def _read_project_image_sync(
    projects: Projects,
    path: str,
    project: str | None,
    worktree: str | None,
    max_bytes: int,
) -> list[Any]:
    name, _, checkout, target, rel_posix = projects.resolve_project_relative(path, project, worktree)
    if os.name != "nt":
        data, st = read_project_bytes_safe(checkout, rel_posix, max_bytes=max_bytes)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("Only regular images may be read.")
    else:
        with pin_parents(target), os.fdopen(open_read(target), "rb") as stream:
            st = os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("Only regular images may be read.")
            if st.st_size > max_bytes:
                raise ValueError("Image exceeds the byte limit.")
            data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError("Image exceeds the byte limit.")
    fmt = image_format(data)
    meta = {
        "project": name,
        "checkout": str(checkout),
        "path": rel_posix,
        "format": fmt,
        "mime_type": f"image/{fmt}",
        "bytes": len(data),
    }
    return [json.dumps(meta), Image(data=data, format=fmt)]


_GIT_TRANSPORT_REMOTE_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9+.-]*)::(.+)$")
_GIT_SCP_REMOTE_RE = re.compile(r"^(?:[^@/\s]+@)?([^:/\[\]\s]+):([^@\s].*)$")
_GIT_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:[/\\]")
_ALLOWED_REMOTE_SCHEMES = frozenset({"https", "http", "ssh"})
_GIT_BLOCKED_OVERRIDE_FLAGS = ("--fsmonitor", "--no-no-ext-diff", "--no-no-textconv")
_GIT_REMOTES_CONFIG_ARGS = ("config", "--null", "--get-regexp", r"^remote\..*\.(url|pushurl)$")


def _redacted_remote(scheme: str | None = None) -> tuple[dict[str, Any], str]:
    clean = f"{scheme}::[REDACTED]" if scheme else "[REDACTED]"
    return {"scheme": scheme, "host": None, "port": None, "path": "[REDACTED]"}, clean


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in value)


def _sanitize_remote_url(raw_url: str) -> tuple[dict[str, Any], str]:
    if _has_control_chars(raw_url):
        return _redacted_remote()
    url = raw_url.strip()
    if not url:
        return _redacted_remote()

    transport_match = _GIT_TRANSPORT_REMOTE_RE.match(url)
    if transport_match:
        transport = transport_match.group(1).lower()
        return _redacted_remote(transport)

    if "://" in url:
        if any(c.isspace() for c in url):
            return _redacted_remote()
        try:
            split = urlsplit(url)
            port = split.port
        except ValueError:
            return _redacted_remote()
        scheme = split.scheme.lower()
        host = split.hostname
        if scheme not in _ALLOWED_REMOTE_SCHEMES or not host:
            return _redacted_remote()
        path = split.path
        netloc = f"[{host}]" if ":" in host else host
        if port is not None:
            netloc = f"{netloc}:{port}"
        clean_url = f"{scheme}://{netloc}{path}"
        return {"scheme": scheme, "host": host, "port": port, "path": path}, clean_url

    scp_match = _GIT_SCP_REMOTE_RE.match(url)
    if scp_match and not _GIT_WINDOWS_DRIVE_RE.match(url):
        if any(c.isspace() for c in url):
            return _redacted_remote()
        host = scp_match.group(1)
        raw_path = scp_match.group(2)
        if raw_path.startswith(":") or "://" in raw_path or "@" in raw_path:
            return _redacted_remote()
        path = raw_path.split("?", 1)[0].split("#", 1)[0]
        return {"scheme": "ssh", "host": host, "port": None, "path": path}, f"{host}:{path}"

    is_local = url.startswith(("/", "./", "../", "~/")) or bool(_GIT_WINDOWS_DRIVE_RE.match(url))
    if is_local and not any(ch in url for ch in ("@", "?", "#")) and "::" not in url and "://" not in url:
        return {"scheme": "local", "host": None, "port": None, "path": url}, url

    return _redacted_remote()


def _parse_git_config_remotes(stdout: str, *, local_only: bool = False) -> tuple[list[dict[str, Any]], str]:
    if not stdout:
        return [], ""
    records = stdout.split("\0")
    trailing_incomplete = records.pop()
    grouped: dict[str, dict[str, list[str]]] = {}
    malformed_entries: list[dict[str, Any]] = []
    malformed_lines: list[str] = []

    for record in records:
        if not record:
            continue
        if "\n" not in record:
            malformed_entries.append(
                {"name": None, "direction": None, "scheme": None, "host": None, "port": None, "path": "[REDACTED]"}
            )
            malformed_lines.append("[REDACTED]")
            continue
        key, raw_value = record.split("\n", 1)
        if not key.startswith("remote."):
            continue
        if key.endswith(".url"):
            direction = "fetch"
            name = key[len("remote.") : -len(".url")]
        elif key.endswith(".pushurl"):
            direction = "push"
            name = key[len("remote.") : -len(".pushurl")]
        else:
            continue

        if (not name or _has_control_chars(name) or any(ch.isspace() for ch in name)
                or (local_only and not re.fullmatch(r"[a-zA-Z0-9._-]+", name))):
            malformed_entries.append(
                {
                    "name": "[REDACTED]",
                    "direction": direction,
                    "scheme": None,
                    "host": None,
                    "port": None,
                    "path": "[REDACTED]",
                }
            )
            malformed_lines.append(f"[REDACTED]\t[REDACTED] ({direction})")
            continue

        bucket = grouped.setdefault(name, {"fetch": [], "push": []})
        bucket[direction].append(raw_value)

    entries: list[dict[str, Any]] = []
    lines: list[str] = []
    for name, urls in grouped.items():
        fetch_urls = urls["fetch"]
        push_urls = urls["push"] if urls["push"] else fetch_urls
        for raw_url in fetch_urls:
            parsed, clean_url = _sanitize_remote_url(raw_url)
            if local_only and parsed["scheme"] == "local":
                parsed, clean_url = _redacted_remote("local")
            entries.append({"name": name, "direction": "fetch", **parsed})
            lines.append(f"{name}\t{clean_url} (fetch)")
        for raw_url in push_urls:
            parsed, clean_url = _sanitize_remote_url(raw_url)
            if local_only and parsed["scheme"] == "local":
                parsed, clean_url = _redacted_remote("local")
            entries.append({"name": name, "direction": "push", **parsed})
            lines.append(f"{name}\t{clean_url} (push)")

    entries.extend(malformed_entries)
    lines.extend(malformed_lines)
    if trailing_incomplete:
        entries.append(
            {"name": None, "direction": None, "scheme": None, "host": None, "port": None, "path": "[REDACTED]"}
        )
        lines.append("[REDACTED]")

    return entries, "\n".join(lines) + ("\n" if lines else "")


def _run_stdio_git_sync(
    git_bin: str,
    repo_dir: Path,
    cmd_args: list[str],
    timeout_seconds: float,
    output_limit: int,
) -> dict[str, Any]:
    env = _stdio_tool_env()
    env["GIT_OPTIONAL_LOCKS"] = "0"
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env.setdefault("LC_ALL", "C.UTF-8")
    command = [
        git_bin,
        "-C",
        str(repo_dir),
        "-c",
        "color.ui=never",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "diff.external=",
        "-c",
        "core.pager=cat",
        *cmd_args,
    ]
    try:
        proc = subprocess.run(
            command,
            cwd=str(repo_dir),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            env=env,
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


def _inspect_environment_sync(tools: list[str] | None) -> dict[str, Any]:
    requested = list(ALLOWED_INSPECT_TOOLS) if tools is None else tools
    for tool in requested:
        if tool not in ALLOWED_INSPECT_TOOLS:
            raise PermissionError(
                f"Tool {tool!r} is not in the inspect_environment allowlist: {list(ALLOWED_INSPECT_TOOLS)}"
            )
    env = _stdio_tool_env()
    tool_info: dict[str, dict[str, Any]] = {}
    for tool in requested:
        resolved = resolve_executable(tool, env=env)
        if resolved is None:
            tool_info[tool] = {"available": False, "path": None, "version": None}
            continue
        version: str | None = None
        try:
            proc = subprocess.run(
                [resolved, "--version"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=3.0,
                env=env,
            )
            output = (proc.stdout or proc.stderr or "").strip()
            if output:
                version = output.splitlines()[0][:200]
        except (OSError, subprocess.SubprocessError):
            version = None
        tool_info[tool] = {"available": True, "path": resolved, "version": version}

    home = str(macos_real_home()) if sys.platform == "darwin" else env["HOME"]
    return {
        "platform": sys.platform,
        "machine": platform.machine(),
        "python_version": platform.python_version(),
        "home": home,
        "path_entries": [p for p in env.get("PATH", "").split(os.pathsep) if p],
        "uv_cache_dir": env.get("UV_CACHE_DIR"),
        "uv_python_install_dir": env.get("UV_PYTHON_INSTALL_DIR"),
        "tools": tool_info,
    }


def _write_project_file_sync(
    projects: Projects,
    path: str,
    content: str,
    encoding: Literal["utf8", "base64"],
    overwrite: bool,
    project: str | None,
    worktree: str | None,
) -> dict[str, Any]:
    name, _, checkout, target, rel_posix = projects.resolve_project_relative(path, project, worktree)
    allow_edit = getattr(projects, "allow_edit", None)
    if allow_edit is not None:
        allow_edit(name, rel_posix, create=True)
    data = content.encode("utf-8") if encoding == "utf8" else base64.b64decode(content, validate=True)
    if len(data) > MAX_FILE:
        raise ValueError(f"File exceeds the {MAX_FILE // (1024 * 1024)} MiB write limit.")
    sha256 = hashlib.sha256(data).hexdigest()

    if os.name != "nt":
        try:
            existing_bytes, expected_st = read_project_bytes_safe(checkout, rel_posix, max_bytes=MAX_FILE)
            existed = True
            expected_sha: str | None = hashlib.sha256(existing_bytes).hexdigest()
        except FileNotFoundError:
            existed = False
            expected_st = None
            expected_sha = None
        if existed and not overwrite:
            raise FileExistsError("Set overwrite=true to replace this file.")
        written, _ = write_project_bytes_atomic(
            checkout,
            rel_posix,
            data,
            overwrite=overwrite,
            expected_sha256=expected_sha,
            expected_stat=expected_st,
        )
    else:
        existed = target.exists()
        written = write_bytes_atomic(target, data, overwrite=overwrite)

    return {
        "project": name,
        "checkout": str(checkout),
        "path": rel_posix,
        "bytes": written,
        "sha256": sha256,
        "overwritten": existed,
    }


def register_phase3_file_tools(mcp: FastMCP, projects: Projects, *, local_only: bool = False,
                               read_only_only: bool = False) -> None:
    """Register Tier 1 read-only tools and independent file modification tools for stdio mode."""

    def local_view(func):
        if not local_only:
            return func

        @wraps(func)
        async def wrapped(*args, **kwargs):
            try:
                result = await func(*args, **kwargs)
            except FileExistsError:
                raise FileExistsError("Use apply_project_patch with the current SHA-256.") from None
            except (OSError, subprocess.SubprocessError, RuntimeError):
                raise ValueError("Local operation unavailable. Check the project and permissions locally.") from None
            except ValueError as exc:
                if func.__name__ == "git_read":
                    raise ValueError("Invalid Local Git request. Check action, options and relative paths.") from None
                roots = tuple(spec["root"] for spec in projects.config["projects"].values())
                raise ValueError(format_safe_error(str(exc), known_paths=roots)) from None
            if "checkout" in result:
                result["checkout"] = "."
            return result
        return wrapped

    @mcp.tool(annotations=_READ_ONLY)
    @local_view
    async def list_project_files(
        path: str = ".",
        project: str | None = None,
        worktree: str | None = None,
        offset: Annotated[int, Field(ge=0)] = 0,
        limit: Annotated[int, Field(ge=1, le=200)] = 100,
    ) -> dict[str, Any]:
        """List files and folders inside a registered local project directory using project-relative paths."""
        return await asyncio.to_thread(_list_project_files_sync, projects, path, project, worktree, offset, limit)

    @mcp.tool(annotations=_READ_ONLY)
    @local_view
    async def search_project_files(
        query: Annotated[str, Field(min_length=1, max_length=512)],
        mode: Literal["name", "text"] = "name",
        under: str = ".",
        glob: str = "*",
        case_sensitive: bool = False,
        include_ignored: bool = False,
        offset: Annotated[int, Field(ge=0)] = 0,
        limit: Annotated[int, Field(ge=1, le=100)] = 40,
        project: str | None = None,
        worktree: str | None = None,
        regex: bool = False,
        group_by_file: bool = False,
    ) -> dict[str, Any]:
        """Search file names or UTF-8 text within a registered local project checkout (never follows symlinks or reads sensitive files)."""
        def _run() -> dict[str, Any]:
            _, checkout, _, rel_under = _resolve_project_dir(projects, under, project, worktree)
            if os.name != "nt":
                fd = open_dir_nofollow(checkout, "." if rel_under == "." else rel_under)
                os.close(fd)
            return tree_search(
                projects,
                project,
                worktree,
                mode,
                query,
                rel_under,
                glob,
                case_sensitive,
                include_ignored,
                offset,
                limit,
                regex,
                group_by_file,
            )

        return await asyncio.to_thread(_run)

    @mcp.tool(annotations=_READ_ONLY)
    @local_view
    async def read_project_file(
        path: str,
        project: str | None = None,
        worktree: str | None = None,
        start_line: Annotated[int | None, Field(ge=1)] = None,
        max_lines: Annotated[int, Field(ge=1, le=400)] = 200,
        offset: Annotated[int, Field(ge=0)] = 0,
        max_bytes: Annotated[int, Field(ge=1, le=MAX_READ_BYTES)] = READ_SIZE,
        encoding: Literal["utf8", "base64"] = "utf8",
    ) -> dict[str, Any]:
        """Read a local project file by byte range or line range (pass start_line for 1-based line paging and sha256)."""
        return await asyncio.to_thread(
            _read_project_file_sync,
            projects,
            path,
            project,
            worktree,
            start_line,
            max_lines,
            offset,
            max_bytes,
            encoding,
        )

    @mcp.tool(annotations=_READ_ONLY)
    async def read_project_image(
        path: str,
        project: str | None = None,
        worktree: str | None = None,
        max_bytes: Annotated[int, Field(ge=1, le=MAX_IMAGE_BYTES)] = MAX_IMAGE_BYTES,
    ) -> list:
        """View a PNG, JPEG, WebP, or GIF image inside a registered local project (max 5 MiB)."""
        return await asyncio.to_thread(_read_project_image_sync, projects, path, project, worktree, max_bytes)

    @mcp.tool(annotations=_READ_ONLY)
    @local_view
    async def git_read(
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
        project: str | None = None,
        worktree: str | None = None,
        repo_path: str = ".",
        timeout_seconds: Annotated[float, Field(ge=1.0, le=60.0)] = 15.0,
        max_output_chars: Annotated[int, Field(ge=500, le=MAX_GIT_OUTPUT_CHARS)] = 16000,
    ) -> dict[str, Any]:
        """Run read-only Git inspection commands on a registered local project checkout with sensitive-file redaction."""
        _, checkout, repo_dir, rel_repo = _resolve_project_dir(projects, repo_path, project, worktree)
        if os.name != "nt":
            fd = open_dir_nofollow(checkout, "." if rel_repo == "." else rel_repo)
            os.close(fd)
        _validate_args(
            args,
            projects.protected,
            check_sensitive=(action in ("diff", "show", "grep", "blame", "log", "ls-files", "rev-parse")),
        )
        for arg in args:
            if arg == "--":
                break
            if any(arg == p or arg.startswith(p + "=") for p in _GIT_BLOCKED_OVERRIDE_FLAGS):
                raise ValueError(f"Disallowed git flag for security reasons: {arg}")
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
        base_args = list(_GIT_REMOTES_CONFIG_ARGS) if action == "remotes" else list(_READ_SUBCOMMANDS[action])
        if action in ("branches", "remotes", "tags", "stash_list") and args:
            raise ValueError(f"Action {action!r} does not accept extra args.")
        safe_extra_args: list[str] = []
        if action in ("diff", "show", "log"):
            safe_extra_args = ["--no-ext-diff", "--no-textconv"]
        elif action == "blame":
            safe_extra_args = ["--no-textconv"]
        cmd = [*base_args, *safe_extra_args, *args]
        if local_only:
            result = await asyncio.to_thread(
                local_git.read, checkout, repo_dir, action, args, timeout_seconds, cmd, max_output_chars,
            )
        else:
            read_limit = max(max_output_chars, 262144) if action == "remotes" else max_output_chars
            result = await asyncio.to_thread(
                _run_stdio_git_sync, require_git(), repo_dir, cmd, timeout_seconds, read_limit,
            )
        if action in ("diff", "show", "log") and result.get("stdout"):
            filtered, redacted = filter_git_diff(
                result["stdout"],
                allow_non_diff_header=(action in ("show", "log")),
                hide_sensitive_names=local_only,
            )
            result["stdout"] = filtered
            if redacted:
                result["redacted_sensitive_files"] = redacted
        elif action == "grep" and result.get("stdout"):
            filtered, redacted = filter_git_grep(result["stdout"])
            result["stdout"] = filtered
            if redacted:
                result["redacted_sensitive_files"] = redacted
        elif action == "remotes":
            raw_stdout = result.get("stdout") or ""
            if result.get("exit_code") == 1 and not raw_stdout and not (result.get("stderr") or ""):
                result["exit_code"] = 0
            remotes, sanitized_stdout = _parse_git_config_remotes(raw_stdout, local_only=local_only)
            result["remotes"] = remotes
            result["stdout"] = _truncate(sanitized_stdout, max_output_chars)
        if local_only and action != "remotes":
            text = result["stdout"]
            if action not in ("status", "ls-files"):
                text = local_git.clean(text, checkout)
            if result.get("redacted_sensitive_files"):
                result["redacted_sensitive_files"] = ["[REDACTED]"]
            result["stdout"] = _truncate(text, max_output_chars)
        return result

    if read_only_only:
        return

    if local_only:
        @mcp.tool(name="write_project_file", annotations=_MUTATING)
        @local_view
        async def create_file(
            path: str,
            content: str,
            encoding: Literal["utf8", "base64"] = "utf8",
            project: str | None = None,
        ) -> dict[str, Any]:
            """Create a new project file. Use apply_project_patch with SHA-256 for existing files."""
            try:
                return await asyncio.to_thread(
                    _write_project_file_sync, projects, path, content, encoding, False, project, None
                )
            except FileExistsError:
                raise FileExistsError("Use apply_project_patch with the current SHA-256.") from None
    else:
        @mcp.tool(annotations=_READ_ONLY)
        async def inspect_environment(tools: list[str] | None = None) -> dict[str, Any]:
            """Inspect allowlisted local developer tool paths/versions and safe runtime metadata (never exposes secrets)."""
            return await asyncio.to_thread(_inspect_environment_sync, tools)

        @mcp.tool(annotations=_MUTATING)
        async def write_project_file(
            path: str,
            content: str,
            encoding: Literal["utf8", "base64"] = "utf8",
            overwrite: bool = False,
            project: str | None = None,
            worktree: str | None = None,
        ) -> dict[str, Any]:
            """Atomically create or replace a project-relative file inside a registered local project (requires overwrite=true for existing files)."""
            return await asyncio.to_thread(
                _write_project_file_sync, projects, path, content, encoding, overwrite, project, worktree
            )

    @mcp.tool(annotations=_MUTATING)
    @local_view
    async def apply_project_patch(
        path: str,
        expected_sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")],
        edits: Annotated[list[Edit], Field(min_length=1, max_length=24)],
        dry_run: bool = False,
        project: str | None = None,
        worktree: str | None = None,
    ) -> dict[str, Any]:
        """Atomically apply targeted edits to an existing project-relative UTF-8 file using its expected sha256."""
        def _run() -> dict[str, Any]:
            name, _, checkout, target, rel_posix = projects.resolve_project_relative(path, project, worktree)
            if local_only and rel_posix.casefold() == "check.py" and "python" in projects.config["projects"][name]["tasks"]:
                raise PermissionError("The owner-registered Python check is not editable.")
            allow_edit = getattr(projects, "allow_edit", None) if local_only else None
            if allow_edit is not None:
                allow_edit(name, rel_posix)
            res = patch_at(target, rel_posix, expected_sha256, edits, dry_run, checkout=checkout)
            return {
                "project": name,
                "checkout": str(checkout),
                "path": rel_posix,
                "before_sha256": res["before_sha256"],
                "after_sha256": res["after_sha256"],
                "changed": res["changed"],
                "written": res["written"],
                "diff": res["diff"],
                "diff_truncated": res["diff_truncated"],
            }

        return await asyncio.to_thread(_run)
