"""Phase 4 stdio tools: Tier 2 pre-registered project tasks with fingerprinting & audit."""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from pydantic import Field

from .audit import AuditLogger, format_controlled_tool_error
from .local_runtime import is_blocked_env_key, macos_stdio_env, resolve_executable
from .project_registry import Projects
from .project_tasks import DEFAULT_MAX_HISTORY_BYTES, DEFAULT_MAX_LOG_BYTES, TaskRuns
from .task_lifecycle import CONNECTION_BOUND, task_lifecycle

TASK_TOOL_MAX_LEN = 64
TASK_HASH_LEN = 12
ENV_POLICY_VERSION = "stdio-env-v1"
_TOOL_NAME_RE = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
_READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False)
_MUTATING = ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=False)


@dataclass(frozen=True)
class TaskSnapshot:
    """Immutable startup snapshot for a single Tier 2 project task."""

    tool_name: str
    project_id: str
    task_id: str
    fingerprint: str
    hash12: str
    resolved_executable: str | None


def stdio_task_env(allowed_keys: tuple[str, ...] | list[str] | set[str] = ()) -> dict[str, str]:
    """Build a clean allowlisted environment for Tier 2 tasks in stdio mode."""
    if sys.platform == "darwin":
        return macos_stdio_env(allowed_keys=allowed_keys)
    if os.name == "nt":
        from .windows_jobs import environment as windows_base_env

        env = {
            k: v
            for k, v in windows_base_env().items()
            if k.upper() == "PATH" or not is_blocked_env_key(k)
        }
        for key in allowed_keys:
            if is_blocked_env_key(key):
                continue
            value = os.environ.get(key)
            if value is not None:
                env[key] = value
        return env
    home = str(Path.home().expanduser().resolve())
    env: dict[str, str] = {
        "HOME": home,
        "PATH": os.environ.get("PATH", os.defpath),
    }
    for key in (
        "USER",
        "LOGNAME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TMPDIR",
        "TERM",
        "COLORTERM",
        "XDG_DATA_HOME",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_STATE_HOME",
        "UV_PYTHON_INSTALL_DIR",
        "UV_CACHE_DIR",
        "UV_TOOL_DIR",
        "UV_TOOL_BIN_DIR",
        "UV_PYTHON_PREFERENCE",
    ):
        value = os.environ.get(key)
        if value:
            env[key] = value
    for key in allowed_keys:
        if is_blocked_env_key(key):
            continue
        value = os.environ.get(key)
        if value is not None:
            env[key] = value
    return env


def _slugify(value: str, *, fallback: str = "item") -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_-]+", "-", value).strip("-_")
    return cleaned or fallback


def compute_task_fingerprint(
    project_id: str,
    project_spec: dict[str, Any],
    task_id: str,
    task_spec: dict[str, Any],
    *,
    resolved_executable: str | None,
    env_policy_version: str = ENV_POLICY_VERSION,
) -> str:
    """Compute a deterministic SHA-256 fingerprint over all security-relevant task settings."""
    allowed_env = sorted(str(k) for k in (task_spec.get("allowed_env") or ()))
    payload = {
        "project_id": str(project_id),
        "project_root": str(project_spec.get("root", "")),
        "task_id": str(task_id),
        "argv": [str(arg) for arg in (task_spec.get("argv") or ())],
        "resolved_executable": resolved_executable,
        "allowed_env": allowed_env,
        "env_policy_version": env_policy_version,
        "worktree_policy": str(task_spec.get("worktree_policy", "any_registered")),
        "timeout": int(task_spec.get("timeout", 120)),
        "artifacts": str(task_spec.get("artifacts", "outputs/{tag}")),
        "destructive_hint": bool(task_spec.get("destructive_hint", True)),
        "open_world_hint": bool(task_spec.get("open_world_hint", False)),
    }
    # Omission and the explicit default have identical behavior and retain the
    # legacy approval/tool name. Opting in to another lifetime is a new tool.
    mode = task_lifecycle(task_spec)
    if mode != CONNECTION_BOUND:
        payload["lifecycle"] = mode
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def build_task_tool_name(
    project_id: str,
    task_id: str,
    fingerprint: str,
    used_names: set[str],
) -> str:
    """Build a <=64-char [a-zA-Z0-9_-] tool name preserving the >=12-char hash suffix."""
    hash12 = fingerprint[:TASK_HASH_LEN]
    p_slug = _slugify(project_id, fallback="proj")
    t_slug = _slugify(task_id, fallback="task")

    def _fit(p: str, t: str, suffix: str) -> str:
        # Format: run_<p>_<t>_<suffix>
        budget = TASK_TOOL_MAX_LEN - len("run_") - 2 - len(suffix)
        if len(p) + len(t) > budget:
            p_max = max(1, min(len(p), budget // 2))
            t_max = max(1, budget - p_max)
            if len(t) < t_max:
                p_max = max(1, budget - len(t))
            p = p[:p_max].rstrip("-_") or p[:1]
            t = t[:t_max].rstrip("-_") or t[:1]
        return f"run_{p}_{t}_{suffix}"

    candidate = _fit(p_slug, t_slug, hash12)
    if candidate not in used_names:
        assert _TOOL_NAME_RE.fullmatch(candidate), f"Invalid tool name generated: {candidate!r}"
        used_names.add(candidate)
        return candidate

    # Collision resolution: first try longer hash prefix, then numeric disambiguator.
    for extra_len in (14, 16, 20):
        longer = _fit(p_slug, t_slug, fingerprint[:extra_len])
        if longer not in used_names:
            assert _TOOL_NAME_RE.fullmatch(longer), f"Invalid tool name generated: {longer!r}"
            used_names.add(longer)
            return longer

    idx = 2
    while True:
        disambig = f"{idx}_{hash12}"
        numbered = _fit(p_slug, t_slug, disambig)
        if numbered not in used_names:
            assert _TOOL_NAME_RE.fullmatch(numbered), f"Invalid tool name generated: {numbered!r}"
            used_names.add(numbered)
            return numbered
        idx += 1


def _resolve_task_fingerprint(
    project_id: str,
    project_spec: dict[str, Any],
    task_id: str,
    task_spec: dict[str, Any],
) -> tuple[str, str | None]:
    argv = task_spec.get("argv") or []
    allowed_env = tuple(task_spec.get("allowed_env") or ())
    env = stdio_task_env(allowed_env)
    resolved_exe = resolve_executable(str(argv[0]), env=env) if argv else None
    fp = compute_task_fingerprint(
        project_id,
        project_spec,
        task_id,
        task_spec,
        resolved_executable=resolved_exe,
    )
    return fp, resolved_exe


def _verify_snapshot_unchanged(config_path: Path, snapshot: TaskSnapshot) -> None:
    """Re-read projects.json from disk and verify the task config still matches the startup snapshot."""
    if not config_path.is_file():
        raise PermissionError(
            "Project configuration file is missing. Restart the MCP stdio server to reload configuration."
        )
    try:
        disk_cfg = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PermissionError(
            f"Unable to verify task configuration snapshot ({exc}). Restart the MCP stdio server."
        ) from exc
    projects_map = disk_cfg.get("projects") if isinstance(disk_cfg, dict) else None
    if not isinstance(projects_map, dict):
        raise PermissionError("Invalid project registry format. Restart the MCP stdio server.")
    project_spec = projects_map.get(snapshot.project_id)
    if not isinstance(project_spec, dict):
        raise PermissionError(
            f"Project {snapshot.project_id!r} configuration changed or was removed. "
            "Restart the MCP stdio server to refresh task tools."
        )
    tasks_map = project_spec.get("tasks")
    task_spec = tasks_map.get(snapshot.task_id) if isinstance(tasks_map, dict) else None
    if not isinstance(task_spec, dict):
        raise PermissionError(
            f"Task {snapshot.task_id!r} in project {snapshot.project_id!r} was modified or removed. "
            "Restart the MCP stdio server to refresh task tools."
        )
    current_fp, _ = _resolve_task_fingerprint(
        snapshot.project_id,
        project_spec,
        snapshot.task_id,
        task_spec,
    )
    if current_fp != snapshot.fingerprint:
        raise PermissionError(
            f"Task configuration for {snapshot.project_id}/{snapshot.task_id} changed since MCP startup "
            "(fingerprint mismatch). Restart the MCP stdio server to re-authorize the updated task."
        )


def register_phase4_task_tools(
    mcp: FastMCP,
    projects: Projects,
    state_dir: Path,
    *,
    audit_logger: AuditLogger | None = None,
    supervise_tasks: bool = False,
    local_only: bool = False,
) -> tuple[TaskRuns, dict[str, TaskSnapshot]]:
    """Register Tier 2 fixed-argv task tools, task_status, and cancel_task for stdio mode."""
    runs = TaskRuns(
        projects,
        state_dir,
        isolate_xdg=False,
        env_builder=stdio_task_env,
        audit_logger=audit_logger,
        max_log_bytes=DEFAULT_MAX_LOG_BYTES,
        max_history_bytes=DEFAULT_MAX_HISTORY_BYTES,
        cleanup_session_on_exit=True,
        pin_executable=True,
        sanitize_output=True,
        supervise_tasks=supervise_tasks,
    )
    config_path = state_dir / "projects.json"
    snapshots: dict[str, TaskSnapshot] = {}
    used_names: set[str] = set()

    registered_projects = projects.config.get("projects") or {}
    for project_id, project_spec in registered_projects.items():
        if not isinstance(project_spec, dict):
            continue
        tasks_map = project_spec.get("tasks") or {}
        if not isinstance(tasks_map, dict):
            continue
        for task_id, task_spec in tasks_map.items():
            if not isinstance(task_spec, dict) or not task_spec.get("argv"):
                continue
            try:
                mode = task_lifecycle(task_spec)
            except ValueError:
                continue
            if mode != CONNECTION_BOUND:
                continue  # Document/fingerprint managed jobs, but don't expose them yet.
            fp, resolved_exe = _resolve_task_fingerprint(project_id, project_spec, task_id, task_spec)
            tool_name = build_task_tool_name(project_id, task_id, fp, used_names)
            snap = TaskSnapshot(
                tool_name=tool_name,
                project_id=project_id,
                task_id=task_id,
                fingerprint=fp,
                hash12=fp[:TASK_HASH_LEN],
                resolved_executable=resolved_exe,
            )
            snapshots[tool_name] = snap
            destructive = bool(task_spec.get("destructive_hint", True))
            open_world = bool(task_spec.get("open_world_hint", False))
            annotations = ToolAnnotations(
                readOnlyHint=False,
                destructiveHint=destructive,
                openWorldHint=open_world,
            )
            timeout_val = int(task_spec.get("timeout", 120))

            def _make_tool(bound_snap: TaskSnapshot, bound_timeout: int):
                async def _run_pre_registered_task(worktree: str | None = None) -> dict[str, Any]:
                    try:
                        return await asyncio.to_thread(
                            runs.start,
                            bound_snap.task_id,
                            bound_snap.project_id,
                            worktree,
                            tool_name=bound_snap.tool_name,
                            validate_before_start=lambda: _verify_snapshot_unchanged(config_path, bound_snap),
                        )
                    except Exception as exc:
                        raise RuntimeError(format_controlled_tool_error(exc)) from None

                _run_pre_registered_task.__name__ = bound_snap.tool_name
                _run_pre_registered_task.__doc__ = (
                    f"Run pre-registered fixed task '{bound_snap.task_id}' for project '{bound_snap.project_id}' "
                    f"(timeout={bound_timeout}s, fingerprint={bound_snap.hash12}). "
                    "Accepts only an optional registered worktree path; argv/env/cwd cannot be overridden. "
                    "Returns immediately with a job_id; poll with `task_status` or stop with `cancel_task`."
                )
                if local_only and bound_snap.task_id == "python":
                    _run_pre_registered_task.__doc__ = (
                        "Executes current trusted project code, including edited Python imports, with local "
                        "user permissions. This is NOT a sandbox. " + _run_pre_registered_task.__doc__
                    )
                return _run_pre_registered_task

            mcp.tool(name=tool_name, annotations=annotations)(_make_tool(snap, timeout_val))

    @mcp.tool(annotations=_READ_ONLY)
    async def task_status(
        job_id: str,
        tail_bytes: Annotated[int, Field(ge=200, le=64000)] = 8000,
        item: str | None = None,
    ) -> dict[str, Any]:
        """Read task state, exit code, failed items and sanitized output.

        An unknown state is nonterminal. Poll the same job_id again without restarting the task.
        """
        return await asyncio.to_thread(runs.status, job_id, tail_bytes, item)

    @mcp.tool(annotations=_MUTATING)
    async def cancel_task(job_id: str) -> dict[str, Any]:
        """Stop a running Tier 2 project task and its process group, preserving logs for inspection."""
        return await asyncio.to_thread(runs.cancel, job_id)

    return runs, snapshots
