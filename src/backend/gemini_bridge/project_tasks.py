import asyncio
import atexit
import json
import logging
import os
import re
import secrets
import select
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Annotated

from mcp.types import ToolAnnotations
from pydantic import Field

from .audit import (
    TERMINAL_TASK_STATUSES,
    format_controlled_tool_error,
    format_safe_error,
    redact_generic_paths,
    redact_known_paths,
    redact_secrets,
    strip_control_chars,
    terminal_exit_consistent,
)
from .local_runtime import (
    LocalRun,
    close_windows_job,
    probe_process_identity,
    resolve_executable,
    session_has_live_processes,
    stop_detached_session,
    stop_session,
    verify_process_identity,
)
from .platform_files import open_read
from .task_lifecycle import CONNECTION_BOUND, MANAGED_JOB, task_lifecycle


TAG_PATTERN = r"bridge-[0-9]{8}-[0-9a-f]{12}"
ITEM = re.compile(r"^([\w.-]+)\s+exit=(\S+)\s+errors=(\S+)\s*$")
RETAIN = 50
DEFAULT_OUTPUT_MAX_BYTES = 64000
DEFAULT_MAX_LOG_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_HISTORY_BYTES = 50 * 1024 * 1024
_TIER2_CONFIRMATION = "client_managed_unobservable"
_LOGGER = logging.getLogger("gemini_bridge.project_tasks")


def write_record(path, value):
    tmp = path.with_suffix(f".{secrets.token_hex(8)}.tmp")
    tmp.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")
    if os.name != "nt":
        os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def _read_json_dict(path: Path) -> dict | None:
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _read_owner_file(runtime_dir: Path) -> dict | None:
    return _read_json_dict(runtime_dir / ".owner.json")


def verified_running(meta: dict, runs: Path) -> bool:
    """A live PID alone cannot link a job to this supervisor and session."""
    if not isinstance(meta.get("runtime_dir"), str):
        return False
    folder = Path(meta["runtime_dir"])
    if folder.parent != runs or folder.is_symlink() or not folder.name.startswith("run-"):
        return False
    owner = _read_owner_file(folder)
    if not owner or owner.get("task_pid") != meta.get("pid"):
        return False
    for key in ("job_id", "project", "task", "supervisor_pid", "supervisor_identity", "task_identity"):
        if owner.get(key) != meta.get(key):
            return False
    return (
        verify_process_identity(meta.get("supervisor_pid"), meta.get("supervisor_identity")) == "match"
        and verify_process_identity(meta.get("pid"), meta.get("task_identity")) == "match"
        and meta["task_identity"].get("sid") == meta["pid"]
    )


def _record_terminal_audit_once(
    audit_logger,
    *,
    tool_name: str,
    project_id: str | None,
    task_id: str | None,
    job_id: str | None,
    command=None,
    cwd: str | None = None,
    pid: int | None = None,
    started_at: float | None = None,
    finished_at: float | None = None,
    exit_code: int | None = None,
    cleanup_error: str | None = None,
    status: str,
    known_paths: tuple[str, ...] = (),
) -> None:
    if audit_logger is None:
        return
    duration = None
    if started_at is not None and finished_at is not None:
        duration = max(0.0, float(finished_at) - float(started_at))
    try:
        audit_logger.record_terminal_once(
            tool_name=tool_name,
            project_id=project_id,
            task_id=task_id,
            job_id=job_id,
            command=command,
            cwd=cwd,
            authorization="tier2_pre_registered",
            confirmation=_TIER2_CONFIRMATION,
            risk_level="TIER2_FIXED",
            pid=pid,
            duration=duration,
            exit_code=exit_code,
            risk_reasons=[cleanup_error] if cleanup_error is not None else None,
            status=status,
            known_paths=known_paths,
        )
    except Exception as exc:
        _LOGGER.error(
            "Failed to write terminal audit record (tool=%s, job_id=%s, status=%s): %s",
            tool_name,
            job_id,
            status,
            format_controlled_tool_error(exc, known_paths=known_paths),
        )


def _finalize_task_record(
    *,
    history_path: Path | None,
    meta: dict | None,
    final_state: str,
    finished_at: float,
    exit_code: int | None,
    cleanup_error: str | None,
    audit_logger,
    tool_name: str,
    project_id: str | None,
    task_id: str | None,
    job_id: str | None,
    audit_job_id: str | None = None,
    command=None,
    cwd: str | None = None,
    pid: int | None = None,
    started_at: float | None = None,
    known_paths: tuple[str, ...] = (),
    terminal_proof: tuple[str, int | None] | None = None,
) -> dict | None:
    updated_meta = dict(meta) if isinstance(meta, dict) else None
    audit_key = audit_job_id if audit_job_id is not None else job_id
    disk_meta = _read_json_dict(history_path) if history_path is not None else None
    existing_audit = (
        audit_logger.get_terminal_audit(audit_key)
        if (audit_logger is not None and audit_key)
        else None
    )
    historical = [(existing_audit["status"], existing_audit.get("exit_code"))] if existing_audit else []
    if disk_meta and disk_meta.get("state") in TERMINAL_TASK_STATUSES:
        historical.append((disk_meta["state"], disk_meta.get("exit_code")))
    if (any(not terminal_exit_consistent(*pair) for pair in historical)
            or len(set(historical)) > 1
            or (terminal_proof is not None and any(pair != terminal_proof for pair in historical))):
        if terminal_proof is None and history_path is not None and updated_meta is not None:
            updated_meta.update(state="unknown", exit_code=None, terminal_conflict=True)
            updated_meta.pop("finished_at", None)
            write_record(history_path, updated_meta)
        return None
    if terminal_proof is not None:
        # Do not splice an authoritative state and another copy's exit code,
        # or substitute a recovery timestamp for the direct exit witness.
        final_state, exit_code = terminal_proof
    elif historical:
        final_state, exit_code = historical[0]
        if disk_meta and disk_meta.get("finished_at") is not None:
            finished_at = disk_meta["finished_at"]
        elif existing_audit and existing_audit.get("timestamp") is not None:
            finished_at = float(existing_audit["timestamp"])
    if history_path is not None and updated_meta is not None:
        updated_meta.update(state=final_state, finished_at=finished_at, exit_code=exit_code)
        if cleanup_error is not None:
            updated_meta["cleanup_error"] = cleanup_error
        write_record(history_path, updated_meta)
    _record_terminal_audit_once(
        audit_logger,
        tool_name=tool_name,
        project_id=project_id,
        task_id=task_id,
        job_id=audit_key,
        command=command,
        cwd=cwd,
        pid=pid,
        started_at=started_at,
        finished_at=finished_at,
        exit_code=exit_code,
        cleanup_error=cleanup_error,
        status=final_state,
        known_paths=known_paths,
    )
    return updated_meta


def _reconcile_orphan_entry(
    *,
    job_id: str | None,
    project_id: str | None,
    task_id: str | None,
    tool_name: str,
    command=None,
    cwd: str = "",
    artifacts: str = "",
    started_at: float | None = None,
    runtime_dir: Path | None = None,
    history_path: Path | None = None,
    meta: dict | None = None,
    owner: dict | None = None,
    supervisor_pid: int | None = None,
    supervisor_identity: dict | None = None,
    task_pid: int | None = None,
    task_identity: dict | None = None,
    audit_logger=None,
    default_terminal_state: str = "interrupted",
    prior_error: str | None = None,
) -> dict:
    """Shared ownership-verified cleanup and terminal-audit reconciliation."""
    if owner is None and runtime_dir is not None and runtime_dir.is_dir():
        owner = _read_owner_file(runtime_dir)
    if meta is None and history_path is not None:
        meta = _read_json_dict(history_path)

    if supervisor_pid is None and isinstance(owner, dict):
        supervisor_pid = owner.get("supervisor_pid")
    if supervisor_identity is None and isinstance(owner, dict):
        supervisor_identity = owner.get("supervisor_identity")
    if task_pid is None and isinstance(owner, dict):
        task_pid = owner.get("task_pid")
    if task_identity is None and isinstance(owner, dict):
        task_identity = owner.get("task_identity")

    known_paths = tuple(p for p in (cwd, artifacts, str(runtime_dir or "")) if p)
    cleanup_error: str | None = prior_error
    final_state = "cleanup_unverified" if cleanup_error is not None else default_terminal_state
    sup_status: str | None = None

    if supervisor_pid is not None or supervisor_identity is not None:
        sup_status = verify_process_identity(supervisor_pid, supervisor_identity)
        if sup_status == "match":
            return {
                "reconciled": False,
                "live_supervisor": True,
                "job_id": job_id,
                "state": None,
                "cleanup_error": None,
                "dir_removed": False,
            }
        if sup_status in ("unverified", "mismatch"):
            cleanup_error = (
                cleanup_error
                or "Supervisor identity unverified; skipped signaling and preserved runtime directory"
            )
            final_state = "cleanup_unverified"

    observing = tool_name == "startup_recovery"
    uncertain = sup_status != "dead"
    if observing and uncertain:
        cleanup_error = "Supervisor ownership unverified"
    dir_removed = False
    if cleanup_error is None:
        if isinstance(task_pid, int) and task_pid > 0 and isinstance(task_identity, dict):
            task_status = verify_process_identity(task_pid, task_identity)
            if task_status == "match" and (
                sup_status != "dead" or not owner or not job_id
                or owner.get("job_id") != job_id or owner.get("task_pid") != task_pid
                or owner.get("task_identity") != task_identity or task_identity.get("sid") != task_pid
                or owner.get("supervisor_pid") != supervisor_pid
                or owner.get("supervisor_identity") != supervisor_identity
            ):
                uncertain = True
                cleanup_error = "Orphan ownership unverified; skipped signaling and preserved directory"
                final_state = "cleanup_unverified"
            elif task_status == "match":
                task_sid = task_identity.get("sid") if isinstance(task_identity.get("sid"), int) else task_pid
                try:
                    stop_detached_session(task_sid)
                except Exception as exc:
                    cleanup_error = format_controlled_tool_error(exc, known_paths=known_paths)
                    final_state = "cleanup_unverified"
                if cleanup_error is None and runtime_dir is not None and runtime_dir.exists():
                    if (
                        owner is not None
                        and (job_id is None or owner.get("job_id") == job_id)
                        and owner.get("task_pid") == task_pid
                    ):
                        try:
                            shutil.rmtree(runtime_dir)
                            dir_removed = True
                        except OSError as exc:
                            cleanup_error = format_controlled_tool_error(exc, known_paths=known_paths)
                            final_state = "cleanup_unverified"
                    else:
                        cleanup_error = (
                            "Runtime directory ownership unverified (.owner.json missing or mismatched); "
                            "preserved directory"
                        )
                        final_state = "cleanup_unverified"
            elif task_status == "dead":
                # Dead task_pid does NOT prove the old SID still belongs to this task; probe read-only first.
                task_sid = task_identity.get("sid") if isinstance(task_identity.get("sid"), int) else task_pid
                try:
                    sid_live = session_has_live_processes(task_sid)
                except Exception as exc:
                    cleanup_error = format_controlled_tool_error(exc, known_paths=known_paths)
                    final_state = "cleanup_unverified"
                else:
                    if sid_live:
                        cleanup_error = (
                            f"Task PID {task_pid} is dead while session {task_sid} still has live processes; "
                            "skipped signaling and preserved runtime directory"
                        )
                        final_state = "cleanup_unverified"
                    elif runtime_dir is not None and runtime_dir.exists():
                        if (
                            owner is not None
                            and (job_id is None or owner.get("job_id") == job_id)
                            and owner.get("task_pid") == task_pid
                        ):
                            try:
                                shutil.rmtree(runtime_dir)
                                dir_removed = True
                            except OSError as exc:
                                cleanup_error = format_controlled_tool_error(exc, known_paths=known_paths)
                                final_state = "cleanup_unverified"
                        else:
                            cleanup_error = (
                                "Runtime directory ownership unverified (.owner.json missing or mismatched); "
                                "preserved directory"
                            )
                            final_state = "cleanup_unverified"
            else:
                uncertain = True
                cleanup_error = (
                    f"Task PID identity {task_status} (possible PID reuse); "
                    "skipped signaling and preserved runtime directory"
                )
                final_state = "cleanup_unverified"
        else:
            # Never treat task_pid=None as proof the task did not start; preserve runtime_dir and do not signal.
            cleanup_error = "Missing task PID/identity metadata; skipped signaling and preserved runtime directory"
            final_state = "cleanup_unverified"

    audit_job_id = job_id
    if audit_job_id is None and runtime_dir is not None:
        audit_job_id = f"orphan:{runtime_dir.name}"
    existing_audit = (
        audit_logger.get_terminal_audit(audit_job_id)
        if (audit_logger is not None and audit_job_id)
        else None
    )
    existing_hist_terminal = (
        meta if (isinstance(meta, dict) and meta.get("state") in TERMINAL_TASK_STATUSES) else None
    )
    finished_at = time.time()
    exit_code = None
    if existing_audit is not None:
        final_state = str(existing_audit["status"])
        exit_code = existing_audit.get("exit_code")
        if existing_hist_terminal is not None and existing_hist_terminal.get("finished_at") is not None:
            finished_at = existing_hist_terminal["finished_at"]
        elif existing_audit.get("timestamp") is not None:
            finished_at = float(existing_audit["timestamp"])
    elif existing_hist_terminal is not None:
        final_state = str(existing_hist_terminal["state"])
        exit_code = existing_hist_terminal.get("exit_code")
        if existing_hist_terminal.get("finished_at") is not None:
            finished_at = existing_hist_terminal["finished_at"]

    # Startup is an observer until ownership and loss of supervision are proven.
    if observing and uncertain and not existing_audit and not existing_hist_terminal:
        return {"reconciled": False, "live_supervisor": False, "job_id": job_id,
                "state": "unknown", "cleanup_error": "Ownership unverified", "dir_removed": False}

    _finalize_task_record(
        history_path=history_path,
        meta=meta,
        final_state=final_state,
        finished_at=finished_at,
        exit_code=exit_code,
        cleanup_error=cleanup_error,
        audit_logger=audit_logger,
        tool_name=tool_name,
        project_id=project_id,
        task_id=task_id,
        job_id=job_id,
        audit_job_id=audit_job_id,
        command=command,
        cwd=cwd or None,
        pid=task_pid if isinstance(task_pid, int) else None,
        started_at=float(started_at) if started_at is not None else finished_at,
        known_paths=known_paths,
    )
    return {
        "reconciled": True,
        "live_supervisor": False,
        "job_id": job_id,
        "state": final_state,
        "cleanup_error": cleanup_error,
        "dir_removed": dir_removed,
    }


def _drain_pipe_to_log(pipe, log_path: Path, max_log_bytes: int | None) -> None:
    """Drain subprocess stdout/stderr to log_path up to max_log_bytes, discarding excess without blocking."""
    written = 0
    truncated = False
    try:
        with log_path.open("xb") as out:
            if os.name != "nt":
                os.chmod(log_path, 0o600)
            while True:
                chunk = pipe.read(8192)
                if not chunk:
                    break
                if max_log_bytes is None:
                    out.write(chunk)
                    continue
                remaining = max_log_bytes - written
                if remaining > 0:
                    slice_bytes = chunk[:remaining]
                    out.write(slice_bytes)
                    written += len(slice_bytes)
                if len(chunk) > remaining and not truncated:
                    marker = f"\n...[log truncated at {max_log_bytes} bytes]\n".encode("utf-8")
                    out.write(marker)
                    truncated = True
    finally:
        try:
            pipe.close()
        except OSError:
            pass


class TaskRuns:
    def __init__(
        self,
        projects,
        bridge,
        *,
        isolate_xdg=True,
        env_builder=None,
        audit_logger=None,
        output_max_bytes=DEFAULT_OUTPUT_MAX_BYTES,
        max_log_bytes=DEFAULT_MAX_LOG_BYTES,
        max_history_bytes=DEFAULT_MAX_HISTORY_BYTES,
        cleanup_session_on_exit=True,
        pin_executable=False,
        sanitize_output=True,
        supervise_tasks=False,
        supervisor_ready_timeout=5.0,
        supervisor_ack_timeout=5.0,
        managed_jobs=None,
    ):
        self.managed_jobs = managed_jobs
        if managed_jobs is not None and managed_jobs.root != bridge.resolve():
            raise PermissionError("The managed ledger must belong to this isolated state directory.")
        self.projects = projects
        self.base = bridge / "task-history"
        self.runs = bridge / ".runs"
        self.base.mkdir(mode=0o700, exist_ok=True)
        self.isolate_xdg = isolate_xdg
        self.env_builder = env_builder
        self.audit_logger = audit_logger
        self.output_max_bytes = max(200, int(output_max_bytes))
        self.max_log_bytes = None if max_log_bytes is None else max(128, int(max_log_bytes))
        self.max_history_bytes = None if max_history_bytes is None else max(1024, int(max_history_bytes))
        self.cleanup_session_on_exit = cleanup_session_on_exit
        self.pin_executable = pin_executable
        self.sanitize_output = sanitize_output
        self.supervise_tasks = bool(supervise_tasks) and (sys.platform == "darwin")
        self.supervisor_ready_timeout = max(0.05, float(supervisor_ready_timeout))
        self.supervisor_ack_timeout = max(0.05, float(supervisor_ack_timeout))
        self.instance_id = secrets.token_hex(8)
        self.active = {}
        self.lock = threading.RLock()

    def _sanitize_text(
        self,
        value: str,
        max_chars: int = 1024,
        *,
        redact_path: bool = False,
        known_paths: tuple[str, ...] = (),
    ) -> str:
        if not self.sanitize_output:
            return value
        cleaned = strip_control_chars(value)
        if known_paths:
            cleaned = redact_known_paths(cleaned, known_paths=known_paths)
        cleaned = redact_secrets(cleaned, max_chars=None)
        if redact_path:
            cleaned = redact_generic_paths(cleaned)
        if len(cleaned) > max_chars:
            cleaned = cleaned[: max(0, max_chars - 16)] + "...[truncated]"
        return cleaned

    def _display_paths(self, meta: dict) -> tuple[str, str]:
        raw_project = str(meta.get("project") or "").strip()
        safe_project = self._sanitize_text(raw_project, max_chars=128, redact_path=True) if raw_project else ""
        display_checkout = f"project:{safe_project}:[REDACTED]" if safe_project else "[REDACTED]"

        raw_checkout = str(meta.get("checkout") or "")
        raw_artifacts = str(meta.get("artifacts") or "")
        rel_artifacts = "[REDACTED_PATH]"
        if raw_checkout and raw_artifacts:
            try:
                rel_artifacts = Path(raw_artifacts).relative_to(Path(raw_checkout)).as_posix()
            except ValueError:
                rel_artifacts = "[REDACTED_PATH]"
        display_artifacts = self._sanitize_text(
            rel_artifacts,
            max_chars=1024,
            redact_path=True,
            known_paths=(raw_checkout, raw_artifacts),
        )
        return display_checkout, display_artifacts

    def _sanitize_meta_copy(self, meta: dict) -> dict:
        copy = dict(meta)
        for internal_key in ("task_identity", "supervisor_pid", "supervisor_identity", "runtime_dir",
                             "cancel_binding", "task_fingerprint"):
            copy.pop(internal_key, None)
        display_checkout, display_artifacts = self._display_paths(meta)
        copy["checkout"] = display_checkout
        copy["artifacts"] = display_artifacts
        if isinstance(copy.get("cleanup_error"), str):
            known = tuple(p for p in (str(meta.get("checkout") or ""), str(meta.get("artifacts") or "")) if p)
            copy["cleanup_error"] = format_safe_error(
                copy["cleanup_error"], max_chars=512, redact_path=True, known_paths=known
            )
        return copy

    def _audit_strict(self, **kwargs):
        if self.audit_logger is None:
            return None
        return self.audit_logger.record(**kwargs)

    def _audit_best_effort(self, **kwargs):
        if self.audit_logger is None:
            return
        try:
            self.audit_logger.record(**kwargs)
        except Exception as exc:
            _LOGGER.error(
                "Failed to write audit record (tool=%s, job_id=%s, status=%s): %s",
                kwargs.get("tool_name"),
                kwargs.get("job_id"),
                kwargs.get("status"),
                format_safe_error(exc),
            )

    def _prune(self, *, protect_job_id=None):
        def protected(path):
            return (path.stem in self.active or path.stem == protect_job_id
                    or (_read_json_dict(path) or {}).get("state") in ("starting", "running", "unknown"))

        records = sorted(
            self.base.glob("bridge-*.json"),
            key=lambda p: (p.stat().st_mtime_ns, p.name),
            reverse=True,
        )
        for old in records[RETAIN - 1 :]:
            if not protected(old):
                old.with_suffix(".log").unlink(missing_ok=True)
                old.unlink(missing_ok=True)
        if self.max_history_bytes is None:
            return
        remaining = [p for p in records if p.exists()]
        total_bytes = 0
        for rec in remaining:
            try:
                total_bytes += rec.stat().st_size
                log_p = rec.with_suffix(".log")
                if log_p.exists():
                    total_bytes += log_p.stat().st_size
            except OSError:
                continue
        for old in reversed(remaining):
            if total_bytes <= self.max_history_bytes:
                break
            if protected(old):
                continue
            log_p = old.with_suffix(".log")
            for p in (log_p, old):
                try:
                    if p.exists():
                        total_bytes -= p.stat().st_size
                        p.unlink(missing_ok=True)
                except OSError:
                    pass

    def start(self, task, project, worktree, *, tool_name=None, validate_before_start=None,
              managed_request_id=None, task_fingerprint=None):
        audit_tool = tool_name or "run_task"
        registered = self.projects.config.get("projects") or {}
        audit_project = (
            project
            if isinstance(project, str) and project in registered
            else ("[UNVERIFIED]" if project is not None else None)
        )
        audit_task = (
            task
            if audit_project
            and audit_project != "[UNVERIFIED]"
            and isinstance(task, str)
            and task in ((registered.get(audit_project) or {}).get("tasks") or {})
            else ("[UNVERIFIED]" if task is not None else None)
        )
        try:
            if validate_before_start is not None:
                validate_before_start()
            name, spec, cwd = self.projects.select(project, worktree)
            audit_project = name
            config = spec["tasks"].get(task)
            if config is None:
                raise ValueError(f"Unknown task {task!r}. Registered for {name}: {list(spec['tasks'])}")
            audit_task = task
            lifecycle = task_lifecycle(config)
            if lifecycle == MANAGED_JOB and (
                self.managed_jobs is None or not self.supervise_tasks or self.audit_logger is None
                or validate_before_start is None or not self.pin_executable
            ):
                raise PermissionError("Managed task execution is not enabled.")
            worktree_policy = config.get("worktree_policy", "any_registered")
            main_root = self.projects.guard(spec["root"])
            if worktree_policy == "main_only" and cwd != main_root:
                raise PermissionError(
                    f"Task {task!r} is restricted to the main checkout ({main_root}) by worktree_policy='main_only'."
                )
        except BaseException as exc:
            known_err_paths = (str(worktree),) if worktree else ()
            self._audit_best_effort(
                tool_name=audit_tool,
                project_id=audit_project,
                task_id=audit_task,
                cwd=worktree,
                authorization="tier2_rejected",
                confirmation=_TIER2_CONFIRMATION,
                risk_level="TIER2_FIXED",
                risk_reasons=[format_controlled_tool_error(exc, known_paths=known_err_paths)],
                status="rejected",
                known_paths=known_err_paths,
            )
            raise

        tag = f"bridge-{time.strftime('%Y%m%d')}-{secrets.token_hex(6)}"
        argv = [arg.replace("{tag}", tag) for arg in config["argv"]]
        artifacts = self.projects.path(cwd, config["artifacts"].replace("{tag}", tag))
        allowed_env = tuple(config.get("allowed_env") or ())
        task_env = self.env_builder(allowed_env) if self.env_builder is not None else None
        exe_name = Path(str(argv[0])).name if argv else ""
        safe_audit_cmd = [exe_name, f"tier2:{name}:{task}"] if exe_name else [f"tier2:{name}:{task}"]

        if self.pin_executable:
            resolved_bin = resolve_executable(argv[0], env=task_env)
            if resolved_bin is None:
                exc = FileNotFoundError(f"Task executable {argv[0]!r} could not be resolved in runtime PATH.")
                self._audit_best_effort(
                    tool_name=audit_tool,
                    project_id=name,
                    task_id=task,
                    command=safe_audit_cmd,
                    cwd=cwd,
                    authorization="tier2_rejected",
                    confirmation=_TIER2_CONFIRMATION,
                    risk_level="TIER2_FIXED",
                    risk_reasons=[format_controlled_tool_error(exc)],
                    status="rejected",
                )
                raise exc
            argv = [resolved_bin, *argv[1:]]

        with self.lock:
            if lifecycle == MANAGED_JOB:
                reservation = self.managed_jobs.reserve(
                    request_id=managed_request_id, project=name, task=task, checkout=cwd,
                    fingerprint=task_fingerprint, job_id=tag,
                )
                if not reservation.created:
                    previous = reservation.request
                    return {"job_id": previous.job_id, "state": (
                        "unknown" if previous.state == "reserved" else previous.state
                    ), "reused_request": True, "lifecycle": MANAGED_JOB}
            if lifecycle == CONNECTION_BOUND and len(self.active) >= 3:
                exc = ValueError("Three project tasks are already running; poll or cancel one first.")
                self._audit_best_effort(
                    tool_name=audit_tool,
                    project_id=name,
                    task_id=task,
                    command=safe_audit_cmd,
                    cwd=cwd,
                    authorization="tier2_rejected",
                    confirmation=_TIER2_CONFIRMATION,
                    risk_level="TIER2_FIXED",
                    risk_reasons=[format_controlled_tool_error(exc)],
                    status="rejected",
                )
                raise exc
            self._prune()
            # P1-1: Pre-execution audit record must succeed BEFORE spawning any process.
            self._audit_strict(
                tool_name=audit_tool,
                project_id=name,
                task_id=task,
                job_id=tag,
                command=safe_audit_cmd,
                cwd=cwd,
                authorization="tier2_pre_registered",
                confirmation=_TIER2_CONFIRMATION,
                risk_level="TIER2_FIXED",
                status="starting",
            )
            runtime = LocalRun(self.runs, isolate_xdg=self.isolate_xdg, env=task_env)
            log_path = self.base / (tag + ".log")
            if self.supervise_tasks:
                return self._start_supervised(
                    tag=tag,
                    name=name,
                    task=task,
                    audit_tool=audit_tool,
                    safe_audit_cmd=safe_audit_cmd,
                    argv=argv,
                    cwd=cwd,
                    artifacts=artifacts,
                    timeout_seconds=config["timeout"],
                    runtime=runtime,
                    log_path=log_path,
                    **({"managed_fingerprint": task_fingerprint} if lifecycle == MANAGED_JOB else {}),
                )
            proc = None
            job = None
            drain_thread = None
            try:
                options = {"start_new_session": True}
                if os.name == "nt":
                    from .windows_jobs import contained
                    job, argv = contained(argv)
                    options = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
                # Never let subprocesses inherit MCP protocol stdin/stdout handles.
                if self.max_log_bytes is None:
                    with log_path.open("xb") as out:
                        if os.name != "nt":
                            os.chmod(log_path, 0o600)
                        proc = subprocess.Popen(
                            argv,
                            cwd=cwd,
                            env=runtime.env,
                            stdin=subprocess.DEVNULL,
                            stdout=out,
                            stderr=subprocess.STDOUT,
                            **options,
                        )
                        proc.windows_job = job
                else:
                    proc = subprocess.Popen(
                        argv,
                        cwd=cwd,
                        env=runtime.env,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        **options,
                    )
                    proc.windows_job = job
                    drain_thread = threading.Thread(
                        target=_drain_pipe_to_log,
                        args=(proc.stdout, log_path, self.max_log_bytes),
                        daemon=True,
                    )
                    drain_thread.start()
            except BaseException as exc:
                if proc is not None:
                    if getattr(proc, "stdout", None) is not None:
                        try:
                            proc.stdout.close()
                        except OSError:
                            pass
                    try:
                        stop_session(proc)
                    except Exception as stop_exc:
                        _LOGGER.warning(
                            "Cleanup after spawn failure encountered error for job %s: %s",
                            tag,
                            format_safe_error(stop_exc, known_paths=(str(cwd), str(artifacts))),
                        )
                elif job is not None:
                    close_fn = getattr(job, "close", None) or getattr(job, "Close", None)
                    if callable(close_fn):
                        try:
                            close_fn()
                        except Exception as job_exc:
                            _LOGGER.warning(
                                "Windows Job cleanup after spawn failure encountered error for job %s: %s",
                                tag,
                                format_safe_error(job_exc, known_paths=(str(cwd), str(artifacts))),
                            )
                try:
                    runtime.close()
                except Exception as rt_exc:
                    _LOGGER.warning(
                        "Runtime cleanup after spawn failure encountered error for job %s: %s",
                        tag,
                        format_safe_error(rt_exc, known_paths=(str(cwd), str(artifacts))),
                    )
                known_run_paths = (str(cwd), str(artifacts))
                _record_terminal_audit_once(
                    self.audit_logger,
                    tool_name=audit_tool,
                    project_id=name,
                    task_id=task,
                    job_id=tag,
                    command=safe_audit_cmd,
                    cwd=str(cwd),
                    cleanup_error=format_controlled_tool_error(exc, known_paths=known_run_paths),
                    status="error",
                    known_paths=known_run_paths,
                )
                raise
            meta = {"job_id": tag, "project": name, "checkout": str(cwd), "task": task, "state": "running",
                    "started_at": time.time(), "timeout_seconds": config["timeout"], "artifacts": str(artifacts)}
            entry = {
                "proc": proc,
                "runtime": runtime,
                "meta": meta,
                "reason": None,
                "tool_name": audit_tool,
                "command": safe_audit_cmd,
                "drain_thread": drain_thread,
            }
            self.active[tag] = entry
            try:
                # P1-1: Post-launch audit record must succeed; otherwise immediately kill process group.
                self._audit_strict(
                    tool_name=audit_tool,
                    project_id=name,
                    task_id=task,
                    job_id=tag,
                    command=safe_audit_cmd,
                    cwd=cwd,
                    authorization="tier2_pre_registered",
                    confirmation=_TIER2_CONFIRMATION,
                    risk_level="TIER2_FIXED",
                    pid=proc.pid,
                    status="started",
                )
                write_record(self.base / (tag + ".json"), meta)
                if os.name != "nt":
                    os.chmod(self.base / (tag + ".json"), 0o600)
                thread = threading.Thread(target=self._watch, args=(entry,), daemon=True)
                entry["thread"] = thread
                thread.start()
            except BaseException as exc:
                known_run_paths = (str(cwd), str(artifacts))
                _LOGGER.error(
                    "Post-launch setup/audit failed for job %s; terminating process group: %s",
                    tag,
                    format_controlled_tool_error(exc, known_paths=known_run_paths),
                )
                self.active.pop(tag, None)
                try:
                    stop_session(proc)
                except Exception as stop_exc:
                    _LOGGER.warning(
                        "Cleanup after post-launch failure encountered error for job %s: %s",
                        tag,
                        format_controlled_tool_error(stop_exc, known_paths=known_run_paths),
                    )
                if drain_thread is not None:
                    drain_thread.join(timeout=2)
                if getattr(proc, "stdout", None) is not None:
                    try:
                        proc.stdout.close()
                    except OSError:
                        pass
                try:
                    runtime.close()
                except Exception as rt_exc:
                    _LOGGER.warning(
                        "Runtime cleanup after post-launch failure encountered error for job %s: %s",
                        tag,
                        format_controlled_tool_error(rt_exc, known_paths=known_run_paths),
                    )
                _record_terminal_audit_once(
                    self.audit_logger,
                    tool_name=audit_tool,
                    project_id=name,
                    task_id=task,
                    job_id=tag,
                    command=safe_audit_cmd,
                    cwd=str(cwd),
                    pid=proc.pid,
                    cleanup_error=format_controlled_tool_error(exc, known_paths=known_run_paths),
                    status="error",
                    known_paths=known_run_paths,
                )
                raise
            return self._sanitize_meta_copy(meta)

    def _spawn_supervisor(self, command, **options):
        """Private process boundary; the ordinary supervisor command stays unchanged."""
        return subprocess.Popen(command, **options)

    def _send_supervisor_ack(self, fd):
        """Write the original durable-start ACK; isolated stdio hosts can bind their EOF."""
        os.write(fd, b"A")

    def _start_supervised(
        self,
        *,
        tag: str,
        name: str,
        task: str,
        audit_tool: str,
        safe_audit_cmd: list[str],
        argv: list[str],
        cwd: Path,
        artifacts: Path,
        timeout_seconds: float,
        runtime: LocalRun,
        log_path: Path,
        managed_fingerprint: str | None = None,
    ) -> dict:
        if self.audit_logger is None or not tag:
            try:
                runtime.close()
            except Exception:
                pass
            raise RuntimeError("Supervised task launch requires an active audit logger")
        death_r, death_w = os.pipe()
        ready_r, ready_w = os.pipe()
        ack_r, ack_w = os.pipe()
        supervisor_proc = None
        sup_stderr_file = None
        history_path = self.base / (tag + ".json")
        known_run_paths = (str(cwd), str(artifacts), str(runtime.dir))
        started_at = time.time()
        spec = {
            "job_id": tag,
            "project": name,
            "task": task,
            "tool_name": audit_tool,
            "command": safe_audit_cmd,
            "argv": argv,
            "cwd": str(cwd),
            "artifacts": str(artifacts),
            "env": runtime.env,
            "runtime_dir": str(runtime.dir),
            "history_path": str(history_path),
            "log_path": str(log_path),
            "owner_path": str(runtime.dir / ".owner.json"),
            "audit_db_path": str(self.audit_logger.db_path) if self.audit_logger is not None else None,
            "audit_max_rows": self.audit_logger.max_rows if self.audit_logger is not None else 5000,
            "timeout_seconds": timeout_seconds,
            "ack_timeout": self.supervisor_ack_timeout,
            "max_log_bytes": self.max_log_bytes,
            "cleanup_session_on_exit": self.cleanup_session_on_exit,
            "mcp_pid": os.getpid(),
            "launch_instance": self.instance_id,
            "mcp_identity": probe_process_identity(os.getpid()),
            "started_at": started_at,
        }
        if managed_fingerprint is not None:
            spec.update(lifecycle=MANAGED_JOB, task_fingerprint=managed_fingerprint)
        try:
            logs_dir = self.base.parent / "logs"
            if logs_dir.is_dir():
                sup_log = logs_dir / "supervisor.log"
                sup_stderr_file = sup_log.open("ab")
                os.chmod(sup_log, 0o600)
                sup_stderr = sup_stderr_file
            else:
                sup_stderr = subprocess.DEVNULL
            sup_env = os.environ.copy()
            pkg_parent = str(Path(__file__).resolve().parents[1])
            existing_pp = sup_env.get("PYTHONPATH", "")
            sup_env["PYTHONPATH"] = f"{pkg_parent}{os.pathsep}{existing_pp}" if existing_pp else pkg_parent
            supervisor_proc = self._spawn_supervisor(
                [
                    sys.executable,
                    "-m",
                    "gemini_bridge.task_supervisor",
                    "--death-fd",
                    str(death_r),
                    "--ready-fd",
                    str(ready_w),
                    "--ack-fd",
                    str(ack_r),
                ],
                cwd=str(cwd),
                env=sup_env,
                stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL,
                stderr=sup_stderr,
                start_new_session=True,
                pass_fds=(death_r, ready_w, ack_r),
            )
        except BaseException as exc:
            for fd in (death_r, death_w, ready_r, ready_w, ack_r, ack_w):
                try:
                    os.close(fd)
                except OSError:
                    pass
            if sup_stderr_file is not None:
                try:
                    sup_stderr_file.close()
                except OSError:
                    pass
            try:
                runtime.close()
            except Exception:
                pass
            _record_terminal_audit_once(
                self.audit_logger,
                tool_name=audit_tool,
                project_id=name,
                task_id=task,
                job_id=tag,
                command=safe_audit_cmd,
                cwd=str(cwd),
                started_at=started_at,
                finished_at=time.time(),
                cleanup_error=format_controlled_tool_error(exc, known_paths=known_run_paths),
                status="error",
                known_paths=known_run_paths,
            )
            raise

        for fd in (death_r, ready_w, ack_r):
            try:
                os.close(fd)
            except OSError:
                pass
        if sup_stderr_file is not None:
            try:
                sup_stderr_file.close()
            except OSError:
                pass

        ready_info = None
        try:
            assert supervisor_proc.stdin is not None
            supervisor_proc.stdin.write(json.dumps(spec, ensure_ascii=False).encode("utf-8"))
            supervisor_proc.stdin.close()
            readable, _, _ = select.select([ready_r], [], [], self.supervisor_ready_timeout)
            if not readable:
                raise TimeoutError(f"Task supervisor did not report readiness within {self.supervisor_ready_timeout}s")
            with os.fdopen(ready_r, "r", encoding="utf-8") as rf:
                line = rf.readline()
            if not line.strip():
                raise RuntimeError("Task supervisor exited before reporting readiness")
            ready_info = json.loads(line)
            if not ready_info.get("ok"):
                raise RuntimeError(ready_info.get("error") or "Task supervisor failed to launch task")
        except BaseException as exc:
            try:
                os.close(ready_r)
            except OSError:
                pass
            try:
                os.write(ack_w, b"N")
            except OSError:
                pass
            for fd in (ack_w, death_w):
                try:
                    os.close(fd)
                except OSError:
                    pass
            sup_stop_err: str | None = None
            try:
                if managed_fingerprint is None:
                    stop_detached_session(supervisor_proc.pid)
                else:
                    supervisor_proc.terminate()  # Popen owns and has not reaped this child.
            except Exception as stop_exc:
                sup_stop_err = format_controlled_tool_error(stop_exc, known_paths=known_run_paths)
            try:
                supervisor_proc.wait(timeout=2)
            except Exception:
                pass
            if managed_fingerprint is None:
                disk_meta = _read_json_dict(history_path)
                _reconcile_orphan_entry(
                    job_id=tag,
                    project_id=name,
                    task_id=task,
                    tool_name=audit_tool,
                    command=safe_audit_cmd,
                    cwd=str(cwd),
                    artifacts=str(artifacts),
                    started_at=started_at,
                    runtime_dir=runtime.dir,
                    history_path=history_path,
                    meta=disk_meta,
                    supervisor_pid=disk_meta.get("supervisor_pid") if disk_meta else supervisor_proc.pid,
                    supervisor_identity=disk_meta.get("supervisor_identity") if disk_meta else None,
                    task_pid=disk_meta.get("pid") if disk_meta else None,
                    task_identity=disk_meta.get("task_identity") if disk_meta else None,
                    audit_logger=self.audit_logger,
                    default_terminal_state="error",
                    prior_error=sup_stop_err or format_controlled_tool_error(exc, known_paths=known_run_paths),
                )
            raise

        task_pid = ready_info["pid"]
        meta = {
            "job_id": tag,
            "project": name,
            "checkout": str(cwd),
            "task": task,
            "state": "running",
            "started_at": started_at,
            "timeout_seconds": timeout_seconds,
            "artifacts": str(artifacts),
            "pid": task_pid,
            "task_identity": ready_info.get("task_identity"),
            "supervisor_pid": ready_info.get("supervisor_pid"),
            "supervisor_identity": ready_info.get("supervisor_identity"),
            "runtime_dir": str(runtime.dir),
        }
        if managed_fingerprint is not None:
            meta["lifecycle"] = MANAGED_JOB
        entry = {
            "supervised": True,
            "managed": managed_fingerprint is not None,
            "supervisor_proc": supervisor_proc,
            "death_w": death_w,
            "runtime": runtime,
            "meta": meta,
            "reason": None,
            "tool_name": audit_tool,
            "command": safe_audit_cmd,
        }
        self.active[tag] = entry
        try:
            started_row_id = self._audit_strict(
                tool_name=audit_tool,
                project_id=name,
                task_id=task,
                job_id=tag,
                command=safe_audit_cmd,
                cwd=cwd,
                authorization="tier2_pre_registered",
                confirmation=_TIER2_CONFIRMATION,
                risk_level="TIER2_FIXED",
                pid=task_pid,
                status="started",
            )
            if self.audit_logger is None or started_row_id <= 0 or not self.audit_logger.has_started_audit(tag):
                raise RuntimeError("Started audit record could not be verified on disk")
            self._send_supervisor_ack(ack_w)
            try:
                os.close(ack_w)
            except OSError:
                pass
            thread = threading.Thread(target=self._watch_supervised, args=(entry,), daemon=True)
            entry["thread"] = thread
            thread.start()
        except BaseException as exc:
            self.active.pop(tag, None)
            try:
                os.write(ack_w, b"N")
            except OSError:
                pass
            for fd in (ack_w, death_w):
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                supervisor_proc.send_signal(signal.SIGTERM)
            except OSError:
                pass
            try:
                supervisor_proc.wait(timeout=4)
            except Exception:
                pass
            disk_meta = _read_json_dict(history_path)
            audit_term = self.audit_logger.get_terminal_audit(tag) if self.audit_logger is not None else None
            if managed_fingerprint is None and (
                disk_meta is None or disk_meta.get("state") not in TERMINAL_TASK_STATUSES
            ):
                _reconcile_orphan_entry(
                    job_id=tag,
                    project_id=name,
                    task_id=task,
                    tool_name=audit_tool,
                    command=safe_audit_cmd,
                    cwd=str(cwd),
                    artifacts=str(artifacts),
                    started_at=started_at,
                    runtime_dir=runtime.dir,
                    history_path=history_path,
                    meta=disk_meta or meta,
                    supervisor_pid=meta.get("supervisor_pid"),
                    supervisor_identity=meta.get("supervisor_identity"),
                    task_pid=task_pid,
                    task_identity=meta.get("task_identity"),
                    audit_logger=self.audit_logger,
                    default_terminal_state="error",
                    prior_error=None if audit_term is not None else format_controlled_tool_error(exc, known_paths=known_run_paths),
                )
            raise
        return self._sanitize_meta_copy(meta)

    def _watch_supervised(self, entry):
        meta = entry["meta"]
        job_id = meta["job_id"]
        supervisor_proc = entry["supervisor_proc"]
        death_w = entry.get("death_w")
        history_path = self.base / (job_id + ".json")
        try:
            supervisor_proc.wait()
        finally:
            if death_w is not None:
                try:
                    os.close(death_w)
                except OSError:
                    pass
                entry["death_w"] = None
            if entry.get("managed"):
                # Managed recovery is independent of this MCP and never sends
                # detached PID signals. Do not apply the legacy watcher policy.
                with self.lock:
                    self.active.pop(job_id, None)
                return
            disk_meta = _read_json_dict(history_path)
            if disk_meta and disk_meta.get("terminal_conflict"):
                with self.lock:
                    self.active.pop(job_id, None)
                return
            audit_term = self.audit_logger.get_terminal_audit(job_id) if self.audit_logger is not None else None
            if (disk_meta is not None and disk_meta.get("state") in TERMINAL_TASK_STATUSES) or audit_term is not None:
                source_meta = disk_meta or meta
                known_paths = tuple(
                    p for p in (str(source_meta.get("checkout") or ""), str(source_meta.get("artifacts") or "")) if p
                )
                if audit_term is not None:
                    final_state = str(audit_term["status"])
                    exit_code = audit_term.get("exit_code")
                    finished_at = source_meta.get("finished_at") or audit_term.get("timestamp") or time.time()
                    if disk_meta is None or disk_meta.get("state") not in TERMINAL_TASK_STATUSES:
                        updated = dict(source_meta)
                        updated.update(state=final_state, finished_at=finished_at, exit_code=exit_code)
                        write_record(history_path, updated)
                else:
                    final_state = str(disk_meta["state"])
                    _record_terminal_audit_once(
                        self.audit_logger,
                        tool_name=entry.get("tool_name", "run_task"),
                        project_id=disk_meta.get("project"),
                        task_id=disk_meta.get("task"),
                        job_id=job_id,
                        command=entry.get("command"),
                        cwd=str(disk_meta.get("checkout") or ""),
                        pid=disk_meta.get("pid"),
                        started_at=disk_meta.get("started_at"),
                        finished_at=disk_meta.get("finished_at"),
                        exit_code=disk_meta.get("exit_code"),
                        cleanup_error=disk_meta.get("cleanup_error"),
                        status=final_state,
                        known_paths=known_paths,
                    )
            else:
                source_meta = disk_meta or meta
                with self.lock:
                    default_state = entry.get("reason") or "interrupted"
                _reconcile_orphan_entry(
                    job_id=job_id,
                    project_id=source_meta.get("project"),
                    task_id=source_meta.get("task"),
                    tool_name=entry.get("tool_name", "run_task"),
                    command=entry.get("command"),
                    cwd=str(source_meta.get("checkout") or ""),
                    artifacts=str(source_meta.get("artifacts") or ""),
                    started_at=source_meta.get("started_at"),
                    runtime_dir=entry["runtime"].dir,
                    history_path=history_path,
                    meta=source_meta,
                    supervisor_pid=source_meta.get("supervisor_pid"),
                    supervisor_identity=source_meta.get("supervisor_identity"),
                    task_pid=source_meta.get("pid"),
                    task_identity=source_meta.get("task_identity"),
                    audit_logger=self.audit_logger,
                    default_terminal_state=default_state,
                )
            with self.lock:
                self.active.pop(job_id, None)
                self._prune(protect_job_id=job_id)

    def _watch(self, entry):
        meta, proc = entry["meta"], entry["proc"]
        known_paths = tuple(p for p in (str(meta.get("checkout") or ""), str(meta.get("artifacts") or "")) if p)
        cleanup_error = None
        ran_session_cleanup = False
        try:
            timed_out = False
            try:
                proc.wait(timeout=meta["timeout_seconds"])
            except subprocess.TimeoutExpired:
                timed_out = True
                with self.lock:
                    entry["reason"] = entry["reason"] or "timed_out"
            if timed_out or self.cleanup_session_on_exit:
                ran_session_cleanup = True
                try:
                    stop_session(proc)
                except Exception as exc:
                    if os.name == "nt" and getattr(proc, "_windows_job_close_failed", False):
                        with self.lock:
                            raw_cancel_err = entry.get("cleanup_error")
                        if raw_cancel_err is not None:
                            cleanup_error = format_safe_error(
                                raw_cancel_err, redact_path=True, known_paths=known_paths
                            )
                        else:
                            cleanup_error = format_controlled_tool_error(exc, known_paths=known_paths)
                    else:
                        cleanup_error = format_controlled_tool_error(exc, known_paths=known_paths)
                    _LOGGER.error("Session cleanup failed/unverified for job %s: %s", meta["job_id"], cleanup_error)
            drain_thread = entry.get("drain_thread")
            if drain_thread is not None:
                drain_thread.join(timeout=2)
        finally:
            if not ran_session_cleanup:
                with self.lock:
                    if cleanup_error is None:
                        raw_cancel_err = entry.get("cleanup_error")
                        if raw_cancel_err is not None:
                            cleanup_error = format_safe_error(raw_cancel_err, redact_path=True, known_paths=known_paths)
            if os.name == "nt" and not getattr(proc, "_windows_job_close_failed", False):
                try:
                    close_windows_job(proc)
                except Exception as job_exc:
                    safe_job_err = format_controlled_tool_error(job_exc, known_paths=known_paths)
                    _LOGGER.warning(
                        "Windows Job cleanup in watcher failed for job %s: %s",
                        meta["job_id"],
                        safe_job_err,
                    )
                    if cleanup_error is None:
                        cleanup_error = safe_job_err
            entry["runtime"].close()
            finished_at = time.time()
            with self.lock:
                if cleanup_error is not None:
                    entry["reason"] = entry["reason"] or "cleanup_unverified"
                final_state = entry["reason"] or ("succeeded" if proc.returncode == 0 else "failed")
                history_path = self.base / (meta["job_id"] + ".json")
                _finalize_task_record(
                    history_path=history_path,
                    meta=meta,
                    final_state=final_state,
                    finished_at=finished_at,
                    exit_code=proc.returncode,
                    cleanup_error=cleanup_error,
                    audit_logger=self.audit_logger,
                    tool_name=entry.get("tool_name", "run_task"),
                    project_id=meta["project"],
                    task_id=meta["task"],
                    job_id=meta["job_id"],
                    command=entry.get("command"),
                    cwd=meta["checkout"],
                    pid=proc.pid,
                    started_at=meta["started_at"],
                    known_paths=known_paths,
                )
                meta.update(state=final_state, finished_at=finished_at, exit_code=proc.returncode)
                if cleanup_error is not None:
                    meta["cleanup_error"] = cleanup_error
                self.active.pop(meta["job_id"], None)
                self._prune(protect_job_id=meta["job_id"])

    def status(self, tag, limit, item=None):
        if not re.fullmatch(TAG_PATTERN, tag):
            raise ValueError("Unknown task job_id.")
        effective_limit = max(1, min(int(limit), self.output_max_bytes))
        with self.lock:
            path = self.base / (tag + ".json")
            if not path.is_file():
                raise ValueError("Unknown or expired task job_id.")
            meta = json.loads(path.read_text(encoding="utf-8"))
            source = "history"
            term = self.audit_logger.get_terminal_audit(tag) if self.audit_logger is not None else None
            hist_terminal = meta["state"] in TERMINAL_TASK_STATUSES
            local = self.active.get(tag)
            if local and not local.get("supervised"):
                # A local job includes descendant cleanup and log draining.
                live = local["thread"].is_alive()
            else:
                live = meta.get("job_id") == tag and verified_running(meta, self.runs)
            invalid = (meta.get("terminal_conflict")
                       or (hist_terminal and not terminal_exit_consistent(meta["state"], meta.get("exit_code")))
                       or (term is not None and (not terminal_exit_consistent(term["status"], term.get("exit_code"))
                           or (hist_terminal and (meta["state"], meta.get("exit_code"))
                               != (term["status"], term.get("exit_code"))))))
            if invalid or (live and (hist_terminal or term is not None)):
                source = "terminal_conflict"
                meta.update(state="unknown", exit_code=None)
                meta.pop("finished_at", None)
            elif meta["state"] in ("starting", "running", "unknown"):
                if term is not None:
                    meta.update(state=str(term["status"]), exit_code=term.get("exit_code"),
                                finished_at=meta.get("finished_at") or term.get("timestamp"))
                    source = "audit"
                elif live:
                    source = "verified"
                else:
                    source = "unverified"
                    meta.update(state="unknown", exit_code=None)
            if "supervisor_pid" in meta:
                _LOGGER.info("task_status instance=%s job=%s source=%s", self.instance_id, tag, source)
            log_file = path.with_suffix(".log")
            if log_file.exists():
                with log_file.open("rb") as f:
                    size = f.seek(0, os.SEEK_END)
                    f.seek(max(0, size - effective_limit))
                    tail = f.read(effective_limit).decode("utf-8", "replace")
                    # Gate summaries are small; scan at most the final 1 MiB for item verdicts,
                    # independently of the caller's requested display tail.
                    f.seek(max(0, size - 1024 * 1024))
                    items = {}
                    for line in f.read().decode("utf-8", "replace").splitlines():
                        if m := ITEM.fullmatch(line):
                            k, status, errs = m.groups()
                            items[k] = (status, errs)
            else:
                size = 0
                tail = ""
                items = {}
        known_paths = tuple(p for p in (str(meta.get("checkout") or ""), str(meta.get("artifacts") or "")) if p)
        if self.sanitize_output:
            tail = self._sanitize_text(
                tail,
                max_chars=effective_limit,
                redact_path=True,
                known_paths=known_paths,
            )
        display_meta = self._sanitize_meta_copy(meta)
        display_artifacts = display_meta["artifacts"]
        failures = []
        for k, (status, errs) in items.items():
            if (status, errs) == ("0", "0"):
                continue
            safe_item = self._sanitize_text(k, max_chars=256, redact_path=True, known_paths=known_paths)
            safe_log_path = f"{display_artifacts}/{safe_item}.log"
            failures.append(
                {
                    "item": safe_item,
                    "exit": self._sanitize_text(status, max_chars=256, redact_path=True, known_paths=known_paths),
                    "errors": self._sanitize_text(errs, max_chars=512, redact_path=True, known_paths=known_paths),
                    "log_path": safe_log_path,
                }
            )
        if failures and meta["state"] == "succeeded" and "supervisor_pid" not in meta:
            display_meta["state"] = "failed"
            meta["state"] = "failed"
        result = {**display_meta, "items_reported": len(items), "failed_items": failures, "log_tail": tail,
                  "log_truncated": size > effective_limit, "elapsed_seconds": (
                    None if meta["state"] == "interrupted" and "finished_at" not in meta
                    else round(meta.get("finished_at", time.time()) - meta["started_at"], 1))}
        if item is not None:
            if item not in items:
                raise ValueError("Unknown item; use a name reported by this gate.")
            checkout = Path(meta["checkout"])
            artifact = self.projects.path(checkout, meta["artifacts"])
            log = self.projects.path(checkout, artifact / (item + ".log"))
            if not log.is_relative_to(artifact):
                raise ValueError("Item log must stay in its recorded artifact directory.")
            with os.fdopen(open_read(log), "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise ValueError("Gate log is not a regular file.")
                end = stream.seek(0, os.SEEK_END)
                stream.seek(max(0, end - effective_limit))
                item_tail = stream.read(effective_limit).decode("utf-8", "replace")
                if self.sanitize_output:
                    item_tail = self._sanitize_text(
                        item_tail,
                        max_chars=effective_limit,
                        redact_path=True,
                        known_paths=known_paths,
                    )
                    safe_item = self._sanitize_text(item, max_chars=256, redact_path=True, known_paths=known_paths)
                else:
                    safe_item = item
                safe_path = f"{display_artifacts}/{safe_item}.log"
                result["item_log"] = {"item": safe_item, "path": safe_path, "truncated": end > effective_limit,
                                      "tail": item_tail}
        return result

    def cancel(self, tag, reason="cancelled"):
        with self.lock:
            entry = self.active.get(tag)
            if entry and entry["reason"] is None:
                if entry.get("supervised"):
                    disk_meta = _read_json_dict(self.base / (tag + ".json"))
                    if disk_meta is not None and disk_meta.get("state") in TERMINAL_TASK_STATUSES:
                        pass
                    else:
                        entry["reason"] = reason
                        sig = signal.SIGUSR1 if reason == "cancelled" else signal.SIGTERM
                        try:
                            entry["supervisor_proc"].send_signal(sig)
                        except (ProcessLookupError, OSError):
                            pass
                else:
                    entry["reason"] = reason
                    known_paths = tuple(
                        p
                        for p in (str(entry["meta"].get("checkout") or ""), str(entry["meta"].get("artifacts") or ""))
                        if p
                    )
                    try:
                        stop_session(entry["proc"])
                    except Exception as exc:
                        safe_err = format_controlled_tool_error(exc, known_paths=known_paths)
                        entry["cleanup_error"] = safe_err
                        _LOGGER.error("Session cleanup failed during cancel for job %s: %s", tag, safe_err)
        if entry:
            entry["thread"].join(timeout=6 if entry.get("supervised") else 5)
        return self.status(tag, 4096)

    def shutdown(self):
        with self.lock:
            active = [tag for tag, entry in self.active.items() if not entry.get("managed")]
        for tag in active:
            self.cancel(tag, "interrupted")


def recover_orphaned_tasks(bridge: Path, *, audit_logger=None) -> list[dict]:
    """Verify ownership and clean up orphaned Tier 2 tasks/runtime dirs on startup without replaying."""
    if os.name == "nt":
        return []
    import fcntl

    if not bridge.is_dir():
        return []
    with (bridge / ".recovery.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        return _recover_locked(bridge, audit_logger)


def _recover_locked(bridge, audit_logger):
    history_dir = bridge / "task-history"
    runs_dir = bridge / ".runs"
    results: list[dict] = []
    live_runtime_dirs: set[str] = set()
    handled_runtime_dirs: set[str] = set()

    if history_dir.is_dir():
        for rec_path in sorted(history_dir.glob("bridge-*.json")):
            meta = _read_json_dict(rec_path)
            if meta is None:
                continue
            job_id = str(meta.get("job_id") or rec_path.stem)
            checkout = str(meta.get("checkout") or "")
            artifacts = str(meta.get("artifacts") or "")
            raw_rt = meta.get("runtime_dir")
            runtime_dir = Path(raw_rt) if isinstance(raw_rt, str) and raw_rt else None
            known_paths = tuple(p for p in (checkout, artifacts, str(runtime_dir or "")) if p)
            state = meta.get("state")

            if meta.get("lifecycle") == MANAGED_JOB or meta.get("terminal_conflict"):
                if runtime_dir is not None:
                    handled_runtime_dirs.add(str(runtime_dir))
                continue

            if state in TERMINAL_TASK_STATUSES:
                if runtime_dir is not None:
                    handled_runtime_dirs.add(str(runtime_dir))
                if (audit_logger is not None and terminal_exit_consistent(state, meta.get("exit_code"))
                        and not audit_logger.has_terminal_audit(job_id)):
                    _record_terminal_audit_once(
                        audit_logger,
                        tool_name="startup_recovery",
                        project_id=meta.get("project"),
                        task_id=meta.get("task"),
                        job_id=job_id,
                        cwd=checkout or None,
                        pid=meta.get("pid") if isinstance(meta.get("pid"), int) else None,
                        started_at=meta.get("started_at"),
                        finished_at=meta.get("finished_at") or time.time(),
                        exit_code=meta.get("exit_code"),
                        cleanup_error=meta.get("cleanup_error"),
                        status=str(state),
                        known_paths=known_paths,
                    )
                    results.append({"job_id": job_id, "state": str(state), "backfilled_audit": True})
                continue

            if state not in ("starting", "running"):
                continue

            outcome = _reconcile_orphan_entry(
                job_id=job_id,
                project_id=meta.get("project"),
                task_id=meta.get("task"),
                tool_name="startup_recovery",
                cwd=checkout,
                artifacts=artifacts,
                started_at=meta.get("started_at"),
                runtime_dir=runtime_dir,
                history_path=rec_path,
                meta=meta,
                supervisor_pid=meta.get("supervisor_pid"),
                supervisor_identity=meta.get("supervisor_identity"),
                task_pid=meta.get("pid"),
                task_identity=meta.get("task_identity"),
                audit_logger=audit_logger,
                default_terminal_state="interrupted",
            )
            if outcome["live_supervisor"]:
                if runtime_dir is not None:
                    live_runtime_dirs.add(str(runtime_dir))
                continue
            if runtime_dir is not None:
                handled_runtime_dirs.add(str(runtime_dir))
            results.append(
                {
                    "job_id": job_id,
                    "state": outcome["state"],
                    "cleanup_error": outcome["cleanup_error"],
                }
            )

    if runs_dir.is_dir():
        for folder in sorted(runs_dir.glob("run-*-*")):
            if not folder.is_dir():
                continue
            folder_key = str(folder)
            if folder_key in live_runtime_dirs or folder_key in handled_runtime_dirs:
                continue
            owner = _read_owner_file(folder)
            if owner and owner.get("lifecycle") == MANAGED_JOB:
                continue
            if owner is None:
                _record_terminal_audit_once(
                    audit_logger,
                    tool_name="startup_recovery",
                    project_id=None,
                    task_id=None,
                    job_id=f"orphan:{folder.name}",
                    cleanup_error="Orphan runtime directory missing .owner.json; ownership unverified, preserved directory",
                    status="cleanup_unverified",
                    known_paths=(folder_key,),
                )
                results.append({"job_id": None, "state": "cleanup_unverified", "runtime_dir": folder.name})
                continue

            job_id = owner.get("job_id")
            raw_hist = owner.get("history_path")
            hist_path = Path(raw_hist) if isinstance(raw_hist, str) and raw_hist else None
            outcome = _reconcile_orphan_entry(
                job_id=job_id if isinstance(job_id, str) else None,
                project_id=owner.get("project"),
                task_id=owner.get("task"),
                tool_name="startup_recovery",
                cwd=str(owner.get("cwd") or ""),
                artifacts=str(owner.get("artifacts") or ""),
                started_at=owner.get("started_at"),
                runtime_dir=folder,
                history_path=hist_path,
                owner=owner,
                supervisor_pid=owner.get("supervisor_pid"),
                supervisor_identity=owner.get("supervisor_identity"),
                task_pid=owner.get("task_pid"),
                task_identity=owner.get("task_identity"),
                audit_logger=audit_logger,
                default_terminal_state="interrupted",
            )
            if outcome["live_supervisor"]:
                continue
            if not outcome["dir_removed"] or outcome["cleanup_error"] is not None:
                results.append(
                    {
                        "job_id": job_id,
                        "state": outcome["state"],
                        "runtime_dir": folder.name,
                    }
                )
    return results


def add_task_tools(mcp, projects, bridge):
    runs = TaskRuns(projects, bridge)
    atexit.register(runs.shutdown)
    change = ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=False)

    @mcp.tool(annotations=change)
    async def run_task(task: str, project: str | None = None, worktree: str | None = None) -> dict:
        """Start an owner-registered local project task in the selected checkout (运行本机项目预设任务，如测试或构建), e.g. menu/quick. No shell or extra arguments. Returns immediately with a job_id; call task_status."""
        try:
            meta = await asyncio.to_thread(runs.start, task, project, worktree)
        except Exception as exc:
            raise RuntimeError(format_controlled_tool_error(exc)) from None
        tag = meta["job_id"]
        with runs.lock:
            entry = runs.active.get(tag)
        bind = getattr(getattr(mcp, "permissions", None), "bind_job", None)
        if entry is not None and bind:
            try:
                bind(lambda: asyncio.to_thread(runs.cancel, tag, "interrupted"),
                     lambda: entry["meta"]["state"])
            except Exception as exc:
                try:
                    await asyncio.to_thread(runs.cancel, tag)
                except Exception:
                    pass
                raise RuntimeError(format_controlled_tool_error(exc)) from None
        elif entry is None:
            meta = await asyncio.to_thread(runs.status, tag, 4096)
        return meta

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False))
    async def task_status(job_id: str, tail_bytes: Annotated[int, Field(ge=200, le=64000)] = 8000,
                          item: str | None = None) -> dict:
        """Read task state, exit code, failed gate items and console tail. Pass a reported item name for its detailed log tail. Recent completed receipts survive service restarts."""
        return await asyncio.to_thread(runs.status, job_id, tail_bytes, item)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=False))
    async def cancel_task(job_id: str) -> dict:
        """Stop this Gemini Bridge project task and its child processes; leave its logs for inspection."""
        return await asyncio.to_thread(runs.cancel, job_id)
    return runs
