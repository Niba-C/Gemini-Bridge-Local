"""Detached per-task supervisor process for POSIX/macOS Tier 2 tasks.

Monitors both the task process session and a death-pipe to the parent MCP server.
Enforces a startup gate so the pre-registered task body cannot execute until:
1) PID, kernel identity, and ownership are reliably persisted to disk; and
2) MCP has persisted the `started` audit record and sent an explicit ACK.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import secrets
import select
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

from .audit import AuditLogger, TERMINAL_TASK_STATUSES, format_controlled_tool_error, terminal_exit_consistent
from .local_runtime import probe_process_identity, session_has_live_processes, stop_session
from .task_lifecycle import MANAGED_JOB

_TIER2_CONFIRMATION = "client_managed_unobservable"
_LOGGER = logging.getLogger("gemini_bridge.task_supervisor")

_GATE_CODE = (
    "import os, sys\n"
    "fd = int(sys.argv[1])\n"
    "try:\n"
    "    b = os.read(fd, 1)\n"
    "except OSError:\n"
    "    b = b''\n"
    "try:\n"
    "    os.close(fd)\n"
    "except OSError:\n"
    "    pass\n"
    "if b != b'G':\n"
    "    os._exit(125)\n"
    "try:\n"
    "    os.execvp(sys.argv[2], sys.argv[2:])\n"
    "except OSError as exc:\n"
    "    sys.stderr.write(f'{exc}\\n')\n"
    "    sys.stderr.flush()\n"
    "    os._exit(127)\n"
)


def _write_json_atomic(path: Path, value: dict, *, mode: int = 0o600) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")
    if os.name != "nt":
        os.chmod(tmp, mode)
    os.replace(tmp, path)


def _read_json_dict(path: Path) -> dict | None:
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _drain_pipe_to_log(pipe, log_path: Path, max_log_bytes: int | None, incremental: bool = False) -> None:
    written = 0
    truncated = False
    try:
        with log_path.open("xb", buffering=0 if incremental else -1) as out:
            if os.name != "nt":
                os.chmod(log_path, 0o600)
            while True:
                chunk = pipe.read1(8192) if incremental else pipe.read(8192)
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


def _send_ready(ready_fd: int, payload: dict) -> None:
    try:
        data = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
        os.write(ready_fd, data)
    except OSError:
        pass
    finally:
        try:
            os.close(ready_fd)
        except OSError:
            pass


def _wait_for_ack(
    ack_fd: int,
    death_fd: int,
    sig_r: int,
    *,
    gate_w: int,
    timeout: float = 5.0,
    absolute_deadline: float | None = None,
    audit_db_path: Path | None = None,
    audit_max_rows: int = 5000,
    job_id: str = "",
) -> str:
    """Wait for MCP to commit `started` audit and send explicit ACK.

    Returns one of: 'ack', 'rejected', 'timeout', 'disconnected', 'cancelled', 'interrupted'.
    """
    if ack_fd < 0:
        return "disconnected"
    os.set_blocking(ack_fd, False)
    deadline = time.monotonic() + max(0.05, float(timeout))
    if absolute_deadline is not None:
        deadline = min(deadline, absolute_deadline)
    while True:
        remaining = max(0.0, deadline - time.monotonic())
        if remaining <= 0:
            return "timeout"
        readable, _, _ = select.select([ack_fd, death_fd, sig_r], [], [], remaining)
        if not readable:
            return "timeout"
        if sig_r in readable:
            try:
                sig_bytes = os.read(sig_r, 64)
            except BlockingIOError:
                sig_bytes = b""
            if b"U" in sig_bytes:
                return "cancelled"
            if b"T" in sig_bytes:
                return "interrupted"
        if death_fd in readable:
            try:
                chunk = os.read(death_fd, 1024)
            except BlockingIOError:
                chunk = b"x"
            if chunk == b"":
                return "disconnected"
        if ack_fd in readable:
            try:
                ack_data = os.read(ack_fd, 64)
            except BlockingIOError:
                continue
            if ack_data == b"":
                return "disconnected"
            if b"N" in ack_data:
                return "rejected"
            if ack_data == b"A":
                if time.monotonic() >= deadline:
                    return "timeout"
                if audit_db_path is None or not job_id:
                    return "rejected"
                try:
                    if not AuditLogger(audit_db_path, max_rows=audit_max_rows).has_started_audit(job_id):
                        return "rejected"
                except Exception:
                    return "rejected"
                # Audit I/O can block past the deadline or race a disconnect/cancel.
                pending, _, _ = select.select([death_fd, sig_r], [], [], 0)
                if sig_r in pending:
                    return "cancelled" if b"U" in os.read(sig_r, 64) else "interrupted"
                if death_fd in pending:
                    return "disconnected"
                if time.monotonic() >= deadline:
                    return "timeout"
                try:
                    os.write(gate_w, b"G")
                except OSError:
                    return "rejected"
                return "ack"
            return "rejected"


def _record_terminal_audit(
    audit_db_path: Path | None,
    *,
    audit_max_rows: int,
    tool_name: str,
    project: str,
    task: str,
    job_id: str,
    command: list[str] | str | None,
    cwd: str,
    pid: int | None,
    started_at: float,
    finished_at: float,
    exit_code: int | None,
    cleanup_error: str | None,
    final_state: str,
    known_paths: tuple[str, ...],
    reason_note: str | None = None,
) -> None:
    if audit_db_path is None:
        return
    reason_text = cleanup_error if cleanup_error is not None else reason_note
    try:
        audit_logger = AuditLogger(audit_db_path, max_rows=audit_max_rows)
        audit_logger.record_terminal_once(
            tool_name=tool_name,
            project_id=project,
            task_id=task,
            job_id=job_id,
            command=command,
            cwd=cwd,
            authorization="tier2_pre_registered",
            confirmation=_TIER2_CONFIRMATION,
            risk_level="TIER2_FIXED",
            pid=pid,
            duration=max(0.0, finished_at - started_at),
            exit_code=exit_code,
            risk_reasons=[reason_text] if reason_text is not None else None,
            status=final_state,
            known_paths=known_paths,
        )
    except Exception as exc:
        _LOGGER.error(
            "Supervisor failed to write audit record for job %s: %s",
            job_id,
            format_controlled_tool_error(exc, known_paths=known_paths),
        )


def _resolve_existing_terminal(
    audit_db_path: Path | None,
    *,
    audit_max_rows: int,
    history_path: Path,
    job_id: str,
    expected: tuple[str, int | None] | None = None,
) -> tuple[str | None, int | None, float | None]:
    """Never merge independent terminal states and exit codes."""
    candidates = []
    if audit_db_path is not None and job_id:
        try:
            row = AuditLogger(audit_db_path, max_rows=audit_max_rows).get_terminal_audit(job_id)
            if row is not None and row.get("status") in TERMINAL_TASK_STATUSES:
                candidates.append((str(row["status"]), row.get("exit_code"), row.get("timestamp")))
        except Exception:
            pass
    disk_meta = _read_json_dict(history_path)
    if disk_meta is not None and disk_meta.get("state") in TERMINAL_TASK_STATUSES:
        candidates.append((str(disk_meta["state"]), disk_meta.get("exit_code"), disk_meta.get("finished_at")))
    if not candidates:
        return None, None, None
    outcomes = [item[:2] for item in candidates]
    if (any(not terminal_exit_consistent(*outcome) for outcome in outcomes)
            or any(outcome != outcomes[0] for outcome in outcomes)
            or (expected is not None and outcomes[0] != expected)):
        return "unknown", None, None
    return candidates[0]


def run_supervisor(death_fd: int, ready_fd: int, ack_fd: int = -1) -> int:
    raw_spec = sys.stdin.read()
    try:
        sys.stdin.close()
    except OSError:
        pass

    spec = json.loads(raw_spec)
    job_id = str(spec["job_id"])
    project = str(spec["project"])
    task = str(spec["task"])
    tool_name = str(spec.get("tool_name") or "run_task")
    command = spec.get("command")
    argv = list(spec["argv"])
    cwd = str(spec["cwd"])
    artifacts = str(spec["artifacts"])
    env = dict(spec["env"])
    runtime_dir = Path(spec["runtime_dir"])
    history_path = Path(spec["history_path"])
    log_path = Path(spec["log_path"])
    owner_path = Path(spec["owner_path"])
    audit_db_path = Path(spec["audit_db_path"]) if spec.get("audit_db_path") else None
    audit_max_rows = int(spec.get("audit_max_rows") or 5000)
    timeout_seconds = float(spec["timeout_seconds"])
    ack_timeout = max(0.05, float(spec.get("ack_timeout") or 5.0))
    max_log_bytes = spec.get("max_log_bytes")
    cleanup_session_on_exit = bool(spec.get("cleanup_session_on_exit", True))
    mcp_pid = spec.get("mcp_pid")
    mcp_identity = spec.get("mcp_identity")
    started_at = float(spec.get("started_at") or time.time())
    known_paths = tuple(p for p in (cwd, artifacts, str(runtime_dir)) if p)
    managed = spec.get("lifecycle") == MANAGED_JOB
    managed_stop = runtime_dir / ".managed-stop.json"
    cancel_binding = secrets.token_hex(16) if managed else None

    sig_r, sig_w = os.pipe()
    os.set_blocking(sig_r, False)
    os.set_blocking(sig_w, False)
    os.set_blocking(death_fd, False)

    def _on_sigusr1(_signum, _frame):
        try:
            os.write(sig_w, b"U")
        except OSError:
            pass

    def _on_sigterm(_signum, _frame):
        try:
            os.write(sig_w, b"T")
        except OSError:
            pass

    signal.signal(signal.SIGUSR1, _on_sigusr1)
    signal.signal(signal.SIGTERM, _on_sigterm)
    signal.signal(signal.SIGINT, _on_sigterm)

    supervisor_pid = os.getpid()
    supervisor_identity = probe_process_identity(supervisor_pid)

    # Pre-register supervisor ownership before spawning the gated child process.
    owner_record = {
        "job_id": job_id,
        "project": project,
        "task": task,
        "tool_name": tool_name,
        "command": command,
        "cwd": cwd,
        "artifacts": artifacts,
        "started_at": started_at,
        "runtime_dir": str(runtime_dir),
        "history_path": str(history_path),
        "audit_db_path": str(audit_db_path) if audit_db_path is not None else None,
        "mcp_pid": mcp_pid,
        "mcp_identity": mcp_identity,
        "supervisor_pid": supervisor_pid,
        "supervisor_identity": supervisor_identity,
        "task_pid": None,
        "task_identity": None,
    }
    meta = {
        "job_id": job_id,
        "project": project,
        "checkout": cwd,
        "task": task,
        "state": "starting",
        "launch_instance": spec.get("launch_instance"),
        "started_at": started_at,
        "timeout_seconds": timeout_seconds,
        "artifacts": artifacts,
        "pid": None,
        "task_identity": None,
        "supervisor_pid": supervisor_pid,
        "supervisor_identity": supervisor_identity,
        "runtime_dir": str(runtime_dir),
    }

    if managed:
        details = {
            "lifecycle": MANAGED_JOB, "task_fingerprint": spec["task_fingerprint"],
            "cancel_binding": cancel_binding,
        }
        owner_record.update(details)
        meta.update(details)

    proc = None
    drain_thread = None
    done_r, done_w = os.pipe()
    os.set_blocking(done_r, False)
    gate_r, gate_w = os.pipe()

    def _close_fd(fd: int) -> int:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        return -1

    def _close_fds() -> None:
        nonlocal death_fd, sig_r, sig_w, done_r, done_w, ack_fd, gate_r, gate_w
        death_fd = _close_fd(death_fd)
        sig_r = _close_fd(sig_r)
        sig_w = _close_fd(sig_w)
        done_r = _close_fd(done_r)
        done_w = _close_fd(done_w)
        ack_fd = _close_fd(ack_fd)
        gate_r = _close_fd(gate_r)
        gate_w = _close_fd(gate_w)

    try:
        _write_json_atomic(owner_path, owner_record)
        _write_json_atomic(history_path, meta)

        gate_argv = [sys.executable, "-c", _GATE_CODE, str(gate_r), *argv]
        if max_log_bytes is None:
            with log_path.open("xb") as out:
                if os.name != "nt":
                    os.chmod(log_path, 0o600)
                proc = subprocess.Popen(
                    gate_argv,
                    cwd=cwd,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=out,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                    pass_fds=(gate_r,),
                )
        else:
            proc = subprocess.Popen(
                gate_argv,
                cwd=cwd,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                pass_fds=(gate_r,),
            )
            drain_thread = threading.Thread(
                target=_drain_pipe_to_log,
                args=(proc.stdout, log_path, int(max_log_bytes)) + ((True,) if managed else ()),
                daemon=True,
            )
            drain_thread.start()

        gate_r = _close_fd(gate_r)

        task_identity = probe_process_identity(proc.pid)
        if task_identity is None or proc.poll() is not None:
            raise RuntimeError("Task process exited or identity could not be verified before registration")

        owner_record["task_pid"] = proc.pid
        owner_record["task_identity"] = task_identity
        _write_json_atomic(owner_path, owner_record)

        meta["pid"] = proc.pid
        meta["task_identity"] = task_identity
        _write_json_atomic(history_path, meta)
    except BaseException as exc:
        reg_err = format_controlled_tool_error(exc, known_paths=known_paths)
        gate_r = _close_fd(gate_r)
        gate_w = _close_fd(gate_w)
        cleanup_err: str | None = None
        if proc is not None:
            try:
                stop_session(proc)
            except Exception as stop_exc:
                cleanup_err = format_controlled_tool_error(stop_exc, known_paths=known_paths)
        if drain_thread is not None:
            drain_thread.join(timeout=2)
        if managed:
            # A registration failure may have left only partial ownership.
            # Do not destroy the evidence or claim a terminal result.
            _send_ready(ready_fd, {"ok": False, "error": reg_err})
            _close_fds()
            return 1
        if cleanup_err is None:
            try:
                if runtime_dir.exists():
                    shutil.rmtree(runtime_dir)
            except OSError as rm_exc:
                cleanup_err = format_controlled_tool_error(rm_exc, known_paths=known_paths)

        finished_at = time.time()
        exit_code = proc.returncode if proc is not None else None
        failed_state = "cleanup_unverified" if cleanup_err is not None else "error"
        existing_state, existing_exit, existing_fin = _resolve_existing_terminal(
            audit_db_path,
            audit_max_rows=audit_max_rows,
            history_path=history_path,
            job_id=job_id,
            expected=(failed_state, exit_code),
        )
        if existing_state == "unknown":
            meta.update(state="unknown", exit_code=None, terminal_conflict=True)
            _write_json_atomic(history_path, meta)
            _send_ready(ready_fd, {"ok": False, "error": reg_err})
            _close_fds()
            return 1
        final_state = existing_state or failed_state
        exit_code = existing_exit if existing_state is not None else exit_code
        finished_at = existing_fin if (existing_state is not None and existing_fin is not None) else finished_at
        meta.update(
            state=final_state,
            finished_at=finished_at,
            exit_code=exit_code,
        )
        if cleanup_err is not None:
            meta["cleanup_error"] = cleanup_err
        try:
            _write_json_atomic(history_path, meta)
        except OSError:
            pass
        _record_terminal_audit(
            audit_db_path,
            audit_max_rows=audit_max_rows,
            tool_name=tool_name,
            project=project,
            task=task,
            job_id=job_id,
            command=command,
            cwd=cwd,
            pid=proc.pid if proc is not None else None,
            started_at=started_at,
            finished_at=finished_at,
            exit_code=exit_code,
            cleanup_error=cleanup_err or reg_err,
            final_state=final_state,
            known_paths=known_paths,
        )
        _send_ready(ready_fd, {"ok": False, "error": reg_err})
        _close_fds()
        return 1

    # Anchor the task budget before the parent is told it can acknowledge.
    # Scheduling a waiter or verifying the audit cannot restart this budget.
    deadline = time.monotonic() + timeout_seconds
    _send_ready(
        ready_fd,
        {
            "ok": True,
            "pid": proc.pid,
            "task_identity": task_identity,
            "supervisor_pid": supervisor_pid,
            "supervisor_identity": supervisor_identity,
        },
    )

    def _wait_proc() -> None:
        try:
            proc.wait()
        finally:
            try:
                os.write(done_w, b"D")
            except OSError:
                pass

    waiter = threading.Thread(target=_wait_proc, daemon=True)
    waiter.start()

    reason: str | None = None
    ack_error: str | None = None
    timed_out = False
    cleanup_error: str | None = None

    try:
        ack_status = _wait_for_ack(
            ack_fd,
            death_fd,
            sig_r,
            gate_w=gate_w,
            timeout=ack_timeout,
            absolute_deadline=deadline,
            audit_db_path=audit_db_path,
            audit_max_rows=audit_max_rows,
            job_id=job_id,
        )
        # Close ack_fd immediately so any late ACK from MCP hits EPIPE and is never accepted.
        ack_fd = _close_fd(ack_fd)

        if ack_status != "ack":
            # Never release the startup gate; closing gate_w causes child to exit before execvp.
            gate_w = _close_fd(gate_w)
            if ack_status == "cancelled":
                reason = "cancelled"
            elif ack_status in ("interrupted", "disconnected"):
                reason = "interrupted"
            else:
                reason = "error"
                ack_error = f"Task start aborted: supervisor ACK {ack_status}"
        else:
            gate_w = _close_fd(gate_w)
            meta["state"] = "running"
            meta["released_at"] = time.time()
            try:
                _write_json_atomic(history_path, meta)
            except OSError:
                # The gate is open. Keep supervising through timeout even if disk is full.
                _LOGGER.warning("Unable to persist task release")

            while True:
                remaining = max(0.0, deadline - time.monotonic())
                if remaining <= 0:
                    timed_out = True
                    reason = reason or "timed_out"
                    break
                wait_fds = [sig_r, done_r] + ([death_fd] if death_fd >= 0 else [])
                readable, _, _ = select.select(wait_fds, [], [], min(remaining, 0.2) if managed else remaining)
                if not readable and not managed:
                    timed_out = True
                    reason = reason or "timed_out"
                    break
                if done_r in readable:
                    break
                if managed and time.monotonic() >= deadline:
                    timed_out = True
                    reason = "timed_out"
                    break
                if sig_r in readable:
                    try:
                        sig_bytes = os.read(sig_r, 64)
                    except BlockingIOError:
                        sig_bytes = b""
                    if b"U" in sig_bytes:
                        reason = reason or "cancelled"
                        break
                    if b"T" in sig_bytes:
                        meta["stop_event"] = "signal"
                        reason = reason or "interrupted"
                        break
                if death_fd in readable:
                    try:
                        chunk = os.read(death_fd, 1024)
                    except BlockingIOError:
                        chunk = b"x"
                    if chunk == b"":
                        if managed:
                            death_fd = _close_fd(death_fd)
                            meta["parent_eof_at"] = time.time()
                            try:
                                _write_json_atomic(history_path, meta)
                            except OSError:
                                _LOGGER.warning("Unable to persist managed parent EOF")
                        else:
                            meta["stop_event"] = "parent_eof"
                            reason = reason or "interrupted"
                            break
                if managed and _read_json_dict(managed_stop) == {
                    "job_id": job_id, "cancel_binding": cancel_binding,
                }:
                    reason = reason or "cancelled"
                    break
    finally:
        gate_w = _close_fd(gate_w)
        if timed_out or reason is not None or cleanup_session_on_exit:
            try:
                stop_session(proc)
            except Exception as exc:
                cleanup_error = format_controlled_tool_error(exc, known_paths=known_paths)
                _LOGGER.error("Supervisor session cleanup failed for job %s: %s", job_id, cleanup_error)

        waiter.join(timeout=2)
        if drain_thread is not None:
            drain_thread.join(timeout=2)

        finished_at = time.time()
        exit_code = proc.returncode
        computed_state = reason or ("succeeded" if exit_code == 0 else "failed")
        if cleanup_error is not None:
            computed_state = "cleanup_unverified"

        def conflicting_history() -> bool:
            state, _, _ = _resolve_existing_terminal(
                audit_db_path, audit_max_rows=audit_max_rows, history_path=history_path, job_id=job_id,
                expected=(computed_state, exit_code),
            )
            return state == "unknown"

        def quarantine() -> None:
            if not managed:
                meta.update(state="unknown", exit_code=None, terminal_conflict=True)
                meta.pop("finished_at", None)
                _write_json_atomic(history_path, meta)
            _LOGGER.error("Conflicting terminal task evidence; preserving the audit")

        if managed:
            try:
                if (cleanup_error is not None or type(exit_code) is not int or audit_db_path is None
                        or session_has_live_processes(proc.pid)):
                    raise RuntimeError("Task exit and session cleanup could not be established.")
                from .managed_cleanup import persist_receipt, remove_receipted_directory
                from .managed_completion import CompletionConflict, audit_snapshot
                from .managed_jobs import ManagedJobs

                jobs = ManagedJobs(audit_db_path.parent)
                if jobs.finalization_guarded(job_id):
                    raise RuntimeError("Managed completion is already sealed or quarantined.")
                receipt = persist_receipt(jobs, meta, runtime_dir, state=computed_state,
                                          finished_at=finished_at, exit_code=exit_code, witness="direct_wait")
                try:
                    # Reject duplicate terminals, not only a conflicting first row.
                    audit_snapshot(jobs, job_id)
                    if conflicting_history():
                        raise CompletionConflict("Conflicting terminal task evidence; preserving receipt and runtime.")
                except CompletionConflict:
                    jobs.quarantine_completion(job_id)
                    raise
                if jobs.finalization_guarded(job_id):
                    raise RuntimeError("Managed completion was quarantined during cleanup.")
                remove_receipted_directory(jobs, meta, runtime_dir, receipt)
            except Exception as exc:
                # The durable receipt, if written, is safe to reuse. Otherwise
                # preserve the directory; never poison recovery with a terminal row.
                _LOGGER.error("Managed finalization pending: %s",
                              format_controlled_tool_error(exc, known_paths=known_paths))
                _close_fds()
                return 1
        elif conflicting_history():
            quarantine()
            _close_fds()
            return 1
        elif cleanup_error is None:
            try:
                if runtime_dir.exists():
                    shutil.rmtree(runtime_dir)
            except OSError as exc:
                cleanup_error = format_controlled_tool_error(exc, known_paths=known_paths)
                _LOGGER.error("Supervisor runtime dir removal failed for job %s: %s", job_id, cleanup_error)
        if cleanup_error is not None:
            computed_state = "cleanup_unverified"

        if conflicting_history():
            if managed:
                jobs.quarantine_completion(job_id)
            quarantine()
            _close_fds()
            return 1
        if managed and jobs.finalization_guarded(job_id):
            _close_fds()
            return 1
        final_state = computed_state

        meta.update(
            state=final_state,
            finished_at=finished_at,
            exit_code=exit_code,
        )
        if cleanup_error is not None:
            meta["cleanup_error"] = cleanup_error

        _record_terminal_audit(
            audit_db_path,
            audit_max_rows=audit_max_rows,
            tool_name=tool_name,
            project=project,
            task=task,
            job_id=job_id,
            command=command,
            cwd=cwd,
            pid=proc.pid,
            started_at=started_at,
            finished_at=finished_at,
            exit_code=exit_code,
            cleanup_error=cleanup_error,
            final_state=final_state,
            known_paths=known_paths,
            reason_note=ack_error,
        )
        _write_json_atomic(history_path, meta)
        if managed:
            try:
                jobs.reconcile_audit(job_id)
            except Exception as exc:
                # Both original records remain available for owner recovery, if
                # they have not since rotated. Never infer completion without them.
                _LOGGER.error("Unable to seal managed completion for job %s: %s",
                              job_id, format_controlled_tool_error(exc, known_paths=known_paths))
        _close_fds()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="gemini-bridge-task-supervisor")
    parser.add_argument("--death-fd", type=int, required=True)
    parser.add_argument("--ready-fd", type=int, required=True)
    parser.add_argument("--ack-fd", type=int, default=-1)
    args = parser.parse_args(argv)
    return run_supervisor(args.death_fd, args.ready_fd, args.ack_fd)


if __name__ == "__main__":
    raise SystemExit(main())
