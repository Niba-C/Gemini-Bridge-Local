"""Owner-only control and conservative recovery for the Phase 6D experiment."""
from __future__ import annotations

import asyncio
import os
from pathlib import Path
import re
import sqlite3
import stat
import time

from .audit import (
    AuditLogger, TERMINAL_TASK_STATUSES, format_safe_error, terminal_exit_consistent,
)
from .local_runtime import SessionCleanupError, session_has_live_processes, verify_process_identity
from .managed_jobs import ManagedJobs
from .managed_completion import CompletionConflict, audit_snapshot
from .managed_cleanup import (
    inspect_receipt, persist_receipt, receipt_conflicts, remove_receipted_directory,
)
from .platform_files import open_read
from .project_tasks import DEFAULT_MAX_LOG_BYTES, _finalize_task_record, _read_json_dict, write_record
from .task_lifecycle import MANAGED_JOB


class ManagedControl:
    """Uses one private state directory; does not depend on Gemini or project configuration."""

    def __init__(self, jobs: ManagedJobs):
        self.jobs = jobs
        self.root = jobs.root
        self.history = self.root / "task-history"
        self.runs = self.root / ".runs"
        self._audit_writer = None

    @property
    def audit(self) -> AuditLogger:
        # Local query entry points do not initialize or repair audit storage.
        # Only a caller explicitly performing a write may use this property.
        if self._audit_writer is None:
            self._audit_writer = AuditLogger(self.root / "audit.sqlite3")
        return self._audit_writer

    def _owned_json(self, path: Path) -> dict | None:
        try:
            self.jobs._verify_mode(path, stat.S_ISREG, "managed record")
        except (OSError, PermissionError):
            return None
        return _read_json_dict(path)

    def _binding(self, job_id: str) -> tuple[dict | None, Path | None, bool]:
        """Return matching ledger/history, validated runtime path, and owner agreement."""
        hist = self._owned_json(self.history / (job_id + ".json"))
        if hist is None or hist.get("lifecycle") != MANAGED_JOB or not self.jobs.matches_history(job_id, hist):
            return None, None, False
        rt = hist.get("runtime_dir")
        if not isinstance(rt, str):
            return hist, None, False
        runtime = Path(rt)
        if runtime.parent != self.runs or not re.fullmatch(r"run-[A-Za-z0-9_.-]+", runtime.name):
            return hist, None, False
        try:
            self.jobs._verify_mode(self.runs, stat.S_ISDIR, "runtime root")
            self.jobs._verify_mode(runtime, stat.S_ISDIR, "task runtime directory")
        except FileNotFoundError:
            return hist, runtime, False
        except (OSError, PermissionError):
            return hist, None, False
        owner = self._owned_json(runtime / ".owner.json")
        if not owner:
            return hist, runtime, False
        keys = ("job_id", "project", "task", "supervisor_pid", "supervisor_identity", "task_identity",
                "lifecycle", "task_fingerprint", "cancel_binding")
        same = (owner.get("task_pid") == hist.get("pid") and owner.get("cwd") == hist.get("checkout")
                and owner.get("runtime_dir") == str(runtime)
                and owner.get("history_path") == str(self.history / (job_id + ".json"))
                and all(owner.get(k) == hist.get(k) for k in keys))
        return hist, runtime, same

    @staticmethod
    def _identities(hist: dict) -> tuple[str, str]:
        pid = hist.get("pid")
        ident = hist.get("task_identity")
        task = (verify_process_identity(pid, ident)
                if type(pid) is int and isinstance(ident, dict) and ident.get("sid") == pid else "unverified")
        supervisor = verify_process_identity(hist.get("supervisor_pid"), hist.get("supervisor_identity"))
        return supervisor, task

    def status(self, job_id: str) -> dict:
        request = self.jobs.get(job_id)
        if request is None:
            raise ValueError("Unknown managed job_id.")
        status = {"job_id": job_id, "project": request.project, "task": request.task,
                  "state": "unknown", "lifecycle": MANAGED_JOB}
        if request.supervision_lost_at is not None:
            status["supervision_lost"] = True
        if request.residual_observed:
            status["verified_residual"] = True
        if request.finished_at is not None:
            return {**status, "state": request.state, "finished_at": request.finished_at,
                    "exit_code": request.exit_code}
        if self.jobs.finalization_guarded(job_id):
            return status
        hist, _, owned = self._binding(job_id)
        if hist is not None:
            sup, task = self._identities(hist)
            if owned and sup == task == "match" and hist.get("state") == "running" and hist.get("released_at"):
                return {**status, "state": "running"}
            if sup == "dead":
                status["supervision_lost"] = True
                if owned and task == "match":
                    status["verified_residual"] = True
        return status

    def list_recent(self, limit: int = 10) -> dict:
        return {"jobs": [{**self.status(row.job_id), "submitted_at": row.submitted_at}
                         for row in self.jobs.recent(limit)]}

    async def wait(self, job_id: str, wait_seconds: int = 4) -> dict:
        if type(wait_seconds) is not int or not 1 <= wait_seconds <= 8:
            raise ValueError("Wait must be between 1 and 8 seconds.")
        deadline = time.monotonic() + wait_seconds
        last = {"job_id": job_id, "state": "unknown", "lifecycle": MANAGED_JOB}
        while (remaining := deadline - time.monotonic()) > 0:
            try:
                last = await asyncio.wait_for(asyncio.to_thread(self.status, job_id), remaining)
            except TimeoutError:
                break
            if last["state"] in TERMINAL_TASK_STATUSES:
                return {**last, "wait_expired": False}
            await asyncio.sleep(max(0.0, min(0.2, deadline-time.monotonic())))
        return {**last, "wait_expired": True}

    def read_log(self, job_id: str, offset: int = 0, max_bytes: int = 4096) -> dict:
        """Return bounded sanitized complete lines and the next raw byte cursor."""
        if type(offset) is not int or not 0 <= offset <= DEFAULT_MAX_LOG_BYTES + 512:
            raise ValueError("Use a cursor returned by a previous log read.")
        if type(max_bytes) is not int or not 256 <= max_bytes <= 8192:
            raise ValueError("Log window must be between 256 and 8192 bytes.")
        state = self.status(job_id)["state"]
        result = {"job_id": job_id, "state": state, "text": "", "next_offset": offset,
                  "more": False, "incomplete_pending": False}
        path = self.history / (job_id + ".log")
        try:
            self.jobs._verify_mode(path, stat.S_ISREG, "task log")
            with os.fdopen(open_read(path), "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise PermissionError("Only a verified private task log may be read.")
                raw = stream.read(DEFAULT_MAX_LOG_BYTES + 513)
        except FileNotFoundError:
            return {**result, "log_available": False}
        if len(raw) > DEFAULT_MAX_LOG_BYTES + 512:
            raise ValueError("Task log exceeds its bounded size.")
        terminal = state in TERMINAL_TASK_STATUSES
        if offset > len(raw) or (offset and raw[offset-1:offset] != b"\n"
                                 and not (terminal and offset == len(raw))):
            raise ValueError("Use a cursor returned at a previous complete line.")
        hist, runtime, _ = self._binding(job_id)
        known = (str(self.root), str(runtime or ""), str(hist.get("checkout", "") if hist else ""))
        cursor = offset
        chunks: list[str] = []
        remaining = max_bytes
        while cursor < len(raw):
            nl = raw.find(b"\n", cursor)
            if nl < 0 and not terminal:
                break
            end = nl + 1 if nl >= 0 else len(raw)
            if end - cursor > 8192:
                cleaned = "[omitted oversized task log line]\n"
            else:
                line = raw[cursor:end].decode("utf-8", "replace")
                cleaned = format_safe_error(line, max_chars=8192, known_paths=known)
                if "[REDACTED_PATH]" in cleaned:
                    # Paths may contain spaces or have an appended component;
                    # do not emit a suffix of a redacted private path.
                    cleaned = "[REDACTED_PATH]"
                if nl >= 0:
                    cleaned += "\n"
                if len(cleaned.encode("utf-8")) > max_bytes:
                    cleaned = "[omitted oversized task log line]\n"
            size = len(cleaned.encode("utf-8"))
            if size > remaining:
                break
            chunks.append(cleaned)
            remaining -= size
            cursor = end
        return {**result, "text": "".join(chunks), "next_offset": cursor, "log_available": True,
                "more": cursor < len(raw) and (terminal or raw.find(b"\n", cursor) >= 0),
                "incomplete_pending": cursor < len(raw) and not terminal and raw.find(b"\n", cursor) < 0}

    def request_stop(self, job_id: str) -> dict:
        current = self.status(job_id)
        if current["state"] != "running":
            return {**current, "stop_requested": False}
        hist, runtime, owned = self._binding(job_id)
        if not owned or hist is None or runtime is None or self._identities(hist) != ("match", "match"):
            return {**self.status(job_id), "stop_requested": False}
        token = hist.get("cancel_binding")
        if not isinstance(token, str) or not re.fullmatch(r"[0-9a-f]{32}", token):
            return {**self.status(job_id), "stop_requested": False}
        try:
            # This requests cancellation, never sends a process signal. If the
            # supervisor finishes concurrently, its private directory disappears.
            write_record(runtime / ".managed-stop.json", {"job_id": job_id, "cancel_binding": token})
        except FileNotFoundError:
            return {**self.status(job_id), "stop_requested": False}
        return {**current, "stop_requested": True}

    def recover(self, job_id: str) -> dict:
        """Repair known outcomes. Never signal a detached PID, even when it matches."""
        import fcntl

        current = self.jobs.get(job_id)
        if current is None:
            raise ValueError("Unknown managed job_id.")
        with (self.root / ".managed-recovery.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            current = self.jobs.reconcile_audit(job_id)
            if current.finished_at is not None or self.jobs.finalization_guarded(job_id):
                return self.status(job_id)
            hist, runtime, owned = self._binding(job_id)
            if hist is None or runtime is None:
                return self.status(job_id)
            supervisor, task = self._identities(hist)
            if supervisor != "dead":
                return self.status(job_id)
            try:
                receipt, receipt_present = inspect_receipt(self.jobs, hist)
            except (OSError, sqlite3.Error):
                return self.status(job_id)
            if receipt is None and receipt_present:
                self.jobs.quarantine_completion(job_id)
                return self.status(job_id)
            if receipt is None:
                self.jobs.record_supervision_loss(job_id, residual=owned and task == "match")
            try:
                _, terminal_row, _, started_retained = audit_snapshot(self.jobs, job_id)
            except CompletionConflict:
                self.jobs.quarantine_completion(job_id)
                return self.status(job_id)
            except (OSError, ValueError, sqlite3.Error):
                return self.status(job_id)
            terminal = None if terminal_row is None else dict(terminal_row)
            # Oldest-first retention cannot remove a later terminal while the
            # earlier started row survives. If both vanished, don't simulate a
            # fresh terminal write: the first terminal may have rotated away.
            if terminal is None:
                if (started_retained is None
                        or (started_retained["project_id"], started_retained["task_id"]) != (hist["project"], hist["task"])
                        or type(started_retained["timestamp"]) not in (int, float)
                        or not current.submitted_at <= started_retained["timestamp"] < float("inf")):
                    return self.status(job_id)
            if terminal is not None and (
                terminal.get("project_id") != hist["project"] or terminal.get("task_id") != hist["task"]
                or terminal["status"] == "cleanup_unverified"
                or not terminal_exit_consistent(terminal["status"], terminal["exit_code"])
            ):
                self.jobs.quarantine_completion(job_id)
                return self.status(job_id)
            try:
                if receipt is None:
                    # Only intact ownership plus freshly established absence allows a new receipt.
                    # Absence of a receipt is not a trusted legacy marker.
                    if (not owned or terminal is not None or hist.get("state") in TERMINAL_TASK_STATUSES
                            or task != "dead" or session_has_live_processes(hist["pid"])):
                        return self.status(job_id)
                    receipt = persist_receipt(self.jobs, hist, runtime, state="interrupted",
                                              finished_at=time.time(), exit_code=None, witness="observed_absent")
                if receipt:
                    if (task == "match" or receipt_conflicts(receipt, hist, terminal)
                            or self.jobs.cached_terminal_conflicts(job_id, (receipt.state, receipt.exit_code))):
                        self.jobs.quarantine_completion(job_id)
                        return self.status(job_id)
                    if self.jobs.finalization_guarded(job_id):
                        return self.status(job_id)
                    remove_receipted_directory(self.jobs, hist, runtime, receipt)
            except (OSError, ValueError, SessionCleanupError, sqlite3.Error):
                return self.status(job_id)
            _finalize_task_record(
                history_path=self.history / (job_id + ".json"), meta=hist,
                terminal_proof=(receipt.state, receipt.exit_code) if receipt else None,
                final_state=receipt.state if receipt else "interrupted",
                finished_at=receipt.finished_at if receipt else time.time(),
                exit_code=receipt.exit_code if receipt else None, cleanup_error=None,
                audit_logger=self.audit, tool_name="managed_recovery", project_id=hist["project"],
                task_id=hist["task"], job_id=job_id, pid=hist.get("pid"), started_at=hist.get("started_at"),
                cwd=hist["checkout"], known_paths=(hist["checkout"], str(runtime)),
            )
            self.jobs.reconcile_audit(job_id)
            return self.status(job_id)
