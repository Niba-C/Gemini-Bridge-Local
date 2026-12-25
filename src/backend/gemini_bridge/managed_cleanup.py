"""Durable clean-exit receipts for the owner-only managed experiment."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
import re
import shutil
import sqlite3
import stat
from pathlib import Path

from .audit import TERMINAL_TASK_STATUSES, terminal_exit_consistent


_SCHEMA = """CREATE TABLE IF NOT EXISTS managed_cleanup_receipts (
    job_id TEXT PRIMARY KEY,
    binding TEXT NOT NULL,
    receipt TEXT NOT NULL,
    FOREIGN KEY (job_id) REFERENCES requests(job_id)
)"""
_STATES = {"succeeded", "failed", "cancelled", "timed_out", "interrupted", "error"}


@dataclass(frozen=True)
class CleanupReceipt:
    binding: str
    directory_device: int
    directory_inode: int
    state: str
    finished_at: float
    exit_code: int | None
    witness: str


def _binding(meta: dict) -> str:
    token = meta.get("cancel_binding")
    if not isinstance(token, str) or not re.fullmatch(r"[0-9a-f]{32}", token):
        raise ValueError("Missing managed job generation.")
    for pid_key, identity_key in (("pid", "task_identity"), ("supervisor_pid", "supervisor_identity")):
        pid = meta.get(pid_key)
        identity = meta.get(identity_key)
        if type(pid) is not int or pid <= 0 or not isinstance(identity, dict) or identity.get("pid") != pid:
            raise ValueError("Missing process identity for cleanup.")
    return hashlib.sha256(json.dumps({
        k: meta.get(k) for k in ("job_id", "project", "task", "checkout", "task_fingerprint", "started_at",
                                "lifecycle", "launch_instance", "cancel_binding", "pid", "task_identity",
                                "supervisor_pid", "supervisor_identity", "runtime_dir")
    }, separators=(",", ":"), sort_keys=True).encode()).hexdigest()


def _valid_outcome(receipt: CleanupReceipt) -> bool:
    if type(receipt.finished_at) not in (float, int) or not 0 < receipt.finished_at < float("inf"):
        return False
    if receipt.witness == "observed_absent":
        return receipt.state == "interrupted" and receipt.exit_code is None
    if receipt.witness != "direct_wait" or receipt.state not in _STATES or type(receipt.exit_code) is not int:
        return False
    return (receipt.state != "succeeded" or receipt.exit_code == 0) and (
        receipt.state != "failed" or receipt.exit_code != 0
    )


def _prepare_receipt(
    jobs, meta: dict, runtime: Path, *, state: str, finished_at: float,
    exit_code: int | None, witness: str,
) -> CleanupReceipt:
    """Build a valid exit receipt with intact matching ownership; caller attests actual exit."""
    job_id = meta["job_id"]
    if not jobs.matches_history(job_id, meta) or not _runtime_path(jobs, meta, runtime):
        raise PermissionError("Cleanup evidence does not match the managed request.")
    jobs._verify_mode(runtime, stat.S_ISDIR, "runtime directory")
    owner_path = runtime / ".owner.json"
    jobs._verify_mode(owner_path, stat.S_ISREG, "task ownership record")
    owner = json.loads(owner_path.read_text(encoding="utf-8"))
    if (not isinstance(owner, dict) or owner.get("runtime_dir") != str(runtime)
            or owner.get("history_path") != str(jobs.root / "task-history" / (job_id + ".json"))
            or owner.get("cwd") != meta.get("checkout") or owner.get("task_pid") != meta.get("pid")
            or any(owner.get(k) != meta.get(k) for k in (
                "job_id", "project", "task", "task_fingerprint", "cancel_binding", "lifecycle",
                "supervisor_pid", "supervisor_identity", "task_identity",
            ))):
        raise PermissionError("Cleanup ownership no longer matches the registered generation.")
    info = runtime.lstat()
    receipt = CleanupReceipt(_binding(meta), info.st_dev, info.st_ino, state, finished_at, exit_code, witness)
    if not _valid_outcome(receipt) or (state == "succeeded" and not meta.get("released_at")):
        raise ValueError("Cleanup evidence does not establish the reported outcome.")
    return receipt


def _insert_receipt(db: sqlite3.Connection, job_id: str, receipt: CleanupReceipt) -> None:
    raw = json.dumps(asdict(receipt), sort_keys=True)
    db.execute(_SCHEMA)
    row = db.execute("SELECT receipt FROM managed_cleanup_receipts WHERE job_id=?", (job_id,)).fetchone()
    if row is not None:
        if row["receipt"] != raw:
            raise PermissionError("Refusing to replace cleanup evidence.")
    else:
        db.execute("INSERT INTO managed_cleanup_receipts VALUES (?, ?, ?)", (job_id, receipt.binding, raw))


def persist_receipt(
    jobs, meta: dict, runtime: Path, *, state: str, finished_at: float,
    exit_code: int | None, witness: str,
) -> CleanupReceipt:
    """Publish once in the current private ledger; the caller attests process exit."""
    receipt = _prepare_receipt(jobs, meta, runtime, state=state, finished_at=finished_at,
                               exit_code=exit_code, witness=witness)
    with jobs._connection(write=True) as db:
        _insert_receipt(db, meta["job_id"], receipt)
    return receipt

def read_bound_receipt(db: sqlite3.Connection, job_id: str, expected: str) -> CleanupReceipt | None:
    """Read the same validated receipt by its previously verified generation."""
    if not receipt_table_exists(db):
        return None
    row = db.execute("SELECT receipt FROM managed_cleanup_receipts WHERE job_id=? AND binding=?",
                     (job_id, expected)).fetchone()
    if row is None:
        return None
    try:
        receipt = CleanupReceipt(**json.loads(row["receipt"]))
        if (receipt.binding == expected and _valid_outcome(receipt)
                and type(receipt.directory_inode) is int and receipt.directory_inode > 0
                and type(receipt.directory_device) is int and receipt.directory_device >= 0):
            return receipt
    except (ValueError, TypeError):
        pass
    return None


def inspect_receipt(jobs, meta: dict) -> tuple[CleanupReceipt | None, bool]:
    """One snapshot: absent, present and invalid, or present and verified.

    I/O and SQLite errors propagate so lack of access isn't treated as a
    confirmed contradiction worth latching permanently.
    """
    job_id = meta.get("job_id")
    with jobs._connection() as db:
        db.execute("BEGIN")
        found = receipt_table_exists(db) and db.execute(
            "SELECT 1 FROM managed_cleanup_receipts WHERE job_id=?", (job_id,)).fetchone() is not None
        if not found:
            return None, False
        request = db.execute("SELECT * FROM requests WHERE owner_uid=? AND job_id=?",
                             (jobs.owner_uid, job_id)).fetchone()
        if request is None or not jobs._history_matches(request, meta, strict_io=True):
            return None, True
        try:
            expected = _binding(meta)
        except (ValueError, TypeError):
            return None, True
        return read_bound_receipt(db, job_id, expected), True


def get_receipt(jobs, meta: dict) -> CleanupReceipt | None:
    try:
        return inspect_receipt(jobs, meta)[0]
    except (sqlite3.Error, OSError, ValueError, KeyError, TypeError):
        return None


def _runtime_path(jobs, meta: dict, runtime: Path) -> bool:
    return (str(runtime) == meta.get("runtime_dir") and runtime.parent == jobs.root / ".runs"
            and re.fullmatch(r"run-[A-Za-z0-9_.-]+", runtime.name) is not None)


def remove_receipted_directory(jobs, meta: dict, runtime: Path, receipt: CleanupReceipt) -> None:
    """May resume an interrupted rmtree, but only against the same recorded inode."""
    if not _runtime_path(jobs, meta, runtime) or receipt.binding != _binding(meta):
        raise PermissionError("Unexpected managed cleanup target.")
    jobs._verify_mode(runtime.parent, stat.S_ISDIR, "runtime root")
    try:
        jobs._verify_mode(runtime, stat.S_ISDIR, "runtime directory")
        info = runtime.lstat()
    except FileNotFoundError:
        return
    if (info.st_dev, info.st_ino) != (receipt.directory_device, receipt.directory_inode):
        raise PermissionError("The managed runtime directory was replaced.")
    shutil.rmtree(runtime)


def receipt_table_exists(db: sqlite3.Connection) -> bool:
    return db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='managed_cleanup_receipts'"
    ).fetchone() is not None


def receipt_conflicts(receipt: CleanupReceipt, history: dict | None, audit: dict | None) -> bool:
    """Check each copy independently. A missing copy can be repaired."""
    expected = receipt.state, receipt.exit_code
    if history and history.get("state") in TERMINAL_TASK_STATUSES:
        pair = history.get("state"), history.get("exit_code")
        if not terminal_exit_consistent(*pair) or pair != expected:
            return True
    if audit is not None:
        pair = audit.get("status"), audit.get("exit_code")
        if not terminal_exit_consistent(*pair) or pair != expected:
            return True
    return False
