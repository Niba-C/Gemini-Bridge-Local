"""Compact, private Phase 6D proof insulated from diagnostic retention."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import errno
import hashlib
import json
import os
import re
import secrets
import sqlite3
import stat
import tempfile
import time
from pathlib import Path

from .audit import MAX_AUDIT_ROWS, TERMINAL_TASK_STATUSES, terminal_exit_consistent
from .managed_cleanup import _binding, read_bound_receipt
from .task_lifecycle import MANAGED_JOB

SCHEMA = """CREATE TABLE IF NOT EXISTS managed_completion_proofs (
    job_id TEXT PRIMARY KEY,
    proof TEXT NOT NULL,
    FOREIGN KEY (job_id) REFERENCES requests(job_id)
)"""
_QUARANTINE_SCHEMA = """CREATE TABLE IF NOT EXISTS managed_completion_quarantine (
    job_id TEXT PRIMARY KEY,
    FOREIGN KEY (job_id) REFERENCES requests(job_id)
)"""
_PROVEN = frozenset(TERMINAL_TASK_STATUSES) - {"cleanup_unverified"}
_RUNTIME = re.compile(r"run-[A-Za-z0-9_.-]{1,160}")
_DIGEST = re.compile(r"[0-9a-f]{64}")
# Leave margin inside the ledger's 5-second busy budget. SQLite IO has its own
# shorter busy timeout; these are not realtime guarantees against stalled OS IO.
_RESERVATION_BUDGET = 4.0
_AUDIT_BUSY_BUDGET = 1.0
_ORIGIN = ".managed-completion-origin"
_REQUEST_FIELDS = ("request_id", "owner_uid", "project", "task", "checkout_key", "fingerprint", "job_id", "submitted_at")


class CompletionConflict(ValueError):
    """Positive contradiction or malformed proof; not mere I/O unavailability."""


class ReservationUnavailable(RuntimeError):
    """The bounded batch could not verify the required evidence for new admission."""


def _digest(value) -> str:
    try:
        raw = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()
    except (TypeError, ValueError) as exc:
        raise CompletionConflict("Malformed managed completion evidence.") from exc


@dataclass(frozen=True)
class CompletionProof:
    request: str
    binding: str
    receipt: str
    runtime_name: str
    history_store: str
    history: str
    audit_store: str
    audit_id: int
    audit: str
    state: str
    exit_code: int | None
    finished_at: float

    def encode(self) -> str:
        return json.dumps(asdict(self), sort_keys=True, separators=(",", ":"), allow_nan=False)

    @classmethod
    def decode(cls, raw: str) -> CompletionProof:
        try:
            if not isinstance(raw, str) or len(raw) > 2048:
                raise ValueError
            proof = cls(**json.loads(raw))
            if (not all(isinstance(x, str) and _DIGEST.fullmatch(x)
                        for x in (proof.request, proof.binding, proof.receipt, proof.history_store,
                                  proof.history, proof.audit_store, proof.audit))
                    or not isinstance(proof.runtime_name, str) or not _RUNTIME.fullmatch(proof.runtime_name)
                    or type(proof.audit_id) is not int or proof.audit_id <= 0
                    or not isinstance(proof.state, str) or proof.state not in _PROVEN
                    or not terminal_exit_consistent(proof.state, proof.exit_code)
                    or type(proof.finished_at) not in (int, float)
                    or not 0 < proof.finished_at < float("inf")):
                raise ValueError
            return proof
        except (ValueError, TypeError) as exc:
            raise CompletionConflict("Invalid managed completion proof.") from exc


def _has_table(db: sqlite3.Connection, table: str) -> bool:
    return db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone() is not None


def stored(db: sqlite3.Connection, job_id: str) -> sqlite3.Row | None:
    if not _has_table(db, "managed_completion_proofs"):
        return None
    return db.execute("SELECT proof FROM managed_completion_proofs WHERE job_id=?", (job_id,)).fetchone()


def quarantined(db: sqlite3.Connection, job_id: str) -> bool:
    return _has_table(db, "managed_completion_quarantine") and db.execute(
        "SELECT 1 FROM managed_completion_quarantine WHERE job_id=?", (job_id,)).fetchone() is not None


def latch(db: sqlite3.Connection, job_id: str) -> None:
    db.execute(_QUARANTINE_SCHEMA)
    db.execute("INSERT OR IGNORE INTO managed_completion_quarantine (job_id) VALUES (?)", (job_id,))


def _history_store(jobs, folder: Path, *, create: bool = False, dir_fd: int | None = None) -> str:
    """Rotation does not remove this non-secret marker; an empty replacement is different."""
    marker = folder / _ORIGIN
    if dir_fd is None:
        jobs._verify_mode(folder, stat.S_ISDIR, "task history directory")
    else:
        assert not create  # Reservations inspect but never create an origin.
        _verify_history_fd(jobs, dir_fd)
    if create:
        try:
            marker.lstat()
        except FileNotFoundError:
            fd, raw = tempfile.mkstemp(prefix=".managed-origin-", dir=folder)
            temp = Path(raw)
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(secrets.token_hex(32).encode("ascii"))
                    stream.flush()
                    os.fsync(stream.fileno())
                try:
                    os.link(temp, marker, follow_symlinks=False)
                except FileExistsError:
                    pass  # Never replace an origin, even if it is suspicious.
            finally:
                temp.unlink(missing_ok=True)
        dfd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    try:
        fd = os.open(marker if dir_fd is None else _ORIGIN,
                     os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise CompletionConflict("Managed history store marker became a symlink.") from exc
        raise
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != jobs.owner_uid or info.st_mode & 0o077:
            raise CompletionConflict("Unsafe managed history store marker.")
        value = stream.read(65).decode("ascii", errors="replace")
    if not _DIGEST.fullmatch(value):
        raise CompletionConflict("Malformed managed history store marker.")
    directory = folder.lstat() if dir_fd is None else os.fstat(dir_fd)
    return _digest([value, directory.st_dev, directory.st_ino, getattr(directory, "st_birthtime", None)])


def _verify_history_fd(jobs, dir_fd: int) -> os.stat_result:
    info = os.fstat(dir_fd)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != jobs.owner_uid or info.st_mode & 0o077:
        raise PermissionError("The pinned task history directory must be private and owned by the local user.")
    return info


def _history(jobs, folder: Path, job_id: str, *, dir_fd: int | None = None) -> dict | None:
    member = job_id + ".json"
    try:
        handle = os.open(member if dir_fd is not None else folder / member,
                         os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
        with os.fdopen(handle, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != jobs.owner_uid or info.st_mode & 0o077:
                raise CompletionConflict("Unsafe retained task history.")
            raw = stream.read(1024 * 1024 + 1)
    except FileNotFoundError:
        if dir_fd is None:
            jobs._verify_mode(folder, stat.S_ISDIR, "task history directory")
        return None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise CompletionConflict("Retained history became a symlink.") from exc
        raise
    try:
        if len(raw) > 1024 * 1024:
            raise ValueError
        parsed = json.loads(raw)
    except ValueError as exc:
        raise CompletionConflict("Invalid retained task history.") from exc
    if not isinstance(parsed, dict):
        raise CompletionConflict("Invalid retained task history.")
    return parsed


def audit_snapshot(jobs, job_id: str) -> tuple[str, sqlite3.Row | None, int | None, sqlite3.Row | None]:
    path = jobs.root / "audit.sqlite3"
    jobs._verify_mode(path, stat.S_ISREG, "audit ledger")
    info = path.lstat()
    origin = _digest([info.st_dev, info.st_ino, getattr(info, "st_birthtime", None)])
    db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)
    try:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        args = ", ".join("?" for _ in TERMINAL_TASK_STATUSES)
        rows = db.execute(
            f"SELECT * FROM audit_log "
            f"WHERE job_id=? AND status IN ({args}) ORDER BY id LIMIT 2", (job_id, *TERMINAL_TASK_STATUSES),
        ).fetchall()
        if len(rows) > 1:
            raise CompletionConflict("More than one terminal audit row.")
        oldest = db.execute("SELECT MIN(id) FROM audit_log").fetchone()[0] if not rows else None
        started = db.execute("SELECT project_id, task_id, timestamp FROM audit_log WHERE job_id=? AND "
                             "status='started' ORDER BY id LIMIT 1", (job_id,)).fetchone() if not rows else None
        after = path.lstat()
        if (after.st_dev, after.st_ino) != (info.st_dev, info.st_ino):
            raise OSError("Audit storage changed during verification.")
        return origin, rows[0] if rows else None, oldest, started
    finally:
        db.close()


def _stamp(info: os.stat_result, *, contents: bool = False) -> tuple:
    stamp = (info.st_dev, info.st_ino, getattr(info, "st_birthtime", None), info.st_uid, info.st_mode)
    return stamp + ((info.st_size, info.st_mtime_ns, info.st_ctime_ns) if contents else ())


def _store_stamp(path: Path, *, contents: bool = False) -> tuple:
    return _stamp(path.lstat(), contents=contents)


class ReservationReview:
    """One bounded read-only audit view; never holds an audit read lock during the per-job scan."""

    def __init__(self, jobs):
        self.jobs = jobs
        self.deadline = time.monotonic() + _RESERVATION_BUDGET
        self.db: sqlite3.Connection | None = None
        self.history_fd: int | None = None
        self.origin_conflict: str | None = None
        self.folder = jobs.root / "task-history"
        self.marker = self.folder / _ORIGIN
        self.path = jobs.root / "audit.sqlite3"
        self.by_job: dict[str, list[sqlite3.Row]] = {}

    def check_budget(self) -> None:
        if time.monotonic() >= self.deadline:
            raise ReservationUnavailable("Managed evidence verification took too long; no job started.")

    def _identities(self) -> tuple:
        return (_store_stamp(self.folder), _store_stamp(self.marker, contents=True), _store_stamp(self.path))

    def _set_busy_timeout(self, db: sqlite3.Connection) -> None:
        self.check_budget()
        ms = int(1000 * min(_AUDIT_BUSY_BUDGET, max(0.0, self.deadline - time.monotonic())))
        db.execute(f"PRAGMA busy_timeout={ms}")

    def _read(self) -> None:
        self.check_budget()
        try:
            self.original = self._identities()
            self.history_fd = os.open(self.folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            if _stamp(_verify_history_fd(self.jobs, self.history_fd)) != self.original[0]:
                raise ReservationUnavailable("Managed history directory changed; no job started.")
            self.history_store = _history_store(self.jobs, self.folder, dir_fd=self.history_fd)
            self.jobs._verify_mode(self.path, stat.S_ISREG, "audit ledger")
            info = self.path.lstat()
            self.audit_store = _digest([info.st_dev, info.st_ino, getattr(info, "st_birthtime", None)])
            db = sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True, isolation_level=None,
                                 timeout=_AUDIT_BUSY_BUDGET)
            self.db = db
            db.row_factory = sqlite3.Row
            self._set_busy_timeout(db)
            db.set_progress_handler(lambda: time.monotonic() >= self.deadline, 512)
            self.version = db.execute("PRAGMA data_version").fetchone()[0]
            db.execute("BEGIN")
            try:
                args = ", ".join("?" for _ in TERMINAL_TASK_STATUSES)
                rows = db.execute(
                    f"SELECT * FROM audit_log WHERE status IN ({args}) ORDER BY id LIMIT ?",
                    (*TERMINAL_TASK_STATUSES, MAX_AUDIT_ROWS + 1),
                ).fetchall()
                self.oldest = db.execute("SELECT MIN(id) FROM audit_log").fetchone()[0]
            finally:
                db.execute("ROLLBACK")
            if len(rows) > MAX_AUDIT_ROWS:
                raise ReservationUnavailable("Managed audit exceeds the bounded reservation view.")
            for row in rows:
                # Counting two is enough to reject any duplicate terminal and
                # retains bounded memory proportional to ordinary audit retention.
                entries = self.by_job.setdefault(row["job_id"], [])
                if len(entries) < 2:
                    entries.append(row)
            self.verify_unchanged()
        except CompletionConflict as exc:
            # A positively malformed origin differs from temporary inability
            # to read it. Bind the observation to proofs actually checked.
            self.origin_conflict = str(exc)
            raise
        except (OSError, ValueError, sqlite3.Error) as exc:
            raise ReservationUnavailable("Managed completion evidence is unavailable; no job started.") from exc

    def evidence(self, job_id: str) -> tuple[str, str, sqlite3.Row | None, int | None]:
        self.check_budget()
        if self.origin_conflict is not None:
            raise CompletionConflict(self.origin_conflict)
        if self.db is None:
            self._read()
        rows = self.by_job.get(job_id, ())
        if len(rows) > 1:
            raise CompletionConflict("More than one terminal audit row.")
        return self.history_store, self.audit_store, rows[0] if rows else None, self.oldest

    def verify_unchanged(self) -> None:
        self.check_budget()
        if self.origin_conflict is not None:
            raise ReservationUnavailable("Managed history evidence is unsafe; no job started.")
        if self.db is None:
            return
        try:
            self._set_busy_timeout(self.db)
            version = self.db.execute("PRAGMA data_version").fetchone()[0]
            identities = self._identities()
        except (OSError, sqlite3.Error) as exc:
            raise ReservationUnavailable("Managed completion evidence is unavailable; no job started.") from exc
        self.check_budget()
        if version != self.version or identities != self.original:
            raise ReservationUnavailable("Managed completion evidence changed; no job started.")

    def close(self) -> None:
        try:
            if self.db is not None:
                self.db.close()
        finally:
            if self.history_fd is not None:
                os.close(self.history_fd)


def _audit_digest(row: sqlite3.Row, request: sqlite3.Row, state: str, exit_code: int | None) -> str:
    if (row["job_id"] != request["job_id"] or row["project_id"] != request["project"]
            or row["task_id"] != request["task"] or (row["status"], row["exit_code"]) != (state, exit_code)
            or not terminal_exit_consistent(row["status"], row["exit_code"])
            or not isinstance(row["timestamp"], (int, float))
            or not request["submitted_at"] <= row["timestamp"] < float("inf")):
        raise CompletionConflict("Terminal audit disagrees with managed completion.")
    return _digest(dict(row))


def _history_binding(jobs, request: sqlite3.Row, history: dict) -> tuple[str, str]:
    path = history.get("runtime_dir")
    if (history.get("lifecycle") != MANAGED_JOB or not isinstance(path, str)
            or not jobs._history_matches(request, history, strict_io=True)):
        raise CompletionConflict("Task history no longer matches the request.")
    runtime = Path(path)
    if runtime.parent != jobs.root / ".runs" or not _RUNTIME.fullmatch(runtime.name):
        raise CompletionConflict("Unexpected managed runtime.")
    try:
        return runtime.name, _binding(history)
    except (ValueError, TypeError) as exc:
        raise CompletionConflict("Invalid managed generation.") from exc


def evaluate(
    jobs, db: sqlite3.Connection, request: sqlite3.Row, proof: CompletionProof | None = None, *,
    reservation: ReservationReview | None = None,
) -> CompletionProof | None:
    """Check original evidence when sealing, or surviving projections once sealed."""
    job_id = request["job_id"]
    request_digest = _digest([request[k] for k in _REQUEST_FIELDS])
    folder = jobs.root / "task-history"
    if reservation is None:
        jobs._verify_mode(folder, stat.S_ISDIR, "task history directory")
        origin = folder.lstat()
        history_store = _history_store(jobs, folder) if proof is not None else None
        history = _history(jobs, folder, job_id)
        audit_store, audit, oldest, _ = audit_snapshot(jobs, job_id)
    else:
        # New reservations validate existing seals, never create them. The
        # shared view verifies physical store identity again before admission.
        assert proof is not None
        history_store, audit_store, audit, oldest = reservation.evidence(job_id)
        assert reservation.history_fd is not None
        # An unbound pathname ENOENT could mean the whole directory moved,
        # not that a member rotated. Read from the pinned original directory.
        history = _history(jobs, folder, job_id, dir_fd=reservation.history_fd)
    if proof is None:
        if history is None or audit is None:
            return None
        if history.get("state") not in TERMINAL_TASK_STATUSES:
            return None
        runtime_name, binding = _history_binding(jobs, request, history)
    else:
        runtime_name, binding = proof.runtime_name, proof.binding
        if proof.request != request_digest or (proof.history_store, proof.audit_store) != (history_store, audit_store):
            raise CompletionConflict("Managed completion does not belong to this request or its stores.")
        if audit is None and (oldest is None or oldest <= proof.audit_id):
            raise CompletionConflict("Audit row absence is not consistent with oldest-first retention.")
        if history is not None and _history_binding(jobs, request, history) != (runtime_name, binding):
            raise CompletionConflict("Retained history belongs to another generation.")

    receipt = read_bound_receipt(db, job_id, binding)
    if receipt is None:
        if proof is not None:
            raise CompletionConflict("Managed completion lost its exit receipt.")
        return None
    state, exit_code, finished_at = receipt.state, receipt.exit_code, receipt.finished_at
    receipt_digest = _digest(asdict(receipt))
    if (state not in _PROVEN or finished_at < request["submitted_at"]
            or (proof is not None and (proof.state, proof.exit_code, proof.finished_at, proof.receipt)
                != (state, exit_code, finished_at, receipt_digest))
            or (request["finished_at"] is not None
                and (request["state"], request["exit_code"], request["finished_at"]) != (state, exit_code, finished_at))
            or (proof is not None and request["finished_at"] is None)):
        raise CompletionConflict("Ledger and exit evidence disagree.")

    if history is not None and (
        (history.get("state"), history.get("exit_code"), history.get("finished_at")) != (state, exit_code, finished_at)
        or not terminal_exit_consistent(history.get("state"), history.get("exit_code"))
        or (state == "succeeded" and not history.get("released_at"))
    ):
        raise CompletionConflict("Retained history disagrees with the exit receipt.")
    history_digest = _digest(history) if history is not None else None
    audit_digest = None if audit is None else _audit_digest(audit, request, state, exit_code)
    if proof is not None:
        if history_digest is not None and proof.history != history_digest:
            raise CompletionConflict("Terminal history record was replaced or changed.")
        if audit_digest is not None and proof.audit != audit_digest:
            raise CompletionConflict("Terminal audit record was replaced or changed.")

    runs = jobs.root / ".runs"
    jobs._verify_mode(runs, stat.S_ISDIR, "runtime root")
    try:
        (runs / runtime_name).lstat()
    except FileNotFoundError:
        jobs._verify_mode(runs, stat.S_ISDIR, "runtime root")
    else:
        # Before sealing this can be a recoverable cut before directory removal.
        if proof is not None:
            raise CompletionConflict("A sealed runtime directory has reappeared.")
        return None

    if reservation is None:
        history_store = _history_store(jobs, folder, create=proof is None)
        after = folder.lstat()
        if (after.st_ino, after.st_dev) != (origin.st_ino, origin.st_dev):
            raise OSError("History directory changed during verification.")
    if proof is not None:
        if history_store != proof.history_store:
            raise CompletionConflict("Managed history store changed.")
        return proof
    assert audit is not None and audit_digest is not None and history_digest is not None
    return CompletionProof(request_digest, binding, receipt_digest, runtime_name, history_store,
                           history_digest, audit_store, audit["id"], audit_digest, state, exit_code, finished_at)
