"""6D experiment: a local ledger, not an authority to execute a process.

Use after the existing authorization check inside the isolated lab. The lab
launcher must supply a stable request identifier; missing IDs must fail closed.
No CLI, HTTP or MCP tool in the production bridge constructs this store.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, replace
import hashlib
import os
from pathlib import Path
import re
import sqlite3
import stat
import time
from typing import Iterator

from .audit import terminal_exit_consistent
from . import managed_completion as completion


# Hard limit for this experiment, uniform across launchers sharing the ledger.
_MAX_ACTIVE = 3
_MAX_REQUESTS = 10_000
_ID = re.compile(r"[0-9a-f]{32}")
_COMPONENT = re.compile(r"[a-zA-Z0-9_-]{1,64}")
_FINGERPRINT = re.compile(r"[0-9a-f]{64}")
_JOB = re.compile(r"bridge-[0-9]{8}-[0-9a-f]{12}")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS requests (
    request_id TEXT PRIMARY KEY,
    owner_uid INTEGER NOT NULL,
    project TEXT NOT NULL,
    task TEXT NOT NULL,
    checkout_key TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    job_id TEXT NOT NULL UNIQUE,
    state TEXT NOT NULL,
    submitted_at REAL NOT NULL,
    finished_at REAL,
    exit_code INTEGER,
    supervision_lost_at REAL,
    residual_observed INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS active_managed_task
    ON requests (owner_uid, project, task, checkout_key) WHERE finished_at IS NULL;
"""


@dataclass(frozen=True)
class ManagedRequest:
    request_id: str
    project: str
    task: str
    job_id: str
    state: str
    submitted_at: float
    finished_at: float | None
    exit_code: int | None
    supervision_lost_at: float | None
    residual_observed: int


@dataclass(frozen=True)
class Reservation:
    request: ManagedRequest
    # Only the transaction that inserted a request may invoke the launch path.
    created: bool


class ManagedCapacityError(RuntimeError):
    pass


class ManagedActiveError(RuntimeError):
    def __init__(self, job_id: str):
        self.job_id = job_id
        super().__init__("An existing managed job occupies this task slot; query that job instead.")


class ManagedJobs:
    def __init__(self, root: Path, *, initialize: bool = False):
        # The existing owner-private state directory is part of the identity and
        # authorization boundary. Do not accept a file path supplied by a model.
        if os.name != "posix":
            raise PermissionError("The managed job ledger needs a private POSIX lab directory.")
        self.owner_uid = os.geteuid()
        root = Path(root)
        self._verify_mode(root, stat.S_ISDIR, "lab directory")
        self.root = root.resolve(strict=True)
        self.db_path = self.root / "managed-jobs.sqlite3"
        marker = self.root / ".managed-initialized"
        if initialize:
            # One-time owner setup. A missing or broken database in an existing
            # state directory is never recreated, since that would allow replay.
            flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW
            for path in (marker, self.db_path):
                fd = os.open(path, flags, 0o600)
                os.close(fd)
            with self._connection(write=True) as db:
                for statement in _SCHEMA.split(";"):
                    if statement.strip():
                        db.execute(statement)
                db.execute("PRAGMA user_version=1")
        self._verify_mode(marker, stat.S_ISREG, "managed initialization marker")
        self._verify_mode(self.db_path, stat.S_ISREG, "managed job ledger")
        with self._connection() as db:
            if db.execute("PRAGMA user_version").fetchone()[0] != 1:
                raise PermissionError("The managed job ledger is missing or incompatible; do not replay.")

    def _verify_mode(self, path: Path, check_type, label: str) -> None:
        info = path.lstat()
        if not check_type(info.st_mode) or info.st_uid != self.owner_uid or info.st_mode & 0o077:
            raise PermissionError(f"The {label} must be owned by the local user and private.")

    @contextmanager
    def _connection(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        mode = "rw" if write else "ro"
        db = sqlite3.connect(self.db_path.as_uri() + "?mode=" + mode, uri=True, isolation_level=None, timeout=5)
        db.row_factory = sqlite3.Row
        try:
            if write:
                db.execute("PRAGMA synchronous = FULL")
                db.execute("BEGIN IMMEDIATE")
            yield db
            if write:
                db.commit()
        except BaseException:
            if db.in_transaction:
                db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def _result(row: sqlite3.Row) -> ManagedRequest:
        return ManagedRequest(**{k: row[k] for k in ManagedRequest.__dataclass_fields__})

    @staticmethod
    def _valid(pattern: re.Pattern, s) -> bool:
        return isinstance(s, str) and pattern.fullmatch(s) is not None

    def _terminal_view(
        self, db: sqlite3.Connection, row: sqlite3.Row, *, latch: bool = False,
        review: completion.ReservationReview | None = None,
    ) -> ManagedRequest:
        current = self._result(row)
        held = completion.quarantined(db, current.job_id)
        saved = None if held else completion.stored(db, current.job_id)
        if not held and saved is None and current.finished_at is None and current.state in ("reserved", "running", "unknown"):
            return current
        if saved is not None:
            try:
                proof = completion.CompletionProof.decode(saved["proof"])
                verified = (completion.evaluate(self, db, row, proof) if review is None else
                            completion.evaluate(self, db, row, proof, reservation=review))
                if verified is not None:
                    return current
            except completion.CompletionConflict:
                if latch:
                    completion.latch(db, current.job_id)
            except (OSError, ValueError, sqlite3.Error):
                pass
        # A cache or a missing original proof is not authorization to run again.
        return replace(current, state="unknown", finished_at=None, exit_code=None)

    def cached_terminal_conflicts(self, job_id: str, expected: tuple[str, int | None]) -> bool:
        with self._connection() as ledger:
            cached = ledger.execute(
                "SELECT state, exit_code FROM requests WHERE job_id=? AND finished_at IS NOT NULL", (job_id,),
            ).fetchone()
        if cached is None:
            return False
        pair = cached["state"], cached["exit_code"]
        return not terminal_exit_consistent(*pair) or pair != expected

    def reserve(
        self, *, request_id: str, project: str, task: str, checkout: Path, fingerprint: str, job_id: str,
    ) -> Reservation:
        """Atomically reserve a job, dedupe retries, and enforce independent active limits.

        Caller already checked owner configuration/worktree/approval. Request ID
        isn't a credential and must not be created as a retry fallback. Completed
        request IDs remain permanently bound in this ledger; no implicit retention
        reset. The limit fails closed rather than deleting idempotency history.
        """
        if not self._valid(_ID, request_id):
            raise ValueError("A reliable launch request ID is required; do not infer or replace it on retry.")
        if not all(self._valid(_COMPONENT, s) for s in (project, task)):
            raise ValueError("Invalid registered task identity.")
        if not self._valid(_FINGERPRINT, fingerprint) or not self._valid(_JOB, job_id):
            raise ValueError("Invalid managed task binding.")
        if not checkout.is_absolute():
            raise ValueError("Checkout must be resolved by the owner registry.")
        checkout_key = hashlib.sha256(os.fsencode(checkout.resolve())).hexdigest()
        binding = (self.owner_uid, project, task, checkout_key, fingerprint)
        with self._connection(write=True) as db:
            result = self._reserve_locked(db, request_id, binding, job_id)
        # Commit any affirmative conflict latch even when denying this launch.
        if isinstance(result, (ManagedActiveError, ManagedCapacityError)):
            raise result
        return result

    def _reserve_locked(
        self, db: sqlite3.Connection, request_id: str, binding: tuple[int, str, str, str, str], job_id: str,
    ) -> Reservation | ManagedActiveError | ManagedCapacityError:
        row = db.execute("SELECT * FROM requests WHERE request_id = ?", (request_id,)).fetchone()
        if row:
            old_binding = tuple(row[k] for k in ("owner_uid", "project", "task", "checkout_key", "fingerprint"))
            if binding != old_binding:
                raise PermissionError("The launch request ID belongs to another task binding.")
            return Reservation(self._terminal_view(db, row, latch=True), created=False)

        current = db.execute(
            "SELECT job_id FROM requests WHERE owner_uid=? AND project=? AND task=? AND checkout_key=? "
            "AND finished_at IS NULL", binding[:4],
        ).fetchone()
        if current:
            # Don't bind the new request to the older active job. This is
            # separate from idempotency, and must not pretend it was launched.
            return ManagedActiveError(current["job_id"])
        active, total = db.execute("SELECT COUNT(*)-COUNT(finished_at), COUNT(*) FROM requests").fetchone()
        deny = "Managed job capacity reached; no job started."
        if active >= _MAX_ACTIVE or total >= _MAX_REQUESTS:
            # Same-ID replays and active matching slots were resolved above.
            # This path observes no historical evidence and never removes or
            # ignores any already-persisted contradiction to admit a task.
            return ManagedCapacityError(deny)
        review = completion.ReservationReview(self)
        try:
            rows = db.execute("SELECT * FROM requests WHERE finished_at IS NOT NULL")
            for row in rows:
                same_task = tuple(row[k] for k in ("owner_uid", "project", "task", "checkout_key")) == binding[:4]
                try:
                    review.check_budget()
                    confirmed = self._terminal_view(db, row, latch=True, review=review)
                except completion.ReservationUnavailable as exc:
                    if same_task:
                        return ManagedActiveError(row["job_id"])
                    return ManagedCapacityError(str(exc))
                if confirmed.finished_at is None:
                    if same_task:
                        return ManagedActiveError(row["job_id"])
                    active += 1
                    if active >= _MAX_ACTIVE:
                        return ManagedCapacityError(deny)
            try:
                review.verify_unchanged()
            except completion.ReservationUnavailable as exc:
                return ManagedCapacityError(str(exc))
        finally:
            review.close()
        db.execute(
            "INSERT INTO requests (request_id, owner_uid, project, task, checkout_key, fingerprint, job_id, "
            "state, submitted_at) VALUES (?, ?, ?, ?, ?, ?, ?, 'reserved', ?)",
            (request_id, *binding, job_id, time.time()),
        )
        row = db.execute("SELECT * FROM requests WHERE request_id = ?", (request_id,)).fetchone()
        return Reservation(self._result(row), created=True)

    def get(self, job_id: str) -> ManagedRequest | None:
        if not self._valid(_JOB, job_id):
            raise ValueError("Invalid managed job ID.")
        with self._connection() as db:
            db.execute("BEGIN")
            row = db.execute(
                "SELECT * FROM requests WHERE owner_uid=? AND job_id=?", (self.owner_uid, job_id),
            ).fetchone()
            return None if row is None else self._terminal_view(db, row)

    def _history_matches(self, row: sqlite3.Row, history: dict, *, strict_io: bool = False) -> bool:
        job_id = row["job_id"]
        checkout = history.get("checkout")
        if (history.get("job_id") != job_id or not isinstance(checkout, str)
                or not Path(checkout).is_absolute() or not self._valid(_COMPONENT, history.get("project"))
                or not self._valid(_COMPONENT, history.get("task"))
                or not self._valid(_FINGERPRINT, history.get("task_fingerprint"))):
            return False
        try:
            checkout_key = hashlib.sha256(os.fsencode(Path(checkout).resolve())).hexdigest()
        except ValueError:
            return False
        except (OSError, RuntimeError) as exc:
            if strict_io:
                raise OSError("Unable to verify checkout binding.") from exc
            return False
        return (row["owner_uid"], row["project"], row["task"], row["checkout_key"], row["fingerprint"]) == (
            self.owner_uid, history.get("project"), history.get("task"), checkout_key, history.get("task_fingerprint"),
        )

    def matches_history(self, job_id: str, history: dict) -> bool:
        """Check current owner, fixed task, checkout and configured lifecycle approval binding."""
        with self._connection() as db:
            row = db.execute("SELECT * FROM requests WHERE owner_uid=? AND job_id=?",
                             (self.owner_uid, job_id)).fetchone()
        return row is not None and self._history_matches(row, history)

    def completion_recorded(self, job_id: str) -> bool:
        with self._connection() as db:
            return completion.stored(db, job_id) is not None

    def finalization_guarded(self, job_id: str) -> bool:
        """Don't repair or touch a runtime after either a seal or a sticky contradiction."""
        with self._connection() as db:
            db.execute("BEGIN")
            return completion.quarantined(db, job_id) or completion.stored(db, job_id) is not None

    def quarantine_completion(self, job_id: str) -> None:
        with self._connection(write=True) as db:
            if db.execute("SELECT 1 FROM requests WHERE owner_uid=? AND job_id=?", (self.owner_uid, job_id)).fetchone():
                completion.latch(db, job_id)

    def pending(self) -> list[ManagedRequest]:
        with self._connection() as db:
            rows = db.execute(
                "SELECT * FROM requests WHERE owner_uid=? AND finished_at IS NULL ORDER BY submitted_at",
                (self.owner_uid,),
            ).fetchall()
            return [self._result(row) for row in rows]

    def record_supervision_loss(self, job_id: str, *, residual: bool) -> None:
        with self._connection(write=True) as db:
            db.execute(
                "UPDATE requests SET supervision_lost_at=COALESCE(supervision_lost_at, ?), "
                "residual_observed=MAX(residual_observed, ?) WHERE owner_uid=? AND job_id=? AND finished_at IS NULL",
                (time.time(), int(residual), self.owner_uid, job_id),
            )

    def recent(self, limit: int) -> list[ManagedRequest]:
        if type(limit) is not int or not 1 <= limit <= 20:
            raise ValueError("Choose between 1 and 20 managed jobs.")
        with self._connection() as db:
            rows = db.execute(
                "SELECT * FROM requests WHERE owner_uid=? ORDER BY submitted_at DESC, job_id DESC LIMIT ?",
                (self.owner_uid, limit),
            ).fetchall()
            return [self._result(row) for row in rows]

    def reconcile_audit(self, job_id: str) -> ManagedRequest | None:
        """Seal agreement once, or preserve uncertainty without freeing the slot."""
        with self._connection(write=True) as db:
            row = db.execute("SELECT * FROM requests WHERE owner_uid=? AND job_id=?",
                             (self.owner_uid, job_id)).fetchone()
            if row is None:
                return None
            if completion.quarantined(db, job_id) or completion.stored(db, job_id) is not None:
                return self._terminal_view(db, row, latch=True)
            try:
                proof = completion.evaluate(self, db, row)
            except completion.CompletionConflict:
                completion.latch(db, job_id)
                proof = None
            except (OSError, ValueError, sqlite3.Error):
                proof = None
            if proof is not None:
                db.execute(completion.SCHEMA)
                db.execute("INSERT INTO managed_completion_proofs (job_id, proof) VALUES (?, ?)",
                           (job_id, proof.encode()))
                db.execute("UPDATE requests SET state=?, finished_at=?, exit_code=? WHERE owner_uid=? AND job_id=?",
                           (proof.state, proof.finished_at, proof.exit_code, self.owner_uid, job_id))
            else:
                db.execute("UPDATE requests SET state='unknown' WHERE owner_uid=? AND job_id=? AND finished_at IS NULL",
                           (self.owner_uid, job_id))
        return self.get(job_id)
