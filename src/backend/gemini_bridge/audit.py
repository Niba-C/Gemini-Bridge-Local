"""Local SQLite audit logging for stdio MCP tools (Tier 2 & Tier 3)."""
from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MAX_AUDIT_ROWS = 5000
MAX_AUDIT_TEXT_CHARS = 4096
TERMINAL_TASK_STATUSES = (
    "succeeded",
    "failed",
    "cancelled",
    "timed_out",
    "interrupted",
    "cleanup_unverified",
    "error",
)

def terminal_exit_consistent(state: object, exit_code: object) -> bool:
    """Do not label an unobserved or nonzero exit successful."""
    if state not in TERMINAL_TASK_STATUSES or (exit_code is not None and type(exit_code) is not int):
        return False
    if state == "succeeded":
        return exit_code == 0
    if state == "failed":
        return exit_code != 0
    return True


_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # URLs with userinfo (http, https, ssh, git, ftp, etc.): scheme://user:pass@host -> scheme://[REDACTED]@host
    (re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)([^/\s:@]+:[^/\s@]+@)"), r"\1[REDACTED]@"),
    # Bearer / Basic / Token auth headers
    (re.compile(r"\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{6,}", re.IGNORECASE), r"\1 [REDACTED]"),
    # Common key=value or key:value secrets
    (
        re.compile(
            r"(?i)\b([A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|ACCESS_KEY|AUTH_KEY|CREDENTIAL|PRIVATE_KEY|COOKIE)[A-Z0-9_]*)\s*([=:])\s*(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)"
        ),
        r"\1\2[REDACTED]",
    ),
    # CLI flags like --token xxx, --password=xxx, --api-key=xxx, --access-key=xxx
    (
        re.compile(
            r"(?i)(--(?:token|password|passwd|secret|api-key|apikey|access-key|auth|bearer))(\s+|=)(?:\"[^\"]*\"|'[^']*'|[^\s]+)"
        ),
        r"\1\2[REDACTED]",
    ),
    # Known token prefixes (OpenAI/Anthropic/GitHub/Slack/Google/AWS)
    (
        re.compile(
            r"(?<![A-Za-z0-9])(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16})\b"
        ),
        "[REDACTED]",
    ),
)


def strip_control_chars(text: str) -> str:
    """Remove ASCII/C1 control characters while preserving normal whitespace (\\n, \\r, \\t)."""
    return _CONTROL_CHAR_RE.sub("", text)


def redact_secrets(text: str, *, max_chars: int | None = MAX_AUDIT_TEXT_CHARS) -> str:
    """Redact common tokens, passwords, and credentials from command/log text."""
    if not text:
        return ""
    cleaned = strip_control_chars(text)
    for pattern, replacement in _SECRET_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    if max_chars is not None and len(cleaned) > max_chars:
        cleaned = cleaned[: max(0, max_chars - 16)] + "...[truncated]"
    return cleaned


_ANSI_CSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_TRACEBACK_RE = re.compile(r"(?is)\btraceback\s*\(most recent call last\):.*$")

_QUOTED_PATH_RE = re.compile(
    r"([\"'])((?:[A-Za-z]:(?:\\|/)|\\\\|~[A-Za-z0-9._-]*/|/(?!/))[^\"'\r\n]+)\1"
)
_PAREN_PATH_RE = re.compile(
    r"(\()((?:[A-Za-z]:(?:\\|/)|\\\\|~[A-Za-z0-9._-]*/|/(?!/))[^\)\r\n]+)(\))"
)
_BRACKET_PATH_RE = re.compile(
    r"(\[)((?:[A-Za-z]:(?:\\|/)|\\\\|~[A-Za-z0-9._-]*/|/(?!/))[^\]\r\n]+)(\])"
)
_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Windows drive paths (backslash or forward slash); consume ambiguous unquoted spaces up to reliable delimiters
    re.compile(r"(?<![A-Za-z0-9_])[A-Za-z]:(?:\\|/)[^\r\n\"'<>|;,\]\)\[]*"),
    # Windows UNC paths
    re.compile(r"(?:(?<=^)|(?<=[\s(\[{'\"=,_:]))\\\\[^\r\n\"'<>|;,\]\)\[]+"),
    # Tilde home paths
    re.compile(r"(?:(?<=^)|(?<=[\s(\[{'\"=,_:]))~[A-Za-z0-9._-]*/[^\r\n\"'<>|;,\]\)\[]*"),
    # POSIX absolute paths (avoiding :// URLs); consume ambiguous unquoted spaces up to reliable delimiters
    re.compile(r"(?:(?<=^)|(?<=[\s(\[{'\"=,_:]))/(?!/)(?=[^\s\"'<>|;,\]\)\[])[^\r\n\"'<>|;,\]\)\[]+"),
)


def _expand_known_paths(known_paths: tuple[str, ...] | list[str] | None) -> tuple[str, ...]:
    if not known_paths:
        return ()
    variants: set[str] = set()
    for raw in known_paths:
        if not raw:
            continue
        s = str(raw)
        if not s:
            continue
        variants.add(s)
        if "\\" in s:
            variants.add(s.replace("\\", "/"))
        if "/" in s and len(s) >= 2 and s[1] == ":":
            variants.add(s.replace("/", "\\"))
    return tuple(sorted(variants, key=len, reverse=True))


def redact_known_paths(text: str, *, known_paths: tuple[str, ...] | list[str] = ()) -> str:
    """Replace known complete paths (and their slash/backslash variants) with [REDACTED_PATH]."""
    if not text:
        return ""
    cleaned = text
    for kp in _expand_known_paths(known_paths):
        cleaned = cleaned.replace(kp, "[REDACTED_PATH]")
    return cleaned


def redact_generic_paths(text: str) -> str:
    """Replace generic POSIX/Windows absolute and home-relative paths with [REDACTED_PATH]."""
    if not text:
        return ""
    cleaned = _QUOTED_PATH_RE.sub(r"\1[REDACTED_PATH]\1", text)
    cleaned = _PAREN_PATH_RE.sub(r"\1[REDACTED_PATH]\3", cleaned)
    cleaned = _BRACKET_PATH_RE.sub(r"\1[REDACTED_PATH]\3", cleaned)
    for pattern in _PATH_PATTERNS:
        cleaned = pattern.sub("[REDACTED_PATH]", cleaned)
    return cleaned


def redact_paths(text: str, *, known_paths: tuple[str, ...] | list[str] = ()) -> str:
    """Replace known paths first, then POSIX/Windows absolute and home-relative paths with [REDACTED_PATH]."""
    if not text:
        return ""
    return redact_generic_paths(redact_known_paths(text, known_paths=known_paths))


def format_safe_error(
    exc_or_msg: BaseException | str,
    *,
    max_chars: int = 512,
    redact_path: bool = True,
    known_paths: tuple[str, ...] | list[str] = (),
) -> str:
    """Safely format an exception/diagnostic message: strip ANSI/control chars, flatten newlines, redact known paths, secrets & generic paths, then truncate."""
    raw = _ANSI_CSI_RE.sub("", str(exc_or_msg))
    single_line = re.sub(r"[\r\n\t]+", " ", raw)
    single_line = _TRACEBACK_RE.sub("", single_line).strip()
    msg = strip_control_chars(single_line)
    if redact_path and known_paths:
        msg = redact_known_paths(msg, known_paths=known_paths)
    msg = redact_secrets(msg, max_chars=None)
    if redact_path:
        msg = redact_generic_paths(msg)
    if isinstance(exc_or_msg, BaseException):
        exc_type = type(exc_or_msg).__name__
        if not msg:
            return exc_type
        if not msg.startswith(f"{exc_type}:"):
            msg = f"{exc_type}: {msg}"
    if len(msg) > max_chars:
        msg = msg[: max(0, max_chars - 16)] + "...[truncated]"
    return msg


def format_controlled_tool_error(
    exc: BaseException,
    *,
    max_chars: int = 512,
    known_paths: tuple[str, ...] | list[str] = (),
) -> str:
    """Format an exception for MCP tool error responses without leaking paths, secrets, or tracebacks."""
    return format_safe_error(exc, max_chars=max_chars, redact_path=True, known_paths=known_paths)


def format_redacted_command(
    argv_or_cmd: list[str] | tuple[str, ...] | str | None,
    *,
    known_paths: tuple[str, ...] | list[str] = (),
) -> str:
    """Format and redact an argv sequence or command string for audit storage."""
    if argv_or_cmd is None:
        return ""
    if isinstance(argv_or_cmd, str):
        cleaned = redact_known_paths(argv_or_cmd, known_paths=known_paths)
        cleaned = redact_secrets(cleaned, max_chars=None)
        cleaned = redact_generic_paths(cleaned)
        if len(cleaned) > MAX_AUDIT_TEXT_CHARS:
            return cleaned[: max(0, MAX_AUDIT_TEXT_CHARS - 16)] + "...[truncated]"
        return cleaned
    redacted_parts: list[str] = []
    redact_next = False
    for part in argv_or_cmd:
        s = str(part)
        if redact_next:
            redacted_parts.append("[REDACTED]")
            redact_next = False
            continue
        if re.fullmatch(r"(?i)--(?:token|password|passwd|secret|api-key|apikey|access-key|auth|bearer)", s):
            redacted_parts.append(s)
            redact_next = True
            continue
        cleaned_part = redact_known_paths(s, known_paths=known_paths)
        cleaned_part = redact_secrets(cleaned_part, max_chars=None)
        cleaned_part = redact_generic_paths(cleaned_part)
        redacted_parts.append(cleaned_part)
    joined = " ".join(redacted_parts)
    if len(joined) > MAX_AUDIT_TEXT_CHARS:
        return joined[: max(0, MAX_AUDIT_TEXT_CHARS - 16)] + "...[truncated]"
    return joined


class AuditLogger:
    """Append-only SQLite audit log stored in the protected local state directory."""

    def __init__(self, db_path: Path, *, max_rows: int = MAX_AUDIT_ROWS) -> None:
        self.db_path = Path(db_path)
        self.max_rows = max_rows
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0, isolation_level=None)
        conn.execute("PRAGMA busy_timeout = 5000")
        return conn

    def _ensure_permissions(self) -> None:
        if os.name != "nt":
            for suffix in ("", "-wal", "-shm", "-journal"):
                target = Path(str(self.db_path) + suffix)
                if target.exists():
                    os.chmod(target, 0o600)

    def _init_db(self) -> None:
        self.db_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if os.name != "nt":
            os.chmod(self.db_path.parent, 0o700)
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS audit_log (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp REAL NOT NULL,
                        timestamp_iso TEXT NOT NULL,
                        tool_name TEXT NOT NULL,
                        project_id TEXT,
                        task_id TEXT,
                        job_id TEXT,
                        command TEXT,
                        cwd TEXT,
                        risk_level TEXT,
                        risk_reasons TEXT,
                        authorization TEXT,
                        confirmation TEXT,
                        pid INTEGER,
                        duration REAL,
                        exit_code INTEGER,
                        status TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_audit_log_timestamp ON audit_log (timestamp)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_audit_log_job_status ON audit_log (job_id, status)"
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
            self._ensure_permissions()

    def record(
        self,
        *,
        tool_name: str,
        status: str,
        project_id: str | None = None,
        task_id: str | None = None,
        job_id: str | None = None,
        command: list[str] | tuple[str, ...] | str | None = None,
        cwd: str | Path | None = None,
        risk_level: str | None = None,
        risk_reasons: list[str] | tuple[str, ...] | str | None = None,
        authorization: str | None = None,
        confirmation: str | None = None,
        pid: int | None = None,
        duration: float | None = None,
        exit_code: int | None = None,
        known_paths: tuple[str, ...] | list[str] = (),
        unique_terminal: bool = False,
    ) -> int:
        """Append a single redacted audit record inside a SQLite transaction."""
        now = time.time()
        now_iso = datetime.fromtimestamp(now, tz=timezone.utc).isoformat()
        all_known = [str(p) for p in known_paths if p]
        if cwd is not None and str(cwd):
            all_known.append(str(cwd))
        redacted_cmd = format_redacted_command(command, known_paths=all_known)

        def _clean_text(val: str | None, *, max_chars: int = 256) -> str | None:
            if val is None:
                return None
            return format_safe_error(val, max_chars=max_chars, redact_path=True, known_paths=all_known)

        def _clean_identifier(val: str | None, *, max_chars: int = 128, default: str = "[UNVERIFIED]") -> str | None:
            if val is None:
                return None
            cand = _clean_text(val, max_chars=max_chars) or ""
            if not cand or "[REDACTED" in cand or "/" in cand or "\\" in cand or " " in cand:
                return default
            return cand

        clean_project = _clean_identifier(project_id, max_chars=128)
        clean_task = _clean_identifier(task_id, max_chars=128)
        clean_tool = _clean_identifier(tool_name, max_chars=128) or "[UNVERIFIED]"
        clean_job = _clean_identifier(job_id, max_chars=128)

        if isinstance(risk_reasons, (list, tuple)):
            reasons_text = json.dumps(
                [
                    format_safe_error(str(item), max_chars=512, redact_path=True, known_paths=all_known)
                    for item in risk_reasons
                ],
                ensure_ascii=False,
            )
        elif risk_reasons is not None:
            reasons_text = format_safe_error(
                str(risk_reasons), max_chars=MAX_AUDIT_TEXT_CHARS, redact_path=True, known_paths=all_known
            )
        else:
            reasons_text = None
        if cwd is not None:
            if clean_project and clean_project != "[UNVERIFIED]":
                cwd_text = f"project:{clean_project}"
            else:
                cwd_text = "[REDACTED_PATH]"
        else:
            cwd_text = None
        dur_val = round(float(duration), 4) if duration is not None else None

        clean_status = _clean_text(status, max_chars=64) or ""

        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                if clean_job and clean_status in ("starting", "started"):
                    placeholders = ", ".join("?" for _ in TERMINAL_TASK_STATUSES)
                    existing_term = conn.execute(
                        f"SELECT id FROM audit_log WHERE job_id = ? AND status IN ({placeholders}) LIMIT 1",
                        (clean_job, *TERMINAL_TASK_STATUSES),
                    ).fetchone()
                    if existing_term is not None:
                        conn.execute("COMMIT")
                        return 0
                if unique_terminal and clean_job and clean_status in TERMINAL_TASK_STATUSES:
                    placeholders = ", ".join("?" for _ in TERMINAL_TASK_STATUSES)
                    existing = conn.execute(
                        f"SELECT id FROM audit_log WHERE job_id = ? AND status IN ({placeholders}) LIMIT 1",
                        (clean_job, *TERMINAL_TASK_STATUSES),
                    ).fetchone()
                    if existing is not None:
                        conn.execute("COMMIT")
                        return 0
                cursor = conn.execute(
                    """
                    INSERT INTO audit_log (
                        timestamp, timestamp_iso, tool_name, project_id, task_id, job_id,
                        command, cwd, risk_level, risk_reasons, authorization, confirmation,
                        pid, duration, exit_code, status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        now,
                        now_iso,
                        clean_tool,
                        clean_project,
                        clean_task,
                        clean_job,
                        redacted_cmd,
                        cwd_text,
                        _clean_text(risk_level, max_chars=64),
                        reasons_text,
                        _clean_text(authorization, max_chars=64),
                        _clean_text(confirmation, max_chars=64),
                        pid,
                        dur_val,
                        exit_code,
                        clean_status,
                    ),
                )
                row_id = int(cursor.lastrowid or 0)
                if self.max_rows > 0:
                    conn.execute(
                        """
                        DELETE FROM audit_log
                        WHERE id IN (
                            SELECT id FROM audit_log
                            ORDER BY id DESC
                            LIMIT -1 OFFSET ?
                        )
                        """,
                        (self.max_rows,),
                    )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
            self._ensure_permissions()
            return row_id

    def has_terminal_audit(self, job_id: str) -> bool:
        """Return True if a terminal audit row already exists for `job_id`."""
        return self.get_terminal_audit(job_id) is not None

    def get_terminal_audit(self, job_id: str) -> dict[str, Any] | None:
        """Return the first terminal audit row for `job_id`, or None if none exists."""
        if not job_id:
            return None
        with self._lock:
            conn = self._connect()
            conn.row_factory = sqlite3.Row
            try:
                placeholders = ", ".join("?" for _ in TERMINAL_TASK_STATUSES)
                row = conn.execute(
                    f"SELECT * FROM audit_log WHERE job_id = ? AND status IN ({placeholders}) ORDER BY id ASC LIMIT 1",
                    (job_id, *TERMINAL_TASK_STATUSES),
                ).fetchone()
                return dict(row) if row is not None else None
            finally:
                conn.close()

    def has_started_audit(self, job_id: str) -> bool:
        """Return True if a `started` audit row exists for `job_id`."""
        if not job_id:
            return False
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT 1 FROM audit_log WHERE job_id = ? AND status = 'started' LIMIT 1",
                    (job_id,),
                ).fetchone()
                return row is not None
            finally:
                conn.close()

    def record_terminal_once(self, **kwargs: Any) -> int:
        """Insert a terminal audit record only if no terminal record exists yet for `job_id`."""
        return self.record(**kwargs, unique_terminal=True)

    def query_recent(self, *, limit: int = 50) -> list[dict[str, Any]]:
        """Local/test helper to inspect recent audit rows (never exposed as an MCP tool)."""
        safe_limit = max(1, min(int(limit), 500))
        with self._lock:
            conn = self._connect()
            conn.row_factory = sqlite3.Row
            try:
                rows = conn.execute(
                    "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?",
                    (safe_limit,),
                ).fetchall()
                return [dict(row) for row in rows]
            finally:
                conn.close()
