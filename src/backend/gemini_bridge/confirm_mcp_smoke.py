from __future__ import annotations

import argparse
from contextlib import contextmanager
import fcntl
import json
import os
import re
import secrets
import time
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any

from mcp.server.fastmcp import FastMCP

from .confirm_ui_smoke import FIXED_SMOKE_FIXTURE
from .settings import stdio_state_dir

TTL_SECONDS = 120
# This fixed-data smoke deadline must return before the Gemini client stops waiting.
CONFIRM_SECONDS = 5
MAX_PENDING = 16
_PLAN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_VALID_RECEIPT_DECISIONS = frozenset({"execute_once", "cancelled", "timeout"})


def default_smoke_ipc_dir() -> Path:
    return stdio_state_dir() / "confirm-smoke"


def check_smoke_helper_status(ipc_dir: Path) -> tuple[str | None, str]:
    """Verify a live desktop confirmation helper holds helper.lock and has a GUI session."""
    lock_path = ipc_dir / "helper.lock"
    status_path = ipc_dir / "helper.json"
    if not lock_path.is_file() or not status_path.is_file():
        return "helper_unavailable", "Desktop confirmation helper is not running."

    try:
        fd = os.open(lock_path, os.O_RDONLY)
    except OSError:
        return "helper_unavailable", "Desktop confirmation helper lock is unavailable."

    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            pass
        else:
            fcntl.flock(fd, fcntl.LOCK_UN)
            return "helper_unavailable", "Desktop confirmation helper is not running."
    except OSError:
        return "helper_unavailable", "Desktop confirmation helper lock check failed."
    finally:
        os.close(fd)

    try:
        status = json.loads(status_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return "helper_unavailable", "Desktop confirmation helper status is unreadable."

    if not isinstance(status, dict) or status.get("mode") != "fixed_fixture_only" or status.get("ok") is not True:
        return "helper_unavailable", "Desktop confirmation helper status is invalid."
    if status.get("gui_session") is not True:
        return "session_unavailable", "Desktop confirmation helper has no active macOS GUI session."
    return None, "ok"


def _write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        dir=path.parent,
        prefix=f".{path.name}.",
        delete=False,
    ) as tmp:
        tmp_path = Path(tmp.name)
        try:
            os.chmod(tmp_path, 0o600)
            json.dump(payload, tmp, ensure_ascii=False)
            tmp.write("\n")
            tmp.flush()
            tmp.close()
            tmp_path.replace(path)
        finally:
            tmp_path.unlink(missing_ok=True)


@contextmanager
def _locked_plans(ipc_dir: Path):
    store = ipc_dir / "pending-plans"
    store.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(store / ".lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        # Failure to acquire the store promptly must not open an approval.
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield store
    finally:
        os.close(fd)


def _plan_is_live(path: Path, now: float) -> bool:
    age = now - path.stat().st_mtime
    return 0 <= age < TTL_SECONDS


def build_smoke_stdio(
    ipc_dir: Path | None = None,
    *,
    confirm_seconds: float = CONFIRM_SECONDS,
    poll_interval: float = 0.05,
) -> FastMCP:
    """Isolated MCP test server; never imported by either production entry point."""
    resolved_ipc_dir = (ipc_dir if ipc_dir is not None else default_smoke_ipc_dir()).expanduser().resolve()
    server = FastMCP("Phase 5 local confirmation test")

    def result(plan_id: str, decision: str, **extra: Any) -> dict[str, Any]:
        return {
            "mode": "fixed_fixture_only",
            "plan_id": plan_id,
            "decision": decision,
            "executed_command": False,
            **extra,
        }

    @server.tool()
    def phase5_smoke_preview() -> dict[str, Any]:
        """Create a short-lived test plan for a fixed, never-executed display command."""
        try:
            with _locked_plans(resolved_ipc_dir) as store:
                now = time.time()
                count = 0
                for path in store.glob("*.plan"):
                    if _plan_is_live(path, now):
                        count += 1
                    else:
                        path.unlink()
                if count >= MAX_PENDING:
                    return result("", "too_many_pending", ok=False)
                token = secrets.token_urlsafe(24)
                # Exclusive creation; the file contains no command or workspace data.
                fd = os.open(store / f"{token}.plan", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                os.close(fd)
        except OSError:
            return result("", "plan_store_unavailable", ok=False)
        return result(token, "previewed", ok=True, command=FIXED_SMOKE_FIXTURE["command"])

    @server.tool()
    def phase5_smoke_confirm(plan_id: str) -> dict[str, Any]:
        """Send a one-time plan_id to the user-launched desktop helper; nothing runs even if confirmed."""
        if not _PLAN_ID_RE.fullmatch(plan_id):
            return result(plan_id, "unknown_or_used", ok=False, confirmed=False)
        try:
            with _locked_plans(resolved_ipc_dir) as store:
                path = store / f"{plan_id}.plan"
                live = _plan_is_live(path, time.time())
                path.unlink()  # Consume before contacting the helper, under the cross-process lock.
        except FileNotFoundError:
            return result(plan_id, "unknown_or_used", ok=False, confirmed=False)
        except OSError:
            return result(plan_id, "plan_store_unavailable", ok=False, confirmed=False)
        if not live:
            return result(plan_id, "expired", ok=False, confirmed=False)

        err_decision, err_reason = check_smoke_helper_status(resolved_ipc_dir)
        if err_decision is not None:
            return result(plan_id, err_decision, ok=False, confirmed=False, reason=err_reason)

        request_path = resolved_ipc_dir / "requests" / f"{plan_id}.json"
        receipt_path = resolved_ipc_dir / "receipts" / f"{plan_id}.json"
        receipt_path.unlink(missing_ok=True)
        try:
            _write_json_atomic(
                request_path,
                {"plan_id": plan_id, "timeout_seconds": float(confirm_seconds)},
            )
        except OSError as exc:
            return result(
                plan_id,
                "ipc_disconnected",
                ok=False,
                confirmed=False,
                reason=f"Failed to send confirmation request: {type(exc).__name__}",
            )

        wait_deadline = time.monotonic() + float(confirm_seconds) + 3.0
        while time.monotonic() < wait_deadline:
            if receipt_path.is_file():
                try:
                    raw = receipt_path.read_text(encoding="utf-8")
                    receipt_path.unlink(missing_ok=True)
                    receipt = json.loads(raw)
                except (OSError, json.JSONDecodeError):
                    receipt_path.unlink(missing_ok=True)
                    return result(
                        plan_id,
                        "invalid_response",
                        ok=False,
                        confirmed=False,
                        reason="Confirmation receipt was unreadable or malformed JSON.",
                    )

                if not isinstance(receipt, dict):
                    return result(
                        plan_id,
                        "invalid_response",
                        ok=False,
                        confirmed=False,
                        reason="Confirmation receipt payload must be a JSON object.",
                    )
                resp_plan_id = receipt.get("plan_id")
                decision = receipt.get("decision")
                confirmed = receipt.get("confirmed")
                executed_command = receipt.get("executed_command")
                if (
                    resp_plan_id != plan_id
                    or decision not in _VALID_RECEIPT_DECISIONS
                    or confirmed is not (decision == "execute_once")
                    or executed_command is not False
                ):
                    return result(
                        plan_id,
                        "invalid_response",
                        ok=False,
                        confirmed=False,
                        reason="Confirmation receipt plan_id, decision, or executed_command mismatch.",
                    )
                return result(
                    plan_id,
                    decision,
                    ok=True,
                    confirmed=confirmed,
                )

            err_decision, _ = check_smoke_helper_status(resolved_ipc_dir)
            if err_decision is not None:
                request_path.unlink(missing_ok=True)
                return result(
                    plan_id,
                    "ipc_disconnected",
                    ok=False,
                    confirmed=False,
                    reason="Desktop confirmation helper disconnected before returning a receipt.",
                )

            time.sleep(poll_interval)

        request_path.unlink(missing_ok=True)
        return result(
            plan_id,
            "timeout",
            ok=False,
            confirmed=False,
            reason="Timed out waiting for desktop confirmation receipt.",
        )

    return server


def main() -> None:
    parser = argparse.ArgumentParser(description="Local-only fixed-data SwiftUI MCP fixture")
    parser.add_argument("--enable-local-mcp-smoke", action="store_true", required=True)
    parser.add_argument("--ipc-dir", type=Path, default=None)
    parser.add_argument("--helper-path", type=Path, default=None, help="Deprecated; kept for CLI compatibility.")
    args = parser.parse_args()
    build_smoke_stdio(args.ipc_dir).run(transport="stdio")


if __name__ == "__main__":
    main()
