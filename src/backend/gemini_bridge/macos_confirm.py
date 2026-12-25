"""macOS SwiftUI native confirmation helper interface (fail-closed, structured JSON IPC)."""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .audit import format_safe_error
from .settings import stdio_state_dir

CONFIRM_TIMEOUT_SECONDS = 90.0
_MAX_IPC_OUTPUT_BYTES = 16384


@dataclass(frozen=True)
class ConfirmationResult:
    """Normalized outcome from the macOS SwiftUI confirmation helper."""

    confirmed: bool
    decision: str
    plan_id: str
    reason: str
    helper_exit_code: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "confirmed": self.confirmed,
            "decision": self.decision,
            "plan_id": self.plan_id,
            "reason": self.reason,
            "helper_exit_code": self.helper_exit_code,
        }


def default_confirm_helper_candidates() -> tuple[Path, ...]:
    """Return candidate paths for the compiled SwiftUI confirmation helper binary."""
    candidates: list[Path] = []
    env_bin = os.environ.get("GEMINI_BRIDGE_CONFIRM_BIN", "").strip()
    if env_bin:
        candidates.append(Path(env_bin).expanduser())
    repo_root = Path(__file__).resolve().parents[2]
    candidates.append(
        repo_root
        / "macos"
        / "GeminiBridgeConfirm"
        / "build"
        / "GeminiBridgeConfirm.app"
        / "Contents"
        / "MacOS"
        / "GeminiBridgeConfirm"
    )
    candidates.append(
        stdio_state_dir()
        / "bin"
        / "GeminiBridgeConfirm.app"
        / "Contents"
        / "MacOS"
        / "GeminiBridgeConfirm"
    )
    return tuple(candidates)


def resolve_confirm_helper(helper_path: str | Path | None = None) -> Path | None:
    """Resolve an executable confirmation helper binary, or return None if unavailable."""
    if helper_path is not None:
        cand = Path(helper_path).expanduser()
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
        return None
    for cand in default_confirm_helper_candidates():
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    return None


def _close_pipes(proc: subprocess.Popen[bytes]) -> None:
    for stream in (proc.stdin, proc.stdout, proc.stderr):
        if stream is not None and not stream.closed:
            try:
                stream.close()
            except (OSError, ValueError):
                pass


def _terminate_process_group(proc: subprocess.Popen[bytes], *, wait_timeout: float = 2.0) -> None:
    try:
        if os.name != "nt" and proc.pid > 0:
            os.killpg(proc.pid, signal.SIGKILL)
        else:
            proc.kill()
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=wait_timeout)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=0.5)
        except Exception:
            pass
    except Exception:
        pass


def request_native_confirmation(
    *,
    plan_id: str,
    project_id: str,
    cwd: str | Path,
    command: str,
    risk_level: str,
    risk_reasons: list[str] | tuple[str, ...],
    parsed_summary: list[str] | tuple[str, ...],
    impact_summary: str | None = None,
    timeout_seconds: float = CONFIRM_TIMEOUT_SECONDS,
    helper_path: str | Path | None = None,
) -> ConfirmationResult:
    """Invoke the SwiftUI confirmation helper via structured JSON stdin/stdout IPC.

    Fail-closed: any missing helper, crash, timeout, cancellation, GUI session
    unavailability, or malformed response returns confirmed=False.
    """
    if sys.platform != "darwin" and helper_path is None and not os.environ.get("GEMINI_BRIDGE_CONFIRM_BIN"):
        return ConfirmationResult(
            confirmed=False,
            decision="helper_unavailable",
            plan_id=plan_id,
            reason="macOS native confirmation helper is only supported on macOS.",
        )

    binary = resolve_confirm_helper(helper_path)
    if binary is None:
        return ConfirmationResult(
            confirmed=False,
            decision="helper_unavailable",
            plan_id=plan_id,
            reason="Confirmation helper binary is missing or not executable.",
        )

    effective_timeout = min(CONFIRM_TIMEOUT_SECONDS, max(1.0, float(timeout_seconds)))
    payload = {
        "plan_id": str(plan_id),
        "project": str(project_id),
        "cwd": str(cwd),
        "command": str(command),
        "risk_level": str(risk_level),
        "risk_reasons": [str(r) for r in risk_reasons],
        "parsed_summary": [str(t) for t in parsed_summary],
        "impact_summary": str(impact_summary) if impact_summary else None,
        "timeout_seconds": effective_timeout,
    }
    raw_input = json.dumps(payload, ensure_ascii=False).encode("utf-8")

    try:
        proc = subprocess.Popen(
            [str(binary)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except OSError as exc:
        return ConfirmationResult(
            confirmed=False,
            decision="helper_unavailable",
            plan_id=plan_id,
            reason=f"Failed to launch confirmation helper: {format_safe_error(exc, max_chars=256)}",
        )

    try:
        stdout_bytes, _stderr_bytes = proc.communicate(
            input=raw_input,
            timeout=effective_timeout + 2.0,
        )
    except subprocess.TimeoutExpired:
        _terminate_process_group(proc, wait_timeout=2.0)
        return ConfirmationResult(
            confirmed=False,
            decision="timeout",
            plan_id=plan_id,
            reason="Python confirmation wait timed out.",
        )
    except OSError as exc:
        _terminate_process_group(proc, wait_timeout=2.0)
        return ConfirmationResult(
            confirmed=False,
            decision="ipc_failed",
            plan_id=plan_id,
            reason=f"IPC error communicating with confirmation helper: {format_safe_error(exc, max_chars=256)}",
        )
    finally:
        if proc.poll() is None:
            _terminate_process_group(proc, wait_timeout=2.0)
        _close_pipes(proc)

    raw_stdout = stdout_bytes[:_MAX_IPC_OUTPUT_BYTES].decode("utf-8", errors="replace").strip()
    parsed: dict[str, Any] | None = None
    if raw_stdout:
        first_line = raw_stdout.splitlines()[-1].strip()
        try:
            candidate = json.loads(first_line)
            if isinstance(candidate, dict):
                parsed = candidate
        except json.JSONDecodeError:
            parsed = None

    if proc.returncode != 0:
        if parsed is not None:
            dec = str(parsed.get("decision") or "helper_crashed")
            reason = str(parsed.get("reason") or f"Confirmation helper exited with code {proc.returncode}.")
            return ConfirmationResult(
                confirmed=False,
                decision=dec,
                plan_id=plan_id,
                reason=format_safe_error(reason, max_chars=256),
                helper_exit_code=proc.returncode,
            )
        return ConfirmationResult(
            confirmed=False,
            decision="helper_crashed",
            plan_id=plan_id,
            reason=f"Confirmation helper exited abnormally with code {proc.returncode}.",
            helper_exit_code=proc.returncode,
        )

    if parsed is None:
        return ConfirmationResult(
            confirmed=False,
            decision="invalid_response",
            plan_id=plan_id,
            reason="Confirmation helper returned empty or malformed JSON.",
            helper_exit_code=proc.returncode,
        )

    resp_plan_id = parsed.get("plan_id")
    decision = str(parsed.get("decision") or "invalid_response")
    confirmed_flag = parsed.get("confirmed")
    reason = str(parsed.get("reason") or "")

    if resp_plan_id != plan_id:
        return ConfirmationResult(
            confirmed=False,
            decision="invalid_response",
            plan_id=plan_id,
            reason="Confirmation response plan_id mismatch.",
            helper_exit_code=proc.returncode,
        )

    if confirmed_flag is True and decision == "execute_once":
        return ConfirmationResult(
            confirmed=True,
            decision="execute_once",
            plan_id=plan_id,
            reason=reason or "User explicitly confirmed once.",
            helper_exit_code=proc.returncode,
        )

    return ConfirmationResult(
        confirmed=False,
        decision=decision if decision in {"cancelled", "timeout", "session_unavailable", "invalid_input"} else "cancelled",
        plan_id=plan_id,
        reason=reason or "User did not confirm execution.",
        helper_exit_code=proc.returncode,
    )
