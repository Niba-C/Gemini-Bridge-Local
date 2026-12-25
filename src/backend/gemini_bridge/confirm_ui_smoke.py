"""Standalone, explicitly-enabled local SwiftUI confirmation UI smoke test entry point.

- NEVER imported or registered in the production MCP stdio/HTTP service.
- Accepts ONLY a fixed, hardcoded test fixture (no arbitrary user commands).
- NEVER executes the displayed command.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .macos_confirm import CONFIRM_TIMEOUT_SECONDS, request_native_confirmation

FIXED_SMOKE_FIXTURE: dict[str, Any] = {
    "plan_id": "local-ui-smoke-fixed-plan-v1",
    "project_id": "gemini-bridge-smoke-fixture",
    "cwd": "/tmp/gemini-bridge-smoke-fixture",
    "command": "echo '[SMOKE_FIXTURE_ONLY_NOT_EXECUTED]' && git status",
    "risk_level": "MEDIUM",
    "risk_reasons": (
        "Local SwiftUI smoke test fixture only; no command will be executed.",
        "Uses shell composition operator '&&'.",
    ),
    "parsed_summary": ("echo", "[SMOKE_FIXTURE_ONLY_NOT_EXECUTED]", "&&", "git", "status"),
    "impact_summary": "Fixed local SwiftUI confirmation smoke test fixture (never executed).",
}


def run_local_ui_smoke(
    *,
    enabled: bool,
    timeout_seconds: float = 30.0,
    helper_path: str | Path | None = None,
) -> tuple[int, dict[str, Any]]:
    """Run the standalone SwiftUI confirmation UI with fixed fixture data only."""
    if not enabled:
        payload = {
            "ok": False,
            "mode": "local_ui_smoke_test_only",
            "executed_command": False,
            "error": "Refused: pass --enable-local-ui-test to explicitly enable the local SwiftUI smoke test.",
        }
        return 2, payload

    clamped_timeout = min(CONFIRM_TIMEOUT_SECONDS, max(1.0, float(timeout_seconds)))
    res = request_native_confirmation(
        plan_id=FIXED_SMOKE_FIXTURE["plan_id"],
        project_id=FIXED_SMOKE_FIXTURE["project_id"],
        cwd=FIXED_SMOKE_FIXTURE["cwd"],
        command=FIXED_SMOKE_FIXTURE["command"],
        risk_level=FIXED_SMOKE_FIXTURE["risk_level"],
        risk_reasons=FIXED_SMOKE_FIXTURE["risk_reasons"],
        parsed_summary=FIXED_SMOKE_FIXTURE["parsed_summary"],
        impact_summary=FIXED_SMOKE_FIXTURE["impact_summary"],
        timeout_seconds=clamped_timeout,
        helper_path=helper_path,
    )
    payload = {
        "ok": res.decision in {"execute_once", "cancelled", "timeout"},
        "mode": "local_ui_smoke_test_only",
        "executed_command": False,
        "fixture_plan_id": FIXED_SMOKE_FIXTURE["plan_id"],
        "confirmation": res.to_dict(),
    }
    return (0 if payload["ok"] else 1), payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m gemini_bridge.confirm_ui_smoke",
        description=(
            "Explicitly-enabled standalone local SwiftUI confirmation UI smoke test "
            "(uses fixed fixture data only; never executes commands; not registered in MCP)."
        ),
    )
    parser.add_argument(
        "--enable-local-ui-test",
        action="store_true",
        help="Explicit opt-in flag required to launch the local SwiftUI confirmation UI.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="Confirmation window timeout in seconds (clamped to 1..90).",
    )
    parser.add_argument(
        "--helper-path",
        type=str,
        default=None,
        help="Optional explicit path to the GeminiBridgeConfirm binary.",
    )
    args = parser.parse_args(argv)
    code, payload = run_local_ui_smoke(
        enabled=args.enable_local_ui_test,
        timeout_seconds=args.timeout,
        helper_path=args.helper_path,
    )
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
