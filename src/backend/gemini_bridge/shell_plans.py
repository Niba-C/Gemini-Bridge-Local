"""Phase 5 Tier 3 short-lived one-time shell execution plan store & validator."""
from __future__ import annotations

import hashlib
import secrets
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

from .audit import format_redacted_command, redact_secrets
from .command_policy import CommandRiskAnalysis, RISK_POLICY_VERSION, analyze_shell_command
from .stdio_tasks import ENV_POLICY_VERSION

PLAN_TTL_SECONDS = 120.0
MAX_STORED_PLANS = 256


@dataclass
class ShellPlan:
    """Single-use, short-lived plan bound to command, project, canonical cwd, and policy versions."""

    plan_id: str
    command_sha256: str
    redacted_command: str
    project_id: str
    canonical_cwd: str
    env_policy_version: str
    risk_policy_version: str
    risk_level: str
    risk_reasons: tuple[str, ...]
    risk_categories: tuple[str, ...]
    parsed_tokens: tuple[str, ...]
    impact_summary: str | None
    created_at_mono: float
    expires_at_mono: float
    expires_at_iso: str
    used: bool = False
    status: str = "pending"
    rejection_reason: str | None = None


@dataclass(frozen=True)
class PlanValidationResult:
    ok: bool
    code: str
    reason: str
    plan: ShellPlan | None = None


def _canonical_path_str(cwd: str | Path) -> str:
    return str(Path(cwd).expanduser().resolve())


def _hash_command(command: str) -> str:
    return hashlib.sha256(command.encode("utf-8")).hexdigest()


class ShellPlanStore:
    """Thread-safe in-memory store for short-lived, single-use Tier 3 preview plans."""

    def __init__(
        self,
        *,
        ttl_seconds: float = PLAN_TTL_SECONDS,
        max_plans: int = MAX_STORED_PLANS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.ttl_seconds = float(ttl_seconds)
        self.max_plans = int(max_plans)
        self._clock = clock
        self._lock = threading.Lock()
        self._plans: dict[str, ShellPlan] = {}

    def _prune_locked(self, now_mono: float) -> None:
        if len(self._plans) < self.max_plans:
            return
        expired_ids = [
            pid for pid, p in self._plans.items()
            if p.used or now_mono > p.expires_at_mono
        ]
        for pid in expired_ids:
            self._plans.pop(pid, None)
        while len(self._plans) >= self.max_plans:
            oldest = next(iter(self._plans))
            self._plans.pop(oldest, None)

    def create_plan(
        self,
        *,
        command: str,
        project_id: str,
        canonical_cwd: str | Path,
        impact_summary: str | None = None,
        env_policy_version: str = ENV_POLICY_VERSION,
        risk_policy_version: str = RISK_POLICY_VERSION,
        analysis: CommandRiskAnalysis | None = None,
    ) -> ShellPlan:
        """Analyze and create a single-use plan without executing the command."""
        resolved_analysis = analysis if analysis is not None else analyze_shell_command(command)
        if resolved_analysis.blocked:
            raise PermissionError(
                resolved_analysis.block_reason or "Command is prohibited by P0 security policy."
            )

        norm_cwd = _canonical_path_str(canonical_cwd)
        now_mono = self._clock()
        expires_mono = now_mono + self.ttl_seconds
        expires_iso = (
            datetime.now(timezone.utc) + timedelta(seconds=self.ttl_seconds)
        ).isoformat()
        clean_impact = (
            redact_secrets(impact_summary.strip(), max_chars=512)
            if isinstance(impact_summary, str) and impact_summary.strip()
            else None
        )

        plan = ShellPlan(
            plan_id=secrets.token_urlsafe(24),
            command_sha256=_hash_command(command),
            redacted_command=format_redacted_command(command, known_paths=(norm_cwd,)),
            project_id=str(project_id),
            canonical_cwd=norm_cwd,
            env_policy_version=str(env_policy_version),
            risk_policy_version=str(risk_policy_version),
            risk_level=resolved_analysis.risk_level,
            risk_reasons=resolved_analysis.reasons,
            risk_categories=resolved_analysis.categories,
            parsed_tokens=resolved_analysis.parsed_tokens,
            impact_summary=clean_impact,
            created_at_mono=now_mono,
            expires_at_mono=expires_mono,
            expires_at_iso=expires_iso,
        )
        with self._lock:
            self._prune_locked(now_mono)
            self._plans[plan.plan_id] = plan
        return plan

    def get_plan(self, plan_id: str) -> ShellPlan | None:
        with self._lock:
            return self._plans.get(plan_id)

    def invalidate_plan(
        self,
        plan_id: str,
        *,
        reason: str,
        status: str = "rejected",
    ) -> None:
        with self._lock:
            plan = self._plans.get(plan_id)
            if plan is not None and not plan.used:
                plan.used = True
                plan.status = status
                plan.rejection_reason = reason

    def validate_plan(
        self,
        plan_id: str,
        *,
        command: str,
        project_id: str,
        canonical_cwd: str | Path,
        env_policy_version: str = ENV_POLICY_VERSION,
        risk_policy_version: str = RISK_POLICY_VERSION,
        consume: bool = False,
    ) -> PlanValidationResult:
        """Validate plan existence, TTL, single-use status, and exact bindings."""
        if not isinstance(plan_id, str) or not plan_id.strip():
            return PlanValidationResult(False, "plan_not_found", "Missing or empty plan_id.")

        norm_cwd = _canonical_path_str(canonical_cwd)
        cmd_hash = _hash_command(command)
        now_mono = self._clock()

        with self._lock:
            plan = self._plans.get(plan_id)
            if plan is None:
                return PlanValidationResult(False, "plan_not_found", "Unknown or evicted plan_id.")

            if plan.used or plan.status != "pending":
                return PlanValidationResult(
                    False,
                    "plan_replay",
                    f"Plan has already been {plan.status} and cannot be reused.",
                    plan=plan,
                )

            if now_mono > plan.expires_at_mono:
                plan.used = True
                plan.status = "expired"
                plan.rejection_reason = "Plan expired."
                return PlanValidationResult(
                    False,
                    "plan_expired",
                    "Preview plan has expired; generate a new preview.",
                    plan=plan,
                )

            if cmd_hash != plan.command_sha256:
                plan.used = True
                plan.status = "rejected"
                plan.rejection_reason = "Command changed after preview."
                return PlanValidationResult(
                    False,
                    "command_mismatch",
                    "Command does not match the previewed plan; confirmation invalidated.",
                    plan=plan,
                )

            if str(project_id) != plan.project_id:
                plan.used = True
                plan.status = "rejected"
                plan.rejection_reason = "Project changed after preview."
                return PlanValidationResult(
                    False,
                    "project_mismatch",
                    "Project does not match the previewed plan; confirmation invalidated.",
                    plan=plan,
                )

            if norm_cwd != plan.canonical_cwd:
                plan.used = True
                plan.status = "rejected"
                plan.rejection_reason = "Canonical working directory changed after preview."
                return PlanValidationResult(
                    False,
                    "cwd_mismatch",
                    "Canonical working directory does not match the previewed plan; confirmation invalidated.",
                    plan=plan,
                )

            if str(env_policy_version) != plan.env_policy_version:
                plan.used = True
                plan.status = "rejected"
                plan.rejection_reason = "Environment policy version changed after preview."
                return PlanValidationResult(
                    False,
                    "env_policy_mismatch",
                    "Environment policy version changed; confirmation invalidated.",
                    plan=plan,
                )

            if str(risk_policy_version) != plan.risk_policy_version:
                plan.used = True
                plan.status = "rejected"
                plan.rejection_reason = "Risk policy version changed after preview."
                return PlanValidationResult(
                    False,
                    "risk_policy_mismatch",
                    "Risk policy version changed; confirmation invalidated.",
                    plan=plan,
                )

            try:
                reanalysis = analyze_shell_command(command)
            except ValueError as exc:
                plan.used = True
                plan.status = "rejected"
                plan.rejection_reason = str(exc)
                return PlanValidationResult(
                    False,
                    "invalid_command",
                    f"Command failed validation: {exc}",
                    plan=plan,
                )

            if reanalysis.blocked:
                plan.used = True
                plan.status = "rejected"
                plan.rejection_reason = reanalysis.block_reason or "Prohibited command."
                return PlanValidationResult(
                    False,
                    "blocked_command",
                    reanalysis.block_reason or "Command is prohibited by P0 security policy.",
                    plan=plan,
                )

            if consume:
                plan.used = True
                plan.status = "consumed"

            return PlanValidationResult(True, "ok", "Plan verified.", plan=plan)
