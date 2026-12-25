"""Phase 5 Batch 1: Tier 3 non-executing command preview, one-time plan validation, and dry-run confirmation harness.

IMPORTANT (Batch 1 scope):
- Registers ONLY `preview_shell_command` on FastMCP.
- Does NOT register or implement any arbitrary shell execution MCP endpoint.
- Confirmation results connect ONLY to a side-effect-free test double (`dry_run_executor`).
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from .audit import AuditLogger, format_controlled_tool_error, format_safe_error
from .command_policy import RISK_POLICY_VERSION, analyze_shell_command
from .macos_confirm import ConfirmationResult, request_native_confirmation
from .project_registry import Projects
from .shell_plans import PLAN_TTL_SECONDS, ShellPlan, ShellPlanStore
from .stdio_tasks import ENV_POLICY_VERSION

_PREVIEW_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    openWorldHint=False,
)


@dataclass(frozen=True)
class DryRunDispatchResult:
    """Result of plan verification + native confirmation + side-effect-free test double."""

    accepted: bool
    dry_run_invoked: bool
    executed_real_command: bool
    status: str
    reason: str
    plan_id: str
    confirmation: ConfirmationResult | None = None
    dry_run_payload: dict[str, Any] | None = None


def default_side_effect_free_double(plan: ShellPlan) -> dict[str, Any]:
    """Default side-effect-free test double: returns verified metadata without executing anything."""
    return {
        "mode": "dry_run_test_double",
        "executed": False,
        "plan_id": plan.plan_id,
        "project_id": plan.project_id,
        "canonical_cwd": plan.canonical_cwd,
        "redacted_command": plan.redacted_command,
        "risk_level": plan.risk_level,
    }


class ShellPreviewService:
    """Coordinates Tier 3 command preview, one-time plan store, and native confirmation test double."""

    def __init__(
        self,
        projects: Projects,
        *,
        audit_logger: AuditLogger | None = None,
        plan_store: ShellPlanStore | None = None,
        env_policy_version: str = ENV_POLICY_VERSION,
        risk_policy_version: str = RISK_POLICY_VERSION,
    ) -> None:
        self.projects = projects
        self.audit_logger = audit_logger
        self.plan_store = plan_store if plan_store is not None else ShellPlanStore(ttl_seconds=PLAN_TTL_SECONDS)
        self.env_policy_version = env_policy_version
        self.risk_policy_version = risk_policy_version

    def _audit(
        self,
        *,
        tool_name: str,
        status: str,
        project_id: str | None,
        command: str | None,
        cwd: Path | str | None,
        risk_level: str | None,
        risk_reasons: tuple[str, ...] | list[str] | None,
        authorization: str,
        confirmation: str | None = None,
    ) -> None:
        if self.audit_logger is None:
            return
        known = (str(cwd),) if cwd is not None else ()
        self.audit_logger.record(
            tool_name=tool_name,
            status=status,
            project_id=project_id,
            command=command,
            cwd=cwd,
            risk_level=risk_level,
            risk_reasons=risk_reasons,
            authorization=authorization,
            confirmation=confirmation,
            known_paths=known,
        )

    def _resolve_checkout_no_subprocess(
        self,
        project: str | None,
        worktree: str | None,
    ) -> tuple[str, dict[str, Any], Path]:
        """Resolve project and checkout without spawning any subprocess (e.g. git worktree list).

        Explicit linked Git worktrees != registered root cannot be verified without spawning git,
        so they are explicitly rejected rather than silently falling back to main.
        """
        name, spec, main = self.projects.select(project, None)
        if worktree is not None:
            candidate = self.projects.guard(worktree)
            if candidate != main:
                raise PermissionError(
                    "Explicit linked Git worktree cannot be verified without spawning git during preview; "
                    "omit worktree or pass the registered project root."
                )
        return name, spec, main

    def preview_command(
        self,
        command: str,
        *,
        project: str | None = None,
        worktree: str | None = None,
        impact_summary: str | None = None,
    ) -> dict[str, Any]:
        """Analyze a shell command and create a short-lived one-time plan without executing it."""
        project_name, _, checkout = self._resolve_checkout_no_subprocess(project, worktree)
        canonical_cwd = checkout.resolve()
        analysis = analyze_shell_command(command)

        if analysis.blocked:
            self._audit(
                tool_name="preview_shell_command",
                status="rejected",
                project_id=project_name,
                command=command,
                cwd=canonical_cwd,
                risk_level=analysis.risk_level,
                risk_reasons=analysis.reasons,
                authorization="tier3_preview_blocked",
                confirmation="blocked_by_policy",
            )
            raise PermissionError(
                analysis.block_reason or "Command is prohibited by P0 security policy."
            )

        plan = self.plan_store.create_plan(
            command=command,
            project_id=project_name,
            canonical_cwd=canonical_cwd,
            impact_summary=impact_summary,
            env_policy_version=self.env_policy_version,
            risk_policy_version=self.risk_policy_version,
            analysis=analysis,
        )

        self._audit(
            tool_name="preview_shell_command",
            status="previewed",
            project_id=project_name,
            command=command,
            cwd=canonical_cwd,
            risk_level=plan.risk_level,
            risk_reasons=plan.risk_reasons,
            authorization="tier3_preview",
            confirmation="pending",
        )

        return {
            "plan_id": plan.plan_id,
            "project": plan.project_id,
            "cwd": plan.canonical_cwd,
            "redacted_command": plan.redacted_command,
            "risk_level": plan.risk_level,
            "risk_reasons": list(plan.risk_reasons),
            "risk_categories": list(plan.risk_categories),
            "parsed_summary": list(plan.parsed_tokens),
            "impact_summary": plan.impact_summary,
            "impact_summary_note": (
                "Model-provided claim for display only; does not affect risk classification or policy."
            ),
            "expires_in_seconds": int(self.plan_store.ttl_seconds),
            "expires_at": plan.expires_at_iso,
            "one_time_use": True,
            "env_policy_version": plan.env_policy_version,
            "risk_policy_version": plan.risk_policy_version,
            "execution_enabled": False,
        }

    def verify_and_confirm_dry_run(
        self,
        plan_id: str,
        *,
        command: str,
        project: str | None = None,
        worktree: str | None = None,
        confirm_fn: Callable[..., ConfirmationResult] = request_native_confirmation,
        dry_run_executor: Callable[[ShellPlan], dict[str, Any]] = default_side_effect_free_double,
        timeout_seconds: float = 90.0,
        helper_path: str | Path | None = None,
    ) -> DryRunDispatchResult:
        """Validate a preview plan, invoke native confirmation, and dispatch ONLY to a test double."""
        project_name, _, checkout = self._resolve_checkout_no_subprocess(project, worktree)
        canonical_cwd = checkout.resolve()

        precheck = self.plan_store.validate_plan(
            plan_id,
            command=command,
            project_id=project_name,
            canonical_cwd=canonical_cwd,
            env_policy_version=self.env_policy_version,
            risk_policy_version=self.risk_policy_version,
            consume=False,
        )
        if not precheck.ok or precheck.plan is None:
            self._audit(
                tool_name="tier3_confirm_dry_run",
                status=precheck.code,
                project_id=project_name,
                command=command,
                cwd=canonical_cwd,
                risk_level=precheck.plan.risk_level if precheck.plan else None,
                risk_reasons=(precheck.reason,),
                authorization="tier3_plan_check",
                confirmation="rejected",
            )
            return DryRunDispatchResult(
                accepted=False,
                dry_run_invoked=False,
                executed_real_command=False,
                status=precheck.code,
                reason=precheck.reason,
                plan_id=plan_id,
            )

        plan = precheck.plan
        confirm_kwargs: dict[str, Any] = {
            "plan_id": plan.plan_id,
            "project_id": plan.project_id,
            "cwd": plan.canonical_cwd,
            "command": command,
            "risk_level": plan.risk_level,
            "risk_reasons": plan.risk_reasons,
            "parsed_summary": plan.parsed_tokens,
            "impact_summary": plan.impact_summary,
            "timeout_seconds": timeout_seconds,
        }
        if helper_path is not None:
            confirm_kwargs["helper_path"] = helper_path

        confirm_res = confirm_fn(**confirm_kwargs)
        if not confirm_res.confirmed or confirm_res.decision != "execute_once" or confirm_res.plan_id != plan.plan_id:
            if confirm_res.confirmed and (confirm_res.plan_id != plan.plan_id or confirm_res.decision != "execute_once"):
                fail_status = "invalid_response"
                fail_reason = "Confirmation response plan_id or decision mismatch."
                normalized_confirm = ConfirmationResult(
                    confirmed=False,
                    decision="invalid_response",
                    plan_id=plan.plan_id,
                    reason=fail_reason,
                    helper_exit_code=confirm_res.helper_exit_code,
                )
            else:
                fail_status = confirm_res.decision
                fail_reason = confirm_res.reason
                normalized_confirm = confirm_res

            self.plan_store.invalidate_plan(
                plan.plan_id,
                reason=fail_reason,
                status=fail_status,
            )
            self._audit(
                tool_name="tier3_confirm_dry_run",
                status=fail_status,
                project_id=plan.project_id,
                command=command,
                cwd=canonical_cwd,
                risk_level=plan.risk_level,
                risk_reasons=(format_safe_error(fail_reason, max_chars=256),),
                authorization="tier3_native_confirm",
                confirmation=fail_status,
            )
            return DryRunDispatchResult(
                accepted=False,
                dry_run_invoked=False,
                executed_real_command=False,
                status=fail_status,
                reason=fail_reason,
                plan_id=plan.plan_id,
                confirmation=normalized_confirm,
            )

        # Re-resolve current project & workspace after confirmation returns, then verify & consume atomically.
        try:
            post_project_name, _, post_checkout = self._resolve_checkout_no_subprocess(project, worktree)
            post_canonical_cwd = post_checkout.resolve()
            # Check both the active runtime selection and the current on-disk
            # authorization. A stale runtime snapshot cannot grant access.
            with self.projects.snapshot(refresh_from_disk=True):
                # Preserve the active session's selected project when the
                # stored global default points at a different project.
                disk_project, _, disk_checkout = self._resolve_checkout_no_subprocess(post_project_name, worktree)
                disk_cwd = disk_checkout.resolve()
            if (post_project_name, post_canonical_cwd) == (plan.project_id, Path(plan.canonical_cwd)):
                post_project_name, post_canonical_cwd = disk_project, disk_cwd
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError):
            safe_reason = "Project authorization could not be verified after confirmation."
            self.plan_store.invalidate_plan(
                plan.plan_id,
                reason=safe_reason,
                status="rejected",
            )
            self._audit(
                tool_name="tier3_confirm_dry_run",
                status="workspace_unavailable",
                project_id=project_name,
                command=command,
                cwd=canonical_cwd,
                risk_level=plan.risk_level,
                risk_reasons=(safe_reason,),
                authorization="tier3_post_confirm_check",
                confirmation="invalidated",
            )
            return DryRunDispatchResult(
                accepted=False,
                dry_run_invoked=False,
                executed_real_command=False,
                status="workspace_unavailable",
                reason=safe_reason,
                plan_id=plan.plan_id,
                confirmation=confirm_res,
            )

        postcheck = self.plan_store.validate_plan(
            plan.plan_id,
            command=command,
            project_id=post_project_name,
            canonical_cwd=post_canonical_cwd,
            env_policy_version=self.env_policy_version,
            risk_policy_version=self.risk_policy_version,
            consume=True,
        )
        if not postcheck.ok or postcheck.plan is None:
            self._audit(
                tool_name="tier3_confirm_dry_run",
                status=postcheck.code,
                project_id=post_project_name,
                command=command,
                cwd=post_canonical_cwd,
                risk_level=plan.risk_level,
                risk_reasons=(postcheck.reason,),
                authorization="tier3_post_confirm_check",
                confirmation="invalidated",
            )
            return DryRunDispatchResult(
                accepted=False,
                dry_run_invoked=False,
                executed_real_command=False,
                status=postcheck.code,
                reason=postcheck.reason,
                plan_id=plan.plan_id,
                confirmation=confirm_res,
            )

        payload = dry_run_executor(postcheck.plan)
        self._audit(
            tool_name="tier3_confirm_dry_run",
            status="dry_run_ok",
            project_id=postcheck.plan.project_id,
            command=command,
            cwd=post_canonical_cwd,
            risk_level=postcheck.plan.risk_level,
            risk_reasons=postcheck.plan.risk_reasons,
            authorization="tier3_native_confirm",
            confirmation="execute_once",
        )
        return DryRunDispatchResult(
            accepted=True,
            dry_run_invoked=True,
            executed_real_command=False,
            status="dry_run_ok",
            reason="Plan verified and confirmed once; dispatched to side-effect-free test double.",
            plan_id=postcheck.plan.plan_id,
            confirmation=confirm_res,
            dry_run_payload=payload,
        )


def register_phase5_preview_tools(
    mcp: FastMCP,
    projects: Projects,
    *,
    audit_logger: AuditLogger | None = None,
    plan_store: ShellPlanStore | None = None,
) -> ShellPreviewService:
    """Register ONLY `preview_shell_command` on FastMCP (no shell execution endpoint in Batch 1)."""
    service = ShellPreviewService(
        projects,
        audit_logger=audit_logger,
        plan_store=plan_store,
    )

    @mcp.tool(
        name="preview_shell_command",
        description=(
            "Analyze a shell command's risk and create a short-lived, single-use preview plan "
            "bound to the project, canonical working directory, and policy versions. "
            "Does NOT execute the command or spawn any subprocess."
        ),
        annotations=_PREVIEW_ANNOTATIONS,
    )
    def preview_shell_command(
        command: str,
        project: str | None = None,
        worktree: str | None = None,
        impact_summary: str | None = None,
    ) -> dict[str, Any]:
        try:
            return service.preview_command(
                command,
                project=project,
                worktree=worktree,
                impact_summary=impact_summary,
            )
        except Exception as exc:
            raise RuntimeError(
                format_controlled_tool_error(exc, known_paths=())
            ) from None

    return service
