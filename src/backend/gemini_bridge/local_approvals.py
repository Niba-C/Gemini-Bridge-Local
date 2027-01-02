"""TTL-scoped L2/L3 capability leases and out-of-band SHA-256 payload-bound approval broker."""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import threading
import time
import uuid
from typing import Callable

from . import local_host_policy as storage
from .local_agent_state import BridgeError, locked
from .local_egress_proxy import validate_domain_pattern
from .local_runtime import macos_real_home
from .local_violations import is_protected_write_target
from .local_workspaces import SANDBOX_PRESETS

SCOPE_TYPES = ("preset", "net_domain", "fs_write", "unsandboxed", "remote")
MAX_L2_TTL_MINUTES = 480
MAX_L3_TTL_MINUTES = 15
MAX_REMOTE_TTL_MINUTES = 240
MANAGER_ONLINE_WINDOW_SECONDS = 15.0
TICKET_TTL_SECONDS = 300.0
DEFAULT_APPROVAL_WAIT_SECONDS = 8.0
ELEVATION_CALL_BUDGET_SECONDS = 12.0
MAX_APPROVAL_WAIT_SECONDS = 15.0
MAX_TICKET_POLL_WAIT_SECONDS = 12.0
MAX_TICKETS = 200
MAX_DENIED_CACHE = 500
REMOTE_SCOPE_RE = (
    r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}:"
    r"(?:http:[A-Za-z0-9][A-Za-z0-9._-]{0,63}"
    r"|transfer(?::[A-Za-z0-9][A-Za-z0-9._-]{0,63})?"
    r"|task:[A-Za-z0-9][A-Za-z0-9._-]{0,63}"
    r"|\*)$"
)


def _home_dirs() -> tuple[Path, ...]:
    homes = [Path.home().resolve(strict=False)]
    try:
        real = macos_real_home().resolve(strict=False)
        if real not in homes:
            homes.append(real)
    except OSError:
        pass
    return tuple(homes)


def validate_scope(
    scope_type: str,
    target: str,
    *,
    bridge_root: Path | None = None,
    bridge_state: Path | None = None,
) -> tuple[str, str, list | None]:
    """Validate elevation scope & target. Return (level, canonical_target, target_identity)."""
    if scope_type not in SCOPE_TYPES:
        raise BridgeError("invalid_elevation_scope")
    if not isinstance(target, str) or not target.strip():
        raise BridgeError("invalid_elevation_target")
    if scope_type == "preset":
        clean = target.strip()
        if clean not in SANDBOX_PRESETS:
            raise BridgeError("invalid_sandbox_preset", allowed=list(SANDBOX_PRESETS))
        return "L2", clean, None
    if scope_type == "net_domain":
        try:
            clean = validate_domain_pattern(target)
        except ValueError:
            raise BridgeError("invalid_net_domain") from None
        return "L2", clean, None
    if scope_type == "fs_write":
        raw = Path(target).expanduser()
        if not raw.is_absolute():
            raise BridgeError("unsafe_fs_write_target")
        try:
            resolved = raw.resolve(strict=True)
        except (OSError, RuntimeError, ValueError):
            raise BridgeError("unsafe_fs_write_target") from None
        if not resolved.is_dir():
            raise BridgeError("unsafe_fs_write_target")
        if is_protected_write_target(
            resolved,
            home_dirs=_home_dirs(),
            bridge_root=bridge_root,
            bridge_state=bridge_state,
        ):
            raise BridgeError("unsafe_fs_write_target")
        return "L2", str(resolved), storage.path_identity(resolved)
    if scope_type == "remote":
        import re
        clean = target.strip()
        if not re.fullmatch(REMOTE_SCOPE_RE, clean):
            raise BridgeError("invalid_elevation_target")
        return "REMOTE", clean, None
    # scope_type == "unsandboxed"
    return "L3", "host_unsandboxed", None


def remote_payload_hash(op: str, host_id: str, canonical_args: dict) -> str:
    canonical = json.dumps(
        {"op": op, "host_id": host_id, "args": canonical_args},
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def remote_scope_covered(leases: list[dict], host_id: str, requested_target: str) -> bool:
    for item in leases:
        if item.get("scope_type") != "remote" or item.get("level") != "REMOTE":
            continue
        tgt = item.get("target")
        if not isinstance(tgt, str):
            continue
        if tgt == requested_target or tgt == f"{host_id}:*":
            return True
        if tgt == f"{host_id}:transfer" and requested_target.startswith(f"{host_id}:transfer:"):
            return True
    return False


def payload_hash(
    *,
    workspace: str,
    cwd_realpath: str,
    root_identity: str,
    command: str | None,
    argv: list[str] | None,
    env: dict[str, str] | None,
    pty: bool,
    is_daemon: bool,
    scope_type: str,
    target: str,
) -> str:
    canonical = json.dumps(
        {
            "workspace": workspace,
            "cwd": cwd_realpath,
            "root_identity": root_identity,
            "command": command,
            "argv": argv,
            "env": env or {},
            "pty": bool(pty),
            "is_daemon": bool(is_daemon),
            "scope_type": scope_type,
            "target": target,
        },
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _load_leases(state: Path) -> dict:
    mode = storage.read(state / "workspace-mode.json")
    path = state / "leases.json"
    if not os.path.lexists(path):
        return {"format": 1, "installation": mode["installation"], "leases": []}
    doc = storage.read(path)
    if (
        doc.get("format") != 1
        or doc.get("installation") != mode["installation"]
        or not isinstance(doc.get("leases"), list)
    ):
        raise BridgeError("invalid_leases_state")
    return doc


def _save_leases(state: Path, doc: dict) -> None:
    storage.save(state / "leases.json", doc)


def _lease_valid(
    item: dict,
    workspaces: dict,
    now: float,
    *,
    remote_hashes: dict[str, str] | None = None,
    locked_hosts: dict | None = None,
    enabled_hosts: set[str] | None = None,
) -> bool:
    if not isinstance(item, dict):
        return False
    exp = item.get("expires_at")
    if type(exp) not in (int, float) or exp <= now:
        return False
    if item.get("scope_type") == "remote":
        tgt = item.get("target")
        if not isinstance(tgt, str) or ":" not in tgt:
            return False
        host_id = tgt.split(":", 1)[0]
        if remote_hashes is None or host_id not in remote_hashes:
            return False
        if enabled_hosts is not None and host_id not in enabled_hosts:
            return False
        if locked_hosts is not None and host_id in locked_hosts:
            return False
        return item.get("generation") == remote_hashes[host_id]
    ws_name = item.get("workspace")
    ws_row = workspaces.get(ws_name)
    if not ws_row or ws_row.get("access") != "workspace":
        return False
    if item.get("generation") != ws_row.get("generation"):
        return False
    if item.get("root_identity") != ws_row.get("root_identity"):
        return False
    if item.get("scope_type") == "fs_write":
        ident = item.get("target_identity")
        tgt = item.get("target")
        if not ident or not isinstance(tgt, str):
            return False
        try:
            if not storage.same_identity(ident, Path(tgt)):
                return False
        except OSError:
            return False
    return True


def _remote_lease_context(state: Path) -> tuple[dict[str, str], dict, set[str]]:
    try:
        from .local_remote_policy import load_hosts_config, load_locks_doc
        cfg, hashes = load_hosts_config(state)
        locks = load_locks_doc(state).get("locked_hosts", {})
        enabled = {hid for hid, h in cfg.hosts.items() if h.enabled}
        return hashes, locks, enabled
    except (FileNotFoundError, BridgeError, ValueError, OSError):
        return {}, {}, set()


def active_leases(state: Path, *, workspace: str | None = None, scope_type: str | None = None) -> list[dict]:
    """Return unexpired, identity-verified leases, lazily pruning stale entries."""
    from . import local_workspaces as ws

    with locked(state, "leases.lock"):
        doc = _load_leases(state)
        ws_doc = ws.registry(state)["workspaces"]
        r_hashes, r_locks, r_enabled = _remote_lease_context(state)
        now = time.time()
        kept = [
            item for item in doc["leases"]
            if _lease_valid(
                item,
                ws_doc,
                now,
                remote_hashes=r_hashes,
                locked_hosts=r_locks,
                enabled_hosts=r_enabled,
            )
        ]
        if len(kept) != len(doc["leases"]):
            doc["leases"] = kept
            _save_leases(state, doc)
        out = kept
        if workspace is not None:
            out = [item for item in out if item.get("workspace") == workspace]
        if scope_type is not None:
            out = [item for item in out if item.get("scope_type") == scope_type]
        return [dict(item) for item in out]


def grant_remote_lease(
    state: Path,
    host_id: str,
    host_generation: str,
    target: str,
    ttl_minutes: int,
    *,
    granted_by: str = "owner_cli",
    ticket_id: str | None = None,
) -> dict:
    level, canonical_target, _ = validate_scope("remote", target, bridge_state=state)
    if canonical_target.split(":", 1)[0] != host_id:
        raise BridgeError("invalid_elevation_target")
    if type(ttl_minutes) is not int or ttl_minutes < 1 or ttl_minutes > MAX_REMOTE_TTL_MINUTES:
        raise BridgeError("invalid_ttl", max_minutes=MAX_REMOTE_TTL_MINUTES)
    now = time.time()
    entry = dict(
        lease_id=uuid.uuid4().hex,
        workspace=f"remote:{host_id}",
        generation=host_generation,
        root_identity=f"remote:{host_id}",
        level=level,
        scope_type="remote",
        target=canonical_target,
        target_identity=None,
        created_at=now,
        expires_at=now + ttl_minutes * 60.0,
        granted_by=granted_by,
        ticket_id=ticket_id,
    )
    from . import local_workspaces as ws

    with locked(state, "leases.lock"):
        doc = _load_leases(state)
        ws_doc = ws.registry(state)["workspaces"]
        r_hashes, r_locks, r_enabled = _remote_lease_context(state)
        doc["leases"] = [
            item for item in doc["leases"]
            if _lease_valid(
                item,
                ws_doc,
                now,
                remote_hashes=r_hashes,
                locked_hosts=r_locks,
                enabled_hosts=r_enabled,
            )
        ]
        doc["leases"].append(entry)
        _save_leases(state, doc)
    return dict(entry)


def revoke_remote_leases(state: Path, *, host_id: str | None = None) -> dict:
    with locked(state, "leases.lock"):
        doc = _load_leases(state)
        before = len(doc["leases"])
        if host_id is None:
            doc["leases"] = [item for item in doc["leases"] if item.get("scope_type") != "remote"]
        else:
            prefix = f"{host_id}:"
            doc["leases"] = [
                item for item in doc["leases"]
                if not (
                    item.get("scope_type") == "remote"
                    and isinstance(item.get("target"), str)
                    and item["target"].startswith(prefix)
                )
            ]
        removed = before - len(doc["leases"])
        _save_leases(state, doc)
    return {"revoked_count": removed, "host_id": host_id, "remaining": len(doc["leases"])}


def grant_lease(
    state: Path,
    workspace_row: dict,
    scope_type: str,
    target: str,
    ttl_minutes: int,
    *,
    granted_by: str = "owner_cli",
    ticket_id: str | None = None,
    bridge_root: Path | None = None,
) -> dict:
    if workspace_row.get("access") != "workspace":
        raise BridgeError("ro_workspace_escalation_denied")
    level, canonical_target, target_identity = validate_scope(
        scope_type,
        target,
        bridge_root=bridge_root,
        bridge_state=state,
    )
    if type(ttl_minutes) is not int or ttl_minutes < 1:
        raise BridgeError("invalid_l3_ttl" if level == "L3" else "invalid_ttl")
    if level == "L3" and ttl_minutes > MAX_L3_TTL_MINUTES:
        raise BridgeError("invalid_l3_ttl", max_minutes=MAX_L3_TTL_MINUTES)
    if level == "L2" and ttl_minutes > MAX_L2_TTL_MINUTES:
        raise BridgeError("invalid_ttl", max_minutes=MAX_L2_TTL_MINUTES)

    now = time.time()
    entry = dict(
        lease_id=uuid.uuid4().hex,
        workspace=workspace_row["name"],
        generation=workspace_row["generation"],
        root_identity=workspace_row["root_identity"],
        level=level,
        scope_type=scope_type,
        target=canonical_target,
        target_identity=target_identity,
        created_at=now,
        expires_at=now + ttl_minutes * 60.0,
        granted_by=granted_by,
        ticket_id=ticket_id,
    )
    from . import local_workspaces as ws

    with locked(state, "leases.lock"):
        doc = _load_leases(state)
        ws_doc = ws.registry(state)["workspaces"]
        r_hashes, r_locks, r_enabled = _remote_lease_context(state)
        doc["leases"] = [
            item for item in doc["leases"]
            if _lease_valid(
                item,
                ws_doc,
                now,
                remote_hashes=r_hashes,
                locked_hosts=r_locks,
                enabled_hosts=r_enabled,
            )
        ]
        doc["leases"].append(entry)
        _save_leases(state, doc)
    return dict(entry)


def revoke_lease(state: Path, lease_id: str) -> dict:
    with locked(state, "leases.lock"):
        doc = _load_leases(state)
        before = len(doc["leases"])
        doc["leases"] = [item for item in doc["leases"] if item.get("lease_id") != lease_id]
        if len(doc["leases"]) == before:
            raise BridgeError("unknown_lease")
        _save_leases(state, doc)
    return {"revoked": lease_id, "remaining": len(doc["leases"])}


def revoke_all_leases(state: Path, *, level: str | None = None) -> dict:
    with locked(state, "leases.lock"):
        doc = _load_leases(state)
        before = len(doc["leases"])
        if level is None:
            doc["leases"] = []
        else:
            doc["leases"] = [item for item in doc["leases"] if item.get("level") != level]
        removed = before - len(doc["leases"])
        _save_leases(state, doc)
    return {"revoked_count": removed, "level": level, "remaining": len(doc["leases"])}


@dataclass
class ApprovalTicket:
    ticket_id: str
    workspace: str
    cwd: str
    root_identity: str
    generation: str
    client_session_id: str | None
    command_preview: str
    scope_type: str
    target: str
    target_identity: list | None
    risk_level: str  # "L2" | "L3"
    reason: str
    requested_ttl_minutes: int | None
    payload_hash: str
    violations: list[dict]
    created_at: float
    expires_at: float
    status: str = "pending_approval"  # pending_approval | approving | approved | denied | consumed | expired
    decision_mode: str | None = None  # "once" | "lease"
    lease_id: str | None = None
    command_full: str = ""
    command_full_length: int = 0
    command_truncated: bool = False
    env_overrides: dict[str, str] = field(default_factory=dict)
    event: threading.Event = field(default_factory=threading.Event, repr=False)

    def public(self) -> dict:
        return dict(
            ticket_id=self.ticket_id,
            workspace=self.workspace,
            cwd=self.cwd,
            command_preview=self.command_preview,
            command_full=self.command_full or self.command_preview,
            command_full_length=self.command_full_length or len(self.command_preview),
            command_truncated=self.command_truncated,
            env_overrides=dict(self.env_overrides),
            scope_type=self.scope_type,
            target=self.target,
            risk_level=self.risk_level,
            reason=self.reason,
            requested_ttl_minutes=self.requested_ttl_minutes,
            status=self.status,
            decision_mode=self.decision_mode,
            lease_id=self.lease_id,
            violations=self.violations[:10],
            created_at=self.created_at,
            expires_at=self.expires_at,
        )


class ApprovalBroker:
    """In-daemon out-of-band approval broker with SHA-256 TOCTOU binding & denial cache."""

    def __init__(self, state: Path, *, bridge_root: Path | None = None):
        self.state = state
        self.bridge_root = bridge_root
        self._lock = threading.Lock()
        self._tickets: dict[str, ApprovalTicket] = {}
        self._denied_scopes: OrderedDict[tuple, float] = OrderedDict()
        self._denied_hashes: OrderedDict[tuple, float] = OrderedDict()
        self._last_manager_poll_at: float = 0.0

    def mark_manager_seen(self) -> None:
        with self._lock:
            self._last_manager_poll_at = time.monotonic()

    def is_manager_online(self, max_age: float = MANAGER_ONLINE_WINDOW_SECONDS) -> bool:
        with self._lock:
            return self._last_manager_poll_at > 0 and (time.monotonic() - self._last_manager_poll_at) <= max_age

    def _prune_locked(self, now: float) -> None:
        for t in self._tickets.values():
            if t.status in ("pending_approval", "approved") and t.expires_at <= now:
                t.status = "expired"
                t.event.set()
        if len(self._tickets) > MAX_TICKETS:
            ordered = sorted(self._tickets.values(), key=lambda t: t.created_at)
            for t in ordered[: len(self._tickets) - MAX_TICKETS]:
                if t.status != "pending_approval":
                    self._tickets.pop(t.ticket_id, None)

    def is_denied(
        self,
        client_session_id: str | None,
        workspace: str,
        scope_type: str,
        target: str,
        p_hash: str,
    ) -> bool:
        sid = client_session_id or "__default__"
        with self._lock:
            return (
                (sid, workspace, scope_type, target) in self._denied_scopes
                or (sid, workspace, p_hash) in self._denied_hashes
            )

    def _record_denial_locked(self, scope_key: tuple, hash_key: tuple) -> None:
        now = time.time()
        self._denied_scopes[scope_key] = now
        self._denied_scopes.move_to_end(scope_key)
        while len(self._denied_scopes) > MAX_DENIED_CACHE:
            self._denied_scopes.popitem(last=False)
        self._denied_hashes[hash_key] = now
        self._denied_hashes.move_to_end(hash_key)
        while len(self._denied_hashes) > MAX_DENIED_CACHE:
            self._denied_hashes.popitem(last=False)

    def _verify_fs_write_target(self, target: str, target_identity: list | None) -> None:
        tgt = Path(target)
        try:
            if target_identity is None or not storage.same_identity(target_identity, tgt):
                raise BridgeError("unsafe_fs_write_target")
            resolved = tgt.resolve(strict=True)
        except (OSError, RuntimeError, ValueError):
            raise BridgeError("unsafe_fs_write_target") from None
        if not resolved.is_dir() or is_protected_write_target(
            resolved,
            home_dirs=_home_dirs(),
            bridge_root=self.bridge_root,
            bridge_state=self.state,
        ):
            raise BridgeError("unsafe_fs_write_target")

    def create_ticket(
        self,
        *,
        workspace_row: dict,
        cwd: str,
        client_session_id: str | None,
        command_preview: str,
        scope_type: str,
        target: str,
        target_identity: list | None,
        risk_level: str,
        reason: str,
        requested_ttl_minutes: int | None,
        p_hash: str,
        violations: list[dict] | None = None,
        command_full: str = "",
        command_full_length: int = 0,
        command_truncated: bool = False,
        env_overrides: dict[str, str] | None = None,
    ) -> ApprovalTicket:
        now = time.time()
        ticket = ApprovalTicket(
            ticket_id=uuid.uuid4().hex,
            workspace=workspace_row["name"],
            cwd=cwd,
            root_identity=workspace_row["root_identity"],
            generation=workspace_row["generation"],
            client_session_id=client_session_id,
            command_preview=command_preview[:300],
            command_full=(command_full or command_preview)[:4096],
            command_full_length=command_full_length or len(command_full or command_preview),
            command_truncated=bool(command_truncated or len(command_full or command_preview) > 300),
            env_overrides=dict(env_overrides or {}),
            scope_type=scope_type,
            target=target,
            target_identity=target_identity,
            risk_level=risk_level,
            reason=reason[:500],
            requested_ttl_minutes=requested_ttl_minutes,
            payload_hash=p_hash,
            violations=list(violations or [])[:20],
            created_at=now,
            expires_at=now + TICKET_TTL_SECONDS,
        )
        with self._lock:
            self._prune_locked(now)
            self._tickets[ticket.ticket_id] = ticket
        return ticket

    def wait_for_decision(
        self,
        ticket_id: str,
        timeout_seconds: float = DEFAULT_APPROVAL_WAIT_SECONDS,
        progress_cb: Callable[[float], None] | None = None,
        stop_event: threading.Event | None = None,
    ) -> str:
        with self._lock:
            ticket = self._tickets.get(ticket_id)
            if ticket is None:
                raise BridgeError("unknown_ticket")
        deadline = time.monotonic() + max(0.0, timeout_seconds)
        start = time.monotonic()
        last_progress = start
        while True:
            with self._lock:
                now = time.time()
                self._prune_locked(now)
                cur_status = ticket.status
                if cur_status not in ("pending_approval", "approving"):
                    return cur_status
                exp_left = max(0.0, ticket.expires_at - now)
            if stop_event is not None and stop_event.is_set():
                return cur_status
            left = deadline - time.monotonic()
            if left <= 0:
                return "pending_approval"
            step_cap = 0.25 if stop_event is not None else 5.0
            slice_s = min(step_cap, left, max(0.01, exp_left))
            woke = ticket.event.wait(slice_s)
            now_m = time.monotonic()
            if not woke and progress_cb is not None and now_m - last_progress >= 5.0:
                last_progress = now_m
                progress_cb(now_m - start)

    def get_ticket(self, ticket_id: str) -> ApprovalTicket:
        with self._lock:
            self._prune_locked(time.time())
            ticket = self._tickets.get(ticket_id)
            if ticket is None:
                raise BridgeError("unknown_ticket")
            return ticket

    def status(self, ticket_id: str) -> dict:
        return self.get_ticket(ticket_id).public()

    def list_tickets(self, *, only_pending: bool = False) -> list[dict]:
        with self._lock:
            self._prune_locked(time.time())
            rows = sorted(self._tickets.values(), key=lambda t: t.created_at, reverse=True)
            if only_pending:
                rows = [t for t in rows if t.status == "pending_approval"]
            return [t.public() for t in rows]

    def pending_count(self) -> int:
        with self._lock:
            self._prune_locked(time.time())
            return sum(1 for t in self._tickets.values() if t.status == "pending_approval")

    def find_reusable(
        self,
        *,
        workspace: str,
        payload_hash: str,
        generation: str,
    ) -> ApprovalTicket | None:
        with self._lock:
            self._prune_locked(time.time())
            matches = [
                t
                for t in self._tickets.values()
                if t.workspace == workspace
                and t.payload_hash == payload_hash
                and t.generation == generation
                and t.status in ("approved", "pending_approval", "approving")
            ]
            if not matches:
                return None
            matches.sort(key=lambda t: (t.status == "approved", t.created_at), reverse=True)
            return matches[0]

    def recently_denied(self, *, workspace: str, payload_hash: str) -> bool:
        now = time.time()
        with self._lock:
            self._prune_locked(now)
            return any(
                t.status == "denied"
                and t.workspace == workspace
                and t.payload_hash == payload_hash
                and now - t.created_at < TICKET_TTL_SECONDS
                for t in self._tickets.values()
            )

    def open_tickets(self, *, limit: int = 20) -> list[dict]:
        now = time.time()
        with self._lock:
            self._prune_locked(now)
            rows = [
                t
                for t in self._tickets.values()
                if t.status in ("pending_approval", "approving", "approved")
                or (t.status == "denied" and now - t.created_at < TICKET_TTL_SECONDS)
            ]
            rows.sort(key=lambda t: t.created_at, reverse=True)
            return [
                dict(
                    ticket_id=t.ticket_id,
                    status=t.status,
                    workspace=t.workspace,
                    cwd=t.cwd,
                    scope_type=t.scope_type,
                    target=t.target,
                    risk_level=t.risk_level,
                    command_preview=t.command_preview,
                    decision_mode=t.decision_mode,
                    created_at=t.created_at,
                    expires_at=t.expires_at,
                )
                for t in rows[: max(0, limit)]
            ]

    def approve(self, ticket_id: str, *, mode: str = "once", ttl_minutes: int | None = None) -> dict:
        if mode not in ("once", "lease"):
            raise BridgeError("invalid_approval_mode")
        from . import local_workspaces as ws

        with self._lock:
            self._prune_locked(time.time())
            ticket = self._tickets.get(ticket_id)
            if ticket is None:
                raise BridgeError("unknown_ticket")
            if ticket.status == "expired":
                raise BridgeError("approval_ticket_expired")
            if ticket.status != "pending_approval":
                raise BridgeError("approval_ticket_consumed")
            ticket.status = "approving"
            ws_name = ticket.workspace
            gen = ticket.generation
            root_ident = ticket.root_identity
            scope_type = ticket.scope_type
            target = ticket.target
            target_ident = ticket.target_identity
            risk = ticket.risk_level
            req_ttl = ticket.requested_ttl_minutes

        lease_obj = None
        try:
            if scope_type == "remote":
                from .local_remote_policy import load_hosts_config, load_locks_doc
                host_id = target.split(":", 1)[0]
                cfg, hashes = load_hosts_config(self.state)
                locks = load_locks_doc(self.state).get("locked_hosts", {})
                host_cfg = cfg.hosts.get(host_id)
                if not host_cfg or not host_cfg.enabled:
                    raise BridgeError("unknown_remote_host")
                if host_id in locks:
                    raise BridgeError("remote_host_locked", host_id=host_id)
                if hashes.get(host_id) != gen:
                    raise BridgeError("remote_host_changed", host_id=host_id)
                if mode == "lease":
                    chosen_ttl = ttl_minutes if ttl_minutes is not None else (
                        req_ttl if req_ttl is not None else 30
                    )
                    lease_obj = grant_remote_lease(
                        self.state,
                        host_id,
                        gen,
                        target,
                        chosen_ttl,
                        granted_by="approval",
                        ticket_id=ticket_id,
                    )
            else:
                ws_row = ws.registry(self.state)["workspaces"].get(ws_name)
                if (
                    not ws_row
                    or ws_row.get("access") != "workspace"
                    or ws_row.get("generation") != gen
                    or ws_row.get("root_identity") != root_ident
                ):
                    raise BridgeError("workspace_changed")
                if scope_type == "fs_write":
                    self._verify_fs_write_target(target, target_ident)
                if mode == "lease":
                    chosen_ttl = ttl_minutes if ttl_minutes is not None else (
                        req_ttl if req_ttl is not None else (10 if risk == "L3" else 30)
                    )
                    lease_obj = grant_lease(
                        self.state,
                        ws_row,
                        scope_type,
                        target,
                        chosen_ttl,
                        granted_by="approval",
                        ticket_id=ticket_id,
                        bridge_root=self.bridge_root,
                    )
        except BaseException:
            if lease_obj is not None:
                try:
                    revoke_lease(self.state, lease_obj["lease_id"])
                except Exception:
                    pass
            with self._lock:
                if ticket.status == "approving":
                    ticket.status = "expired" if ticket.expires_at <= time.time() else "pending_approval"
                    if ticket.status == "expired":
                        ticket.event.set()
            raise

        with self._lock:
            if ticket.status != "approving":
                bad_lease = lease_obj["lease_id"] if lease_obj is not None else None
            else:
                bad_lease = None
                ticket.status = "approved"
                ticket.decision_mode = mode
                ticket.lease_id = lease_obj["lease_id"] if lease_obj else None
                ticket.event.set()
                result = ticket.public()
        if bad_lease is not None:
            try:
                revoke_lease(self.state, bad_lease)
            except Exception:
                pass
            raise BridgeError("approval_ticket_consumed")
        if lease_obj:
            result["lease"] = lease_obj
        return result

    def deny(self, ticket_id: str, *, lock_session: bool = True) -> dict:
        with self._lock:
            self._prune_locked(time.time())
            ticket = self._tickets.get(ticket_id)
            if ticket is None:
                raise BridgeError("unknown_ticket")
            if ticket.status == "expired":
                raise BridgeError("approval_ticket_expired")
            if ticket.status != "pending_approval":
                raise BridgeError("approval_ticket_consumed")
            ticket.status = "denied"
            if lock_session:
                sid = ticket.client_session_id or "__default__"
                self._record_denial_locked(
                    (sid, ticket.workspace, ticket.scope_type, ticket.target),
                    (sid, ticket.workspace, ticket.payload_hash),
                )
            ticket.event.set()
            return ticket.public()

    def consume_approved_ticket(
        self,
        ticket_id: str,
        expected_payload_hash: str,
        *,
        current_generation: str | None = None,
    ) -> ApprovalTicket:
        with self._lock:
            self._prune_locked(time.time())
            ticket = self._tickets.get(ticket_id)
            if ticket is None:
                raise BridgeError("unknown_ticket")
            if ticket.status == "expired":
                raise BridgeError("approval_ticket_expired")
            if ticket.status == "denied":
                raise BridgeError("elevation_denied")
            if ticket.status == "consumed":
                raise BridgeError("approval_ticket_consumed")
            if ticket.status != "approved":
                raise BridgeError("approval_not_granted")
            if current_generation is not None and ticket.generation != current_generation:
                ticket.status = "expired"
                raise BridgeError("workspace_changed")
            if ticket.payload_hash != expected_payload_hash:
                raise BridgeError("approval_payload_mismatch")
            scope_type = ticket.scope_type
            target = ticket.target
            target_ident = ticket.target_identity
            ticket.status = "consumed"
        if scope_type == "fs_write":
            try:
                self._verify_fs_write_target(target, target_ident)
            except BridgeError:
                with self._lock:
                    ticket.status = "expired"
                raise
        return ticket
