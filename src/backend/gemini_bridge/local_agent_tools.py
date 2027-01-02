"""Strict shared RPC schemas. The daemon revalidates independently of the MCP client."""
from typing import Annotated, Any, Literal
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from .local_agent_state import BridgeError

RequestID = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,95}$")]
SnapID = Annotated[str, Field(pattern=r"^\d{8}T\d{6}Z-[0-9a-f]{12}$")]
PathArg = Annotated[str, Field(min_length=1, max_length=4096)]
Name = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")]
Digest = Annotated[str, Field(pattern="^[a-f0-9]{64}$")]
SessionID = Annotated[str, Field(pattern="^[a-f0-9]{32}$")]
TicketID = Annotated[str, Field(pattern="^[a-f0-9]{32}$")]
Duration = Annotated[int, Field(ge=1, le=86400)]
Positive = Annotated[int, Field(ge=1, le=2147483647)]
Status = Literal["running", "succeeded", "failed", "timed_out", "cancelled", "interrupted", "sandbox_blocked"]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)


class Workspace(Strict):
    """Discover available workspaces, engines, tools, daemon, pause, active sessions and recent changes."""
    workspace: Name | None = None


class Scope(Workspace):
    path: PathArg | None = None


class ListDir(Scope):
    """List a bounded directory tree. Paths may be absolute or relative to a workspace."""
    max_depth: int = Field(2, ge=1, le=32)
    include_hidden: bool = False
    max_entries: int = Field(300, ge=1, le=3000)


class Find(Scope):
    """Find files or directories using a glob or substring. Heavy cache folders are skipped."""
    include_hidden: bool = False
    include_ignored: bool = False
    pattern: PathArg
    file_type: Literal["any", "file", "dir"] = "any"
    max_results: int = Field(200, ge=1, le=2000)


class Search(Scope):
    """Search text with ripgrep or a Python fallback. Returns matching lines and optional context."""
    include_hidden: bool = False
    include_ignored: bool = False
    query: PathArg
    glob: PathArg | None = None
    is_regex: bool = False
    case_sensitive: bool = False
    context_lines: int = Field(0, ge=0, le=20)
    max_results: int = Field(100, ge=1, le=1000)


class Read(Workspace):
    """Read UTF-8 line ranges with SHA-256, inspect binary files, view images or extract/render 1-based PDF pages."""
    path: PathArg
    start_line: Positive | None = None
    end_line: Positive | None = None
    max_bytes: int = Field(262144, ge=1, le=1048576)
    as_image: bool = True
    max_dimension: int = Field(2048, ge=64, le=4096)
    pdf_start_page: Positive | None = None
    pdf_end_page: Positive | None = None
    pdf_render_page: Positive | None = None


class Git(Scope):
    """Inspect Git status, changes or history. Use -- before file names. No write flags or external diffs."""
    action: Literal["status", "diff", "log", "branch", "show", "blame", "rev-parse", "ls-files", "tag", "stash-list"]
    args: list[PathArg] | None = Field(None, max_length=128)
    max_bytes: int = Field(131072, ge=1, le=1048576)


class Check(Strict):
    """List recent sessions and open approval tickets, poll one by session_id, or check/long-poll an approval ticket via ticket_id (wait_seconds waits up to 12s for approval/denial/expiry)."""
    session_id: SessionID | None = None
    ticket_id: TicketID | None = None
    tail_lines: int = Field(100, ge=1, le=2000)
    offset_bytes: int | None = Field(None, ge=0, le=2**63-1)
    wait_seconds: float = Field(0.0,ge=0,le=30)
    wait_for_pattern: str | None = Field(None,min_length=1,max_length=256)
    strip_ansi: bool = False
    grep_regex: bool = False
    grep_case_sensitive: bool = True
    grep: str | None = Field(None, max_length=512)
    status: Status | None = None
    limit: int = Field(30, ge=1, le=200)

    @model_validator(mode="after")
    def check_target(self):
        if self.ticket_id is not None and self.session_id is not None:
            raise ValueError("cannot combine ticket_id with session_id")
        return self


class Replacement(Strict):
    old_text: str = Field(min_length=1)
    new_text: str
    replace_all: bool = False


class Edit(Workspace):
    """Replace exact text once, all matches, or ordered edits atomically. Use expected_sha256 to guard against drift."""
    request_id: RequestID | None = None
    path: PathArg
    old_text: str | None = Field(None, min_length=1)
    new_text: str | None = None
    edits: list[Replacement] | None = Field(None, min_length=1, max_length=256)
    replace_all: bool = False
    expected_sha256: Digest | None = None

    @model_validator(mode="after")
    def check_form(self):
        if (self.edits is not None and (self.old_text is not None or self.new_text is not None or self.replace_all)
                or self.edits is None and (self.old_text is None or self.new_text is None)):
            raise ValueError("provide a text pair or edits")
        return self


class Write(Workspace):
    """Create, overwrite or append a UTF-8 file and receive a snapshot_id. Missing parent folders are created."""
    request_id: RequestID | None = None
    path: PathArg
    content: str
    mode: Literal["create", "overwrite", "append"] = "overwrite"
    expected_sha256: Digest | None = None


class Patch(Workspace):
    """Apply one atomic Codex Begin Patch or unified diff. Include exact context. All files share one snapshot."""
    request_id: RequestID | None = None
    patch: str = Field(min_length=1, max_length=4 << 20)


class Manage(Workspace):
    """Make a directory, move/copy without overwrite, or trash an item. Check trashed_path and trash_fallback for a private recovery location."""
    request_id: RequestID | None = None
    action: Literal["mkdir", "move", "copy", "delete"]
    path: PathArg
    destination: PathArg | None = None


class Rollback(Strict):
    """Undo a snapshot or the latest reversible operation. Force overwrites drift and creates an inverse snapshot."""
    request_id: RequestID | None = None
    workspace: Name | None = None
    snapshot_id: SnapID | None = None
    to_snapshot_id: SnapID | None = None
    paths: list[PathArg] | None = Field(None,min_length=1,max_length=256)
    force: bool = False

    @model_validator(mode="after")
    def scope(self):
        if self.to_snapshot_id and (self.snapshot_id or self.paths):
            raise ValueError("to_snapshot_id cannot be combined with snapshot_id or paths")
        return self


class ElevationRequest(Strict):
    """Structured out-of-band elevation request reviewed in Gemini Bridge Manager."""
    scope_type: Literal["preset", "net_domain", "fs_write", "unsandboxed"]
    target: str = Field(min_length=1, max_length=512)
    reason: str = Field(min_length=1, max_length=500)
    requested_ttl_minutes: int | None = Field(None, ge=1, le=480)

    @model_validator(mode="after")
    def cap_l3_ttl(self):
        if self.scope_type == "unsandboxed" and self.requested_ttl_minutes is not None and self.requested_ttl_minutes > 15:
            raise ValueError("invalid_l3_ttl: requested_ttl_minutes must be <= 15 for unsandboxed")
        return self


class Run(Workspace):
    """Execute argv or shell command in a Seatbelt sandbox (L1 default on workspace, L0 read-only opt-in). On sandbox_blocked, inspect suggested_elevation and retry with structured elevation (waits up to 8s or returns pending_approval + ticket_id; prompt stays open 5 min). Poll with check_session(ticket_id=..., wait_seconds=10). Once approved, either retry with approval_ticket_id WITHOUT elevation (mutually exclusive) or resend the identical call with elevation (no approval_ticket_id) to auto-reuse it; if ticket_id was lost on timeout, call check_session() and read approvals. Never retry after user_denied_final."""
    request_id: RequestID | None = None
    wait_for_pattern: str | None = Field(None,min_length=1,max_length=256)
    strip_ansi: bool = False
    command: str | None = Field(None, min_length=1, max_length=65536)
    argv: list[str] | None = Field(None, min_length=1, max_length=512)
    cwd: PathArg | None = None
    env: dict[str, str] | None = Field(None, max_length=256)
    wait_seconds: float = Field(15.0, ge=0, le=60)
    timeout_seconds: Duration = 600
    pty: bool = False
    is_daemon: bool = False
    track_artifacts: bool = False
    elevation: ElevationRequest | None = None
    approval_ticket_id: TicketID | None = None

    @model_validator(mode="after")
    def check_form(self):
        if (self.command is None) == (self.argv is None):
            raise ValueError("provide exactly one of command and argv")
        if self.elevation is not None and self.approval_ticket_id is not None:
            raise ValueError("provide either elevation or approval_ticket_id, not both")
        return self


class Control(Strict):
    """Send text/Ctrl+C/Ctrl+D to an interactive process or terminate the session and its process group."""
    request_id: RequestID | None = None
    session_id: SessionID
    action: Literal["send_input", "kill"]
    wait_seconds: float = Field(0.5,ge=0,le=10)
    strip_ansi: bool = False
    input_text: str | None = Field(None, max_length=65536)
    append_newline: bool = False


CORE = {
    "workspace_info": Workspace, "list_dir": ListDir, "find_files": Find, "grep_search": Search,
    "read_file": Read, "git_read": Git, "check_session": Check, "edit_file": Edit,
    "write_file": Write, "apply_patch": Patch, "manage_files": Manage, "rollback_change": Rollback,
    "run_command": Run, "control_session": Control,
}
READ_ONLY = frozenset(("workspace_info", "list_dir", "find_files", "grep_search", "read_file",
                       "git_read", "check_session", "inspect_3d_asset", "dcc_sessions",
                       "remote_status", "remote_list_dir", "remote_http_get"))
View = Literal["front", "back", "left", "right", "iso", "top", "closeup_top"]


class Inspect(Workspace):
    """Inspect a 3D asset in headless Blender. Compare scale, topology, UVs and weights with a reference."""
    asset_path: PathArg
    ref_asset_path: PathArg | None = None
    timeout_seconds: Duration = 120


class Render(Inspect):
    """Render selected Blender viewpoints and return a PNG. Set output_path to save the preview."""
    views: list[View] = Field(default=["front", "back", "left", "right"], min_length=1, max_length=7)
    shading: Literal["solid", "material", "wireframe"] = "solid"
    resolution: int = Field(512, ge=128, le=2048)
    output_path: PathArg | None = None
    timeout_seconds: Duration = 180


class Sheet(Workspace):
    """Compose up to 16 image paths or one folder as a labeled PNG sheet. Optionally save to output_path."""
    labels: list[Annotated[str,Field(max_length=128)]] | None = Field(None,min_length=1,max_length=16)
    diff_highlight: bool = False
    image_paths: Annotated[list[PathArg], Field(min_length=1, max_length=16)] | PathArg
    cols: int = Field(0, ge=0, le=16)
    tile_size: int = Field(512, ge=64, le=2048)
    max_width: int = Field(2048, ge=256, le=4096)
    title: str | None = Field(None, max_length=160)
    output_path: PathArg | None = None


class Editors(Workspace):
    """List active local Blender or Unreal editor sessions in registered workspaces."""


class Live(Workspace):
    session_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,96}$")


class Action(Live):
    """Send a standard main-thread action to a local editor. Use params for camera, views or asset paths."""
    action: Literal["ping", "get_state", "set_viewport_camera", "capture_viewport",
                    "reimport_asset", "inspect_asset", "console_command"]
    params: dict[str, Any] = Field(default_factory=dict)
    timeout_seconds: Duration = 60


class Execute(Live):
    """Run a trusted Python script_path or inline code on the editor main thread. Use bridge_args and bridge_result."""
    script_path: PathArg | None = None
    code: str | None = Field(None, min_length=1, max_length=524288)
    args: dict[str, Any] = Field(default_factory=dict)
    timeout_seconds: Duration = 120

    @model_validator(mode="after")
    def check_form(self):
        if (self.code is None) == (self.script_path is None):
            raise ValueError("provide code or script_path")
        return self


DCC = {"inspect_3d_asset": Inspect, "render_3d_preview": Render, "compose_contact_sheet": Sheet,
       "dcc_sessions": Editors, "dcc_live_action": Action, "dcc_live_exec": Execute}


class RemoteStatus(Strict):
    """List pinned remote SSH hosts, lock state, active leases and services, or poll an async remote_run_task job by job_id."""
    host_id: Name | None = None
    job_id: SessionID | None = None


class RemoteListDir(Strict):
    """List files inside an allowlisted remote SFTP root (read-only, filters symlinks and disallowed extensions)."""
    host_id: Name
    remote_root_id: Name
    rel_dir: str = Field("", max_length=1024)
    max_entries: int = Field(200, ge=1, le=200)


class RemoteHttpGet(Strict):
    """Send a read-only GET over SSH direct-tcpip to a pinned loopback HTTP service (e.g. ComfyUI /system_stats, /queue, /history)."""
    host_id: Name
    service_id: Name
    path: str = Field(min_length=1, max_length=1024)
    query: dict[str, str] | None = Field(None, max_length=32)


class RemoteHttpAction(Strict):
    """Send a controlled action over SSH direct-tcpip to a pinned loopback HTTP service (requires remote lease or Manager approval; inspects ComfyUI /prompt workflows from json_body or json_body_local_path and saves /view binaries with snapshot_id)."""
    request_id: RequestID | None = None
    host_id: Name
    service_id: Name
    method: Literal["GET", "POST", "PUT", "DELETE"]
    path: str = Field(min_length=1, max_length=1024)
    query: dict[str, str] | None = Field(None, max_length=32)
    json_body: dict[str, Any] | None = None
    json_body_local_path: PathArg | None = None
    upload_local_path: PathArg | None = None
    save_to_local_path: PathArg | None = None
    workspace: Name | None = None
    overwrite: bool = True
    reason: str | None = Field(None, max_length=500)
    requested_ttl_minutes: int | None = Field(None, ge=1, le=240)
    approval_ticket_id: TicketID | None = None

    @model_validator(mode="after")
    def check_body_sources(self):
        if self.json_body is not None and self.json_body_local_path is not None:
            raise ValueError("provide at most one of json_body and json_body_local_path")
        return self


class RemoteTransfer(Strict):
    """Upload or download a single file via hardened SFTP between a Mac workspace and an allowlisted remote root (requires remote lease or Manager approval; downloads create snapshot_id)."""
    request_id: RequestID | None = None
    host_id: Name
    direction: Literal["upload", "download"]
    local_path: PathArg
    remote_root_id: Name
    remote_rel_path: str = Field(min_length=1, max_length=1024)
    workspace: Name | None = None
    overwrite: bool = False
    reason: str | None = Field(None, max_length=500)
    requested_ttl_minutes: int | None = Field(None, ge=1, le=240)
    approval_ticket_id: TicketID | None = None


class RemoteRunTask(Strict):
    """Execute a typed, zero-shell allowlisted task template on a pinned remote host via restricted dispatcher (requires remote lease or Manager approval; poll async jobs via remote_status)."""
    request_id: RequestID | None = None
    host_id: Name
    template_id: Name
    params: dict[str, Any] = Field(default_factory=dict)
    async_mode: bool = False
    reason: str | None = Field(None, max_length=500)
    requested_ttl_minutes: int | None = Field(None, ge=1, le=240)
    approval_ticket_id: TicketID | None = None


REMOTE = {
    "remote_status": RemoteStatus,
    "remote_list_dir": RemoteListDir,
    "remote_http_get": RemoteHttpGet,
    "remote_http_action": RemoteHttpAction,
    "remote_transfer": RemoteTransfer,
    "remote_run_task": RemoteRunTask,
}
REMOTE_READ_ONLY = frozenset(("remote_status", "remote_list_dir", "remote_http_get"))


def register_agent_tools(enabled):
    """Build a catalog for the current module settings. Use the same models as the host."""
    from mcp.types import Tool, ToolAnnotations
    models = {
        **CORE,
        **(DCC if enabled.get("dcc_3d") else {}),
        **(REMOTE if enabled.get("remote") else {}),
    }
    return {name: Tool(name=name, description=model.__doc__, inputSchema=model.model_json_schema(),
                       annotations=ToolAnnotations(
                           readOnlyHint=name in READ_ONLY,
                           destructiveHint=name not in READ_ONLY | {
                               "render_3d_preview", "compose_contact_sheet",
                               "remote_http_action", "remote_transfer", "remote_run_task",
                           },
                           idempotentHint=name in READ_ONLY,
                           openWorldHint=name in {"run_command", "control_session", "dcc_live_action", "dcc_live_exec"}))
            for name, model in models.items()}



def validated(name, payload, *, drop_request_id=False):
    model = CORE.get(name) or DCC.get(name) or REMOTE.get(name)
    if not model:
        raise BridgeError("unknown_operation")
    try:
        return model.model_validate(payload, strict=True).model_dump(exclude={"request_id"} if drop_request_id else set())
    except ValidationError as exc:
        errors = exc.errors(include_input=False,include_url=False)[:8]
        raise BridgeError("invalid_arguments", fields=[list(e["loc"]) for e in errors],
                          reasons=[e["msg"][:120] for e in errors]) from None
