"""Pure-function security policy, strict universal hosts.json schema, path & L7 validators."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import stat
from typing import Annotated, Any, Literal
from urllib.parse import unquote

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from . import local_host_policy as storage
from .local_agent_state import BridgeError, require_private

SCHEMA_VERSION = "1.3.0"
MAX_HOSTS_CONFIG_BYTES = 1 << 20

HostID = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")]
KeyName = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")]
ExtStr = Annotated[str, Field(pattern=r"^\.[a-z0-9]{1,16}$")]
Fingerprint = Annotated[str, Field(pattern=r"^SHA256:[A-Za-z0-9+/]{43}=?$")]
UserName = Annotated[str, Field(pattern=r"^[a-zA-Z_][a-zA-Z0-9._-]{0,63}$")]

METADATA_IPS = (
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("168.63.129.16"),
    ipaddress.ip_address("fd00:ec2::254"),
)
METADATA_NETS = (
    ipaddress.ip_network("169.254.169.254/32"),
    ipaddress.ip_network("169.254.170.2/32"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("168.63.129.16/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),
)

WINDOWS_RESERVED_NAMES = frozenset({
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
})

COMFYUI_DEFAULT_DENIED_PREFIXES: tuple[str, ...] = (
    "/userdata",
    "/api/userdata",
    "/manager",
    "/api/manager",
    "/experiment",
    "/api/experiment",
    "/extensions",
    "/api/extensions",
)

COMFYUI_DEFAULT_DENIED_NODES: tuple[str, ...] = (
    "FL_CodeNode",
    "SrlEval",
    "EvaluateMultiple",
    "PythonScriptNode",
)

COMFYUI_PATH_LOADER_KEYS = frozenset({
    "image", "image_path", "file", "filename", "filename_prefix", "filepath",
    "file_path", "path", "input_path", "output_path", "video", "audio",
    "directory", "folder", "subfolder", "ckpt_name", "lora_name",
    "vae_name", "model", "model_name", "unet_name", "clip_name",
    "control_net_name", "controlnet_name", "style_model_name",
    "upscale_model", "gligen_name", "embedding", "url",
})

_DANGEROUS_ENCODINGS_RE = re.compile(r"(?i)%(?:2e|2f|5c|00|0d|0a)")
_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.S,
)
_URL_CRED_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)[^/\s@]+@")
_BEARER_RE = re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}")
_SSH_OPT_INJECTION_RE = re.compile(r"(?i)(?:^|\s)-o\s*proxy(?:command|jump)|[$]`|`|\$\(")
_SAFE_SFTP_ROOT_RE = re.compile(r"^/(?:[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*)?$")


class PolicyModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)


class SecurityDefaults(PolicyModel):
    fail_closed_when_manager_offline: bool = True
    allow_arbitrary_exec: Literal[False] = False
    require_host_key_pinning: Literal[True] = True
    max_single_file_bytes: int = Field(536870912, ge=1024, le=8 << 30)
    transfer_window_10m_bytes: int = Field(2147483648, ge=1024, le=64 << 30)
    max_concurrent_tasks_per_host: int = Field(2, ge=1, le=8)
    auto_trip_violation_threshold: int = Field(3, ge=1, le=10)


class TransportConfig(PolicyModel):
    mode: Literal["in_process_ssh2"] = "in_process_ssh2"
    connect_timeout_ms: int = Field(5000, ge=500, le=30000)
    keepalive_interval_ms: int = Field(15000, ge=2000, le=120000)
    keepalive_count_max: int = Field(3, ge=1, le=10)


class KeyProfile(PolicyModel):
    username: UserName
    private_key_name: KeyName

    @field_validator("private_key_name")
    @classmethod
    def no_traversal(cls, v: str) -> str:
        if "/" in v or "\\" in v or ".." in v:
            raise ValueError("private_key_name must be a bare filename")
        return v


class KeyProfiles(PolicyModel):
    worker: KeyProfile | None = None
    sftp: KeyProfile | None = None

    @model_validator(mode="after")
    def require_at_least_one(self) -> "KeyProfiles":
        if self.worker is None and self.sftp is None:
            raise ValueError("at least one key profile (worker or sftp) is required")
        return self


class RemoteRootConfig(PolicyModel):
    remote_path: str = Field(min_length=1, max_length=512)
    sftp_root: str = Field(min_length=1, max_length=256)
    access: Literal["read_only", "read_write"] = "read_only"
    allowed_extensions: list[ExtStr] = Field(min_length=1, max_length=64)
    max_file_bytes: int | None = Field(None, ge=1024, le=8 << 30)

    @field_validator("sftp_root")
    @classmethod
    def validate_sftp_root(cls, v: str) -> str:
        if not _SAFE_SFTP_ROOT_RE.fullmatch(v) or ".." in v.split("/"):
            raise ValueError("sftp_root must be a normalized POSIX absolute path without '..'")
        return v


class HttpRouteRule(PolicyModel):
    method: Literal["GET", "POST", "PUT", "DELETE"]
    path_regex: str = Field(min_length=1, max_length=256)
    rate_limit_per_min: int | None = Field(None, ge=1, le=600)
    save_binary_to_workspace: bool = False

    @field_validator("path_regex")
    @classmethod
    def compile_regex(cls, v: str) -> str:
        try:
            re.compile(v)
        except re.error as exc:
            raise ValueError(f"invalid path_regex: {exc}") from None
        return v


class HttpInterruptRoute(PolicyModel):
    method: Literal["POST", "GET"] = "POST"
    path: str = Field(min_length=1, max_length=128)


class HttpServiceConfig(PolicyModel):
    profile: Literal["comfyui", "generic"] = "generic"
    remote_bind: Literal["127.0.0.1", "::1"] = "127.0.0.1"
    remote_port: int = Field(ge=1, le=65535)
    protocol: Literal["http"] = "http"
    request_timeout_ms: int = Field(15000, ge=500, le=120000)
    max_json_response_bytes: int = Field(2097152, ge=1024, le=16 << 20)
    max_binary_response_bytes: int = Field(64 << 20, ge=1024, le=512 << 20)
    read_only_routes: list[HttpRouteRule] = Field(default_factory=list, max_length=64)
    controlled_write_routes: list[HttpRouteRule] = Field(default_factory=list, max_length=64)
    denied_path_prefixes: list[str] = Field(default_factory=list, max_length=64)
    denied_workflow_class_types: list[str] = Field(default_factory=list, max_length=128)
    interrupt_route: HttpInterruptRoute | None = None

    @field_validator("read_only_routes")
    @classmethod
    def read_only_must_be_get(cls, v: list[HttpRouteRule]) -> list[HttpRouteRule]:
        for rule in v:
            if rule.method != "GET":
                raise ValueError("read_only_routes must only allow GET")
        return v


class TaskParamSpec(PolicyModel):
    type: Literal["enum", "rel_path", "number", "integer", "boolean", "string"]
    required: bool = True
    values: list[str] | None = None
    allowed_extensions: list[ExtStr] | None = None
    min: float | None = None
    max: float | None = None
    pattern: str | None = None
    max_length: int = Field(256, ge=1, le=2048)
    default: Any = None

    @model_validator(mode="after")
    def validate_spec(self) -> "TaskParamSpec":
        if self.type == "enum" and not self.values:
            raise ValueError("enum parameter requires non-empty values")
        if self.type == "rel_path" and not self.allowed_extensions:
            raise ValueError("rel_path parameter requires allowed_extensions")
        if self.pattern is not None:
            try:
                re.compile(self.pattern)
            except re.error as exc:
                raise ValueError(f"invalid param pattern: {exc}") from None
        return self


class TaskTemplateConfig(PolicyModel):
    description: str = Field(min_length=1, max_length=300)
    remote_dispatcher_id: HostID
    timeout_seconds: int = Field(180, ge=5, le=3600)
    default_ttl_minutes: int = Field(30, ge=1, le=240)
    max_calls_per_ttl: int = Field(30, ge=1, le=500)
    params_schema: dict[str, TaskParamSpec] = Field(default_factory=dict, max_length=32)


class RemoteHostConfig(PolicyModel):
    display_name: str = Field(min_length=1, max_length=128)
    os_family: Literal["windows", "linux", "macos"]
    enabled: bool = True
    addresses: list[str] = Field(min_length=1, max_length=8)
    allowed_cidrs: list[str] = Field(min_length=1, max_length=32)
    port: int = Field(22, ge=1, le=65535)
    host_key_sha256: Fingerprint
    allowed_host_key_algorithms: list[str] = Field(
        default_factory=lambda: ["ssh-ed25519"], min_length=1, max_length=8
    )
    transport: TransportConfig = Field(default_factory=TransportConfig)
    key_profiles: KeyProfiles
    allowed_remote_paths: dict[HostID, RemoteRootConfig] = Field(default_factory=dict, max_length=32)
    http_services: dict[HostID, HttpServiceConfig] = Field(default_factory=dict, max_length=16)
    task_templates: dict[HostID, TaskTemplateConfig] = Field(default_factory=dict, max_length=32)

    @field_validator("addresses")
    @classmethod
    def check_addresses(cls, vals: list[str]) -> list[str]:
        out: list[str] = []
        for raw in vals:
            addr = raw.strip()
            if not addr or len(addr) > 255 or any(ord(c) < 33 or c in "/\\@" for c in addr):
                raise ValueError(f"invalid host address: {raw!r}")
            out.append(addr)
        return out

    @field_validator("allowed_cidrs")
    @classmethod
    def check_cidrs(cls, vals: list[str]) -> list[str]:
        out: list[str] = []
        seen: set[str] = set()
        for raw in vals:
            net = ipaddress.ip_network(raw, strict=False)
            if net.version == 4 and net.prefixlen < 8:
                raise ValueError(f"CIDR too broad: {raw}")
            if net.version == 6 and net.prefixlen < 32:
                raise ValueError(f"CIDR too broad: {raw}")
            for meta in METADATA_NETS:
                if meta.version == net.version and meta.subnet_of(net):
                    raise ValueError(f"metadata CIDR forbidden: {raw}")
            norm = str(net)
            if norm not in seen:
                seen.add(norm)
                out.append(norm)
        return out


class HostsConfig(PolicyModel):
    schema_version: Literal["1.3.0"] = SCHEMA_VERSION
    security_defaults: SecurityDefaults = Field(default_factory=SecurityDefaults)
    hosts: dict[HostID, RemoteHostConfig] = Field(default_factory=dict, max_length=32)


def default_hosts_doc() -> dict:
    return HostsConfig().model_dump()


def host_config_sha256(host_cfg: RemoteHostConfig) -> str:
    raw = json.dumps(host_cfg.model_dump(), sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def load_hosts_config(state: Path) -> tuple[HostsConfig, dict[str, str]]:
    remote_dir = state / "remote"
    keys_dir = remote_dir / "keys"
    hosts_path = remote_dir / "hosts.json"
    require_private(remote_dir, stat.S_ISDIR, 0o700)
    require_private(keys_dir, stat.S_ISDIR, 0o700)
    require_private(hosts_path, stat.S_ISREG, 0o600)
    if hosts_path.lstat().st_size > MAX_HOSTS_CONFIG_BYTES:
        raise BridgeError("invalid_remote_config", reason="oversized")
    with os.fdopen(os.open(hosts_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        raw_doc = json.loads(f.read(MAX_HOSTS_CONFIG_BYTES + 1))
    if not isinstance(raw_doc, dict):
        raise BridgeError("invalid_remote_config", reason="expected_object")
    try:
        cfg = HostsConfig.model_validate(raw_doc, strict=True)
    except ValidationError as exc:
        errs = exc.errors(include_input=False, include_url=False)[:6]
        raise BridgeError(
            "invalid_remote_config",
            fields=[list(e["loc"]) for e in errs],
            reasons=[e["msg"][:120] for e in errs],
        ) from None
    hashes = {hid: host_config_sha256(hcfg) for hid, hcfg in cfg.hosts.items()}
    return cfg, hashes


def save_hosts_config(state: Path, cfg: HostsConfig) -> dict[str, str]:
    require_private(state / "remote", stat.S_ISDIR, 0o700)
    doc = cfg.model_dump()
    storage.save(state / "remote/hosts.json", doc)
    return {hid: host_config_sha256(hcfg) for hid, hcfg in cfg.hosts.items()}


def load_locks_doc(state: Path) -> dict:
    path = state / "remote/locks.json"
    require_private(path, stat.S_ISREG, 0o600)
    doc = storage.read(path, 262144)
    if doc.get("format") != 1 or not isinstance(doc.get("locked_hosts"), dict):
        raise BridgeError("invalid_remote_locks")
    return doc


def save_locks_doc(state: Path, doc: dict) -> None:
    storage.save(state / "remote/locks.json", doc)


def _normalize_ip(addr_str: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    ip = ipaddress.ip_address(addr_str)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def is_ip_allowed(ip_str: str, allowed_cidrs: list[str]) -> bool:
    try:
        ip = _normalize_ip(ip_str)
    except ValueError:
        return False
    if ip in METADATA_IPS:
        return False
    if ip.is_unspecified or ip.is_multicast:
        return False
    for raw in allowed_cidrs:
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            continue
        if ip.version == net.version and ip in net:
            return True
    return False


def resolve_allowed_addresses(host_cfg: RemoteHostConfig) -> list[str]:
    """Resolve host addresses and return only IPs strictly within allowed_cidrs."""
    resolved: list[str] = []
    seen: set[str] = set()
    for entry in host_cfg.addresses:
        try:
            ip = _normalize_ip(entry)
            if is_ip_allowed(str(ip), host_cfg.allowed_cidrs) and str(ip) not in seen:
                resolved.append(str(ip))
                seen.add(str(ip))
            continue
        except ValueError:
            pass
        # Hostname resolution (e.g. .local mDNS or LAN DNS). Never connect outside allowed_cidrs.
        try:
            infos = socket.getaddrinfo(entry, host_cfg.port, type=socket.SOCK_STREAM)
        except OSError:
            continue
        for _, _, _, _, sockaddr in infos:
            cand = sockaddr[0]
            try:
                ip = _normalize_ip(cand)
            except ValueError:
                continue
            s = str(ip)
            if is_ip_allowed(s, host_cfg.allowed_cidrs) and s not in seen:
                resolved.append(s)
                seen.add(s)
    if not resolved:
        raise BridgeError("remote_ip_outside_cidr", addresses=host_cfg.addresses)
    return resolved


def sanitize_remote_rel_path(rel_path: str, *, os_family: str = "windows", allow_empty: bool = False) -> str:
    """Validate and normalize a relative POSIX-style remote path across OS families."""
    if not isinstance(rel_path, str):
        raise BridgeError("remote_path_blocked", reason="invalid_type", security_violation=True)
    if rel_path == "":
        if allow_empty:
            return ""
        raise BridgeError("remote_path_blocked", reason="empty_path", security_violation=True)
    if len(rel_path) > 1024:
        raise BridgeError("remote_path_blocked", reason="too_long", security_violation=True)
    if any(ord(c) < 32 or ord(c) == 127 for c in rel_path):
        raise BridgeError("remote_path_blocked", reason="control_char", security_violation=True)
    if _DANGEROUS_ENCODINGS_RE.search(rel_path):
        raise BridgeError("remote_path_blocked", reason="encoded_traversal", security_violation=True)
    # Require canonical forward slashes from LLM; backslash/drive/UNC are always rejected.
    if "\\" in rel_path:
        raise BridgeError("remote_path_blocked", reason="backslash_forbidden", security_violation=True)
    if ":" in rel_path:
        raise BridgeError("remote_path_blocked", reason="colon_or_ads_forbidden", security_violation=True)
    if rel_path.startswith(("/", "~")):
        raise BridgeError("remote_path_blocked", reason="absolute_path_forbidden", security_violation=True)
    if "//" in rel_path:
        raise BridgeError("remote_path_blocked", reason="duplicate_separator", security_violation=True)
    parts = rel_path.split("/")
    for seg in parts:
        if not seg or seg in (".", ".."):
            raise BridgeError("remote_path_blocked", reason="traversal_segment", security_violation=True)
        if len(seg) > 255:
            raise BridgeError("remote_path_blocked", reason="segment_too_long", security_violation=True)
        if os_family == "windows":
            if seg.endswith((" ", ".")):
                raise BridgeError("remote_path_blocked", reason="windows_trailing_dot_or_space", security_violation=True)
            stem = seg.split(".", 1)[0].upper()
            if stem in WINDOWS_RESERVED_NAMES:
                raise BridgeError("remote_path_blocked", reason="windows_reserved_name", security_violation=True)
    return "/".join(parts)


def validate_extension(clean_rel: str, allowed_extensions: list[str]) -> str:
    ext = Path(clean_rel).suffix.lower()
    allowed = {e.lower() for e in allowed_extensions}
    if not ext or ext not in allowed:
        raise BridgeError(
            "remote_extension_blocked",
            extension=ext or "(none)",
            allowed=sorted(allowed),
            security_violation=True,
        )
    return ext


def _inspect_workflow_json(node: Any, denied_nodes: set[str], depth: int = 0) -> None:
    if depth > 24:
        raise BridgeError("comfyui_workflow_blocked", reason="depth_exceeded", security_violation=True)
    if isinstance(node, dict):
        cls_type = node.get("class_type")
        if isinstance(cls_type, str) and cls_type.strip().casefold() in denied_nodes:
            raise BridgeError(
                "comfyui_workflow_blocked",
                reason="denied_node",
                class_type=cls_type.strip(),
                security_violation=True,
            )
        for k, v in node.items():
            if isinstance(k, str) and k.casefold() in COMFYUI_PATH_LOADER_KEYS and isinstance(v, str):
                if v:
                    low = v.casefold()
                    if (
                        ".." in v
                        or "\\" in v
                        or ":" in v
                        or v.startswith(("/", "~"))
                        or any(ord(c) < 32 or ord(c) == 127 for c in v)
                        or "://" in low
                        or "%25" in low
                        or _DANGEROUS_ENCODINGS_RE.search(v)
                    ):
                        raise BridgeError(
                            "comfyui_workflow_blocked",
                            reason="loader_path_violation",
                            field=k,
                            security_violation=True,
                        )
                    for seg in v.split("/"):
                        if seg and (seg.endswith((" ", ".")) or seg.split(".", 1)[0].upper() in WINDOWS_RESERVED_NAMES):
                            raise BridgeError(
                                "comfyui_workflow_blocked",
                                reason="loader_path_violation",
                                field=k,
                                security_violation=True,
                            )
            else:
                _inspect_workflow_json(v, denied_nodes, depth + 1)
    elif isinstance(node, list):
        for item in node:
            _inspect_workflow_json(item, denied_nodes, depth + 1)


def _normalize_http_path(raw_path: str) -> str:
    if not isinstance(raw_path, str) or not raw_path.startswith("/") or len(raw_path) > 1024:
        raise BridgeError("remote_http_route_denied", reason="invalid_path", security_violation=True)
    if any(c in raw_path for c in ("\r", "\n", "\x00", "\\", "#")):
        raise BridgeError("remote_http_route_denied", reason="illegal_char", security_violation=True)
    if "?" in raw_path:
        raise BridgeError("remote_http_route_denied", reason="query_in_path", security_violation=True)
    if _DANGEROUS_ENCODINGS_RE.search(raw_path):
        raise BridgeError("remote_http_route_denied", reason="encoded_path_injection", security_violation=True)
    decoded = raw_path
    for _ in range(3):
        nxt = unquote(decoded)
        if nxt == decoded:
            break
        decoded = nxt
    else:
        raise BridgeError("remote_http_route_denied", reason="over_encoded_path", security_violation=True)
    if any(c in decoded for c in ("\r", "\n", "\x00", "\\", "#")):
        raise BridgeError("remote_http_route_denied", reason="decoded_illegal_char", security_violation=True)
    if "//" in decoded or "/./" in decoded or "/../" in decoded or decoded.endswith(("/.", "/..")):
        raise BridgeError("remote_http_route_denied", reason="traversal_path", security_violation=True)
    return decoded


def _validate_http_query(query: dict[str, str] | None, *, strict_view_paths: bool) -> dict[str, str]:
    clean: dict[str, str] = {}
    if not query:
        return clean
    if len(query) > 32:
        raise BridgeError("remote_http_route_denied", reason="too_many_query_params")
    for k, v in query.items():
        if not isinstance(k, str) or not isinstance(v, str) or len(k) > 128 or len(v) > 1024:
            raise BridgeError("remote_http_route_denied", reason="invalid_query_param", security_violation=True)
        for part in (k, v):
            if any(c in part for c in ("\r", "\n", "\x00")) or _DANGEROUS_ENCODINGS_RE.search(part):
                raise BridgeError("remote_http_route_denied", reason="query_injection", security_violation=True)
        if strict_view_paths:
            lk = k.casefold()
            if lk in ("filename", "subfolder"):
                sanitize_remote_rel_path(v, os_family="windows", allow_empty=(lk == "subfolder"))
            elif lk == "type" and v not in ("input", "output", "temp"):
                raise BridgeError("remote_http_route_denied", reason="invalid_comfy_type", security_violation=True)
        clean[k] = v
    return clean


def validate_http_request(
    service: HttpServiceConfig,
    *,
    method: str,
    path: str,
    query: dict[str, str] | None,
    json_body: Any = None,
    read_only_only: bool,
) -> tuple[str, dict[str, str], HttpRouteRule]:
    """Enforce deny-first + allowlist + ComfyUI workflow inspection before any TCP forward."""
    norm_path = _normalize_http_path(path)
    denied_prefixes = list(service.denied_path_prefixes)
    denied_nodes = {n.casefold() for n in service.denied_workflow_class_types}
    if service.profile == "comfyui":
        denied_prefixes.extend(COMFYUI_DEFAULT_DENIED_PREFIXES)
        denied_nodes.update(n.casefold() for n in COMFYUI_DEFAULT_DENIED_NODES)
    low_path = norm_path.casefold()
    for prefix in denied_prefixes:
        p = prefix.rstrip("/").casefold()
        if p and (low_path == p or low_path.startswith(p + "/")):
            raise BridgeError(
                "remote_http_route_denied",
                reason="denied_prefix",
                path=norm_path,
                security_violation=True,
            )
    rules = service.read_only_routes if read_only_only else service.controlled_write_routes
    matched: HttpRouteRule | None = None
    for rule in rules:
        if rule.method == method and re.fullmatch(rule.path_regex, norm_path):
            matched = rule
            break
    if matched is None:
        raise BridgeError("remote_http_route_denied", reason="not_allowlisted", method=method, path=norm_path)
    is_comfy_upload = service.profile == "comfyui" and norm_path.casefold() in ("/upload/image", "/api/upload/image")
    clean_query = _validate_http_query(
        query,
        strict_view_paths=(service.profile == "comfyui" and (matched.save_binary_to_workspace or is_comfy_upload)),
    )
    if service.profile == "comfyui" and norm_path.casefold() in ("/prompt", "/api/prompt") and json_body is not None:
        _inspect_workflow_json(json_body, denied_nodes)
    return norm_path, clean_query, matched


def validate_task_params(
    template: TaskTemplateConfig,
    params: dict[str, Any],
    host_cfg: RemoteHostConfig,
) -> dict[str, Any]:
    if not isinstance(params, dict):
        raise BridgeError("invalid_task_params", reason="expected_object")
    unknown = set(params) - set(template.params_schema)
    if unknown:
        raise BridgeError("invalid_task_params", reason="unknown_params", fields=sorted(unknown))
    validated: dict[str, Any] = {}
    for name, spec in template.params_schema.items():
        if name not in params:
            if spec.default is not None:
                validated[name] = spec.default
                continue
            if spec.required:
                raise BridgeError("invalid_task_params", reason="missing_required", field=name)
            continue
        val = params[name]
        if spec.type == "enum":
            if not isinstance(val, str) or val not in (spec.values or []):
                raise BridgeError("invalid_task_params", reason="invalid_enum", field=name, security_violation=True)
            validated[name] = val
        elif spec.type == "rel_path":
            if not isinstance(val, str):
                raise BridgeError("invalid_task_params", reason="expected_string", field=name)
            clean = sanitize_remote_rel_path(val, os_family=host_cfg.os_family)
            if spec.allowed_extensions:
                validate_extension(clean, spec.allowed_extensions)
            validated[name] = clean
        elif spec.type == "number":
            if type(val) not in (int, float) or isinstance(val, bool):
                raise BridgeError("invalid_task_params", reason="expected_number", field=name)
            fval = float(val)
            if (spec.min is not None and fval < spec.min) or (spec.max is not None and fval > spec.max):
                raise BridgeError("invalid_task_params", reason="out_of_range", field=name)
            validated[name] = fval
        elif spec.type == "integer":
            if type(val) is not int:
                raise BridgeError("invalid_task_params", reason="expected_integer", field=name)
            if (spec.min is not None and val < spec.min) or (spec.max is not None and val > spec.max):
                raise BridgeError("invalid_task_params", reason="out_of_range", field=name)
            validated[name] = val
        elif spec.type == "boolean":
            if type(val) is not bool:
                raise BridgeError("invalid_task_params", reason="expected_boolean", field=name)
            validated[name] = val
        elif spec.type == "string":
            if not isinstance(val, str) or len(val) > spec.max_length:
                raise BridgeError("invalid_task_params", reason="invalid_string", field=name)
            if any(c in val for c in ("\r", "\n", "\x00")) or _SSH_OPT_INJECTION_RE.search(val):
                raise BridgeError("invalid_task_params", reason="injection_pattern", field=name, security_violation=True)
            if spec.pattern is not None and not re.fullmatch(spec.pattern, val):
                raise BridgeError("invalid_task_params", reason="pattern_mismatch", field=name)
            validated[name] = val
    return validated


def redact_remote_output(text: str, *, max_chars: int = 32768) -> str:
    if not isinstance(text, str):
        return ""
    out = _PRIVATE_KEY_BLOCK_RE.sub("[REDACTED_PRIVATE_KEY]", text)
    out = _URL_CRED_RE.sub(r"\1***@", out)
    out = _BEARER_RE.sub(r"\1[REDACTED_TOKEN]", out)
    if len(out) > max_chars:
        out = out[:max_chars] + "\n…[truncated]"
    return out
