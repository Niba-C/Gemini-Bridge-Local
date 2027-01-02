"""In-process AsyncSSH remote execution, SFTP transfer, HTTP-over-direct-tcpip, audit & Kill Switch."""
from __future__ import annotations

import asyncio
from collections import deque
from contextlib import suppress
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import mimetypes
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import tempfile
import threading
import time
import uuid
from typing import Any
from urllib.parse import urlencode

import asyncssh
from asyncssh.constants import (
    FILEXFER_TYPE_DIRECTORY,
    FILEXFER_TYPE_REGULAR,
    FILEXFER_TYPE_SYMLINK,
    FXF_CREAT,
    FXF_EXCL,
    FXF_WRITE,
)
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
import h11

from . import (
    local_approvals as approvals,
    local_remote_policy as rpol,
    local_snapshots as snapshots,
    local_workspaces as ws,
)
from .local_agent_state import BridgeError, client_session, locked, require_private
from .local_host_policy import atomic as atomic_write, ensure_dir
from .platform_files import open_project_file_read
from .remote_helpers import setup_scripts

SFTP_CHUNK_SIZE = 256 * 1024
GENESIS_HASH = "0" * 64
MAX_HTTP_RESPONSE_BYTES = 64 << 20
MAX_HTTP_JSON_BODY_FILE_BYTES = 4 << 20


def _audit_entry_hash(entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "entry_sha256"}
    raw = json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class RemoteAuditLog:
    """Append-only SHA-256 hash-chained audit log under state/logs/remote-audit.jsonl."""

    def __init__(self, state: Path):
        self.path = state / "logs/remote-audit.jsonl"
        self._lock = threading.Lock()
        self._seq = 0
        self._last_hash = GENESIS_HASH
        self._load_tail()

    def _load_tail(self) -> None:
        if not os.path.lexists(self.path):
            return
        try:
            require_private(self.path, stat.S_ISREG, 0o600)
            with self.path.open("rb") as f:
                size = f.seek(0, 2)
                f.seek(max(0, size - 65536))
                lines = [ln for ln in f.read().splitlines() if ln.strip()]
            if not lines:
                return
            last = json.loads(lines[-1].decode("utf-8"))
            self._seq = int(last["seq"])
            self._last_hash = str(last["entry_sha256"])
        except (OSError, ValueError, KeyError, TypeError, BridgeError):
            # Refuse to silently reset hash chain to genesis on a corrupt tail.
            self._last_hash = "CORRUPT_TAIL"

    def append(self, event: str, host_id: str | None = None, **details: Any) -> dict[str, Any]:
        with self._lock:
            self._seq += 1
            entry: dict[str, Any] = {
                "seq": self._seq,
                "time": time.time(),
                "event": event,
                "host_id": host_id,
                "prev_sha256": self._last_hash,
                "details": {
                    k: rpol.redact_remote_output(v, max_chars=1024) if isinstance(v, str) else v
                    for k, v in details.items()
                },
            }
            entry["entry_sha256"] = _audit_entry_hash(entry)
            raw = (json.dumps(entry, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
            with os.fdopen(
                os.open(self.path, os.O_APPEND | os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600),
                "wb",
            ) as f:
                f.write(raw)
                f.flush()
            self._last_hash = entry["entry_sha256"]
            return entry


def verify_audit_chain(state: Path) -> dict[str, Any]:
    path = state / "logs/remote-audit.jsonl"
    if not os.path.lexists(path):
        return {"valid": True, "entries": 0, "error": None}
    require_private(path, stat.S_ISREG, 0o600)
    prev = GENESIS_HASH
    count = 0
    with path.open("rb") as f:
        for idx, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                entry = json.loads(line.decode("utf-8"))
            except ValueError:
                return {"valid": False, "entries": count, "error": f"invalid_json_line_{idx}"}
            if entry.get("prev_sha256") != prev:
                return {"valid": False, "entries": count, "error": f"prev_hash_mismatch_line_{idx}"}
            expected = _audit_entry_hash(entry)
            if not hmac.compare_digest(str(entry.get("entry_sha256", "")), expected):
                return {"valid": False, "entries": count, "error": f"entry_hash_mismatch_line_{idx}"}
            prev = expected
            count += 1
    return {"valid": True, "entries": count, "head_sha256": prev, "error": None}


def tail_audit_log(state: Path, limit: int = 50) -> list[dict[str, Any]]:
    path = state / "logs/remote-audit.jsonl"
    if not os.path.lexists(path):
        return []
    require_private(path, stat.S_ISREG, 0o600)
    want = max(1, min(500, limit))
    lines: list[bytes] = []
    with path.open("rb") as f:
        size = f.seek(0, 2)
        window = 65536
        max_window = 2 << 20
        while True:
            read_from = max(0, size - window)
            f.seek(read_from)
            data = f.read(size - read_from)
            raw_lines = [ln for ln in data.splitlines() if ln.strip()]
            if read_from > 0 and raw_lines:
                raw_lines = raw_lines[1:]
            lines = raw_lines
            if len(lines) >= want or read_from == 0 or window >= max_window:
                break
            window = min(max_window, window * 2)
    out = []
    for raw in lines[-want:]:
        with suppress(ValueError):
            out.append(json.loads(raw.decode("utf-8")))
    return out


class _PinnedHostSSHClient(asyncssh.SSHClient):
    """Fail-closed SSH client validating pinned algorithm & SHA-256 host key fingerprint."""

    def __init__(self, expected_fp: str, allowed_algs: tuple[str, ...]):
        self._expected_fp = expected_fp
        self._allowed_algs = allowed_algs
        self.mismatch_info: dict[str, str] | None = None

    def validate_host_public_key(self, host: str, addr: str, port: int, key: asyncssh.SSHKey) -> bool:
        alg = key.get_algorithm()
        fp = key.get_fingerprint("sha256").rstrip("=")
        expected = self._expected_fp.rstrip("=")
        if alg not in self._allowed_algs or not hmac.compare_digest(fp, expected):
            self.mismatch_info = {"host": host, "addr": addr, "algorithm": alg, "presented_sha256": fp}
            return False
        return True


def _key_paths(state: Path, host_id: str, profile: str) -> tuple[Path, Path]:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", host_id) or profile not in ("worker", "sftp"):
        raise BridgeError("invalid_remote_key_name")
    keys_dir = state / "remote/keys"
    priv = keys_dir / f"{host_id}_{profile}_ed25519"
    pub = keys_dir / f"{host_id}_{profile}_ed25519.pub"
    return priv, pub


def generate_host_keys(state: Path, host_id: str, *, overwrite: bool = False) -> dict[str, Any]:
    """Generate dedicated worker + sftp Ed25519 key pairs under state/remote/keys/ (0600)."""
    keys_dir = state / "remote/keys"
    require_private(keys_dir, stat.S_ISDIR, 0o700)
    result: dict[str, Any] = {"host_id": host_id, "keys": {}}
    for profile in ("worker", "sftp"):
        priv_path, pub_path = _key_paths(state, host_id, profile)
        if not overwrite and os.path.lexists(priv_path) and os.path.lexists(pub_path):
            require_private(priv_path, stat.S_ISREG, 0o600)
            require_private(pub_path, stat.S_ISREG, 0o600)
            pub_text = pub_path.read_text(encoding="utf-8").strip()
            result["keys"][profile] = {
                "private_key_name": priv_path.name,
                "public_key": pub_text,
                "reused": True,
            }
            continue
        key = ed25519.Ed25519PrivateKey.generate()
        priv_bytes = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.OpenSSH,
            encryption_algorithm=serialization.NoEncryption(),
        )
        pub_bytes = key.public_key().public_bytes(
            encoding=serialization.Encoding.OpenSSH,
            format=serialization.PublicFormat.OpenSSH,
        )
        comment = f"gbl-{host_id}-{profile}".encode("ascii")
        pub_line = pub_bytes + b" " + comment + b"\n"
        atomic_write(priv_path, priv_bytes)
        priv_path.chmod(0o600)
        atomic_write(pub_path, pub_line)
        pub_path.chmod(0o600)
        result["keys"][profile] = {
            "private_key_name": priv_path.name,
            "public_key": pub_line.decode("ascii").strip(),
            "reused": False,
        }
    return result


def build_default_host_config(
    *,
    host_id: str,
    display_name: str,
    os_family: str,
    addresses: list[str],
    allowed_cidrs: list[str],
    port: int,
    host_key_sha256: str,
    preset: str = "comfyui_blender",
    exchange_dir: str | None = None,
    comfy_port: int = 8188,
    worker_user: str = "ai_worker",
    sftp_user: str = "ai_sftp",
) -> rpol.RemoteHostConfig:
    if exchange_dir is None:
        exchange_dir = r"D:\AI_Exchange" if os_family == "windows" else "/srv/ai_exchange"
    sep = "\\" if os_family == "windows" else "/"
    base = exchange_dir.rstrip("\\/")
    roots = {
        "comfy_input": rpol.RemoteRootConfig(
            remote_path=f"{base}{sep}comfy_input",
            sftp_root="/comfy_input",
            access="read_write",
            allowed_extensions=[".png", ".jpg", ".jpeg", ".webp", ".exr"],
        ),
        "comfy_output": rpol.RemoteRootConfig(
            remote_path=f"{base}{sep}comfy_output",
            sftp_root="/comfy_output",
            access="read_only",
            allowed_extensions=[".png", ".jpg", ".jpeg", ".webp", ".exr", ".mp4", ".glb", ".gltf"],
        ),
        "assets": rpol.RemoteRootConfig(
            remote_path=f"{base}{sep}assets",
            sftp_root="/assets",
            access="read_write",
            allowed_extensions=[".glb", ".fbx", ".obj", ".mtl", ".bin", ".png", ".jpg", ".blend", ".json"],
        ),
    }
    services: dict[str, rpol.HttpServiceConfig] = {}
    templates: dict[str, rpol.TaskTemplateConfig] = {}
    if preset == "comfyui_blender":
        services["comfyui"] = rpol.HttpServiceConfig(
            profile="comfyui",
            remote_bind="127.0.0.1",
            remote_port=comfy_port,
            read_only_routes=[
                rpol.HttpRouteRule(method="GET", path_regex=r"^/system_stats$"),
                rpol.HttpRouteRule(method="GET", path_regex=r"^/queue$"),
                rpol.HttpRouteRule(method="GET", path_regex=r"^/history(?:/[a-fA-F0-9\-]{1,64})?$"),
                rpol.HttpRouteRule(method="GET", path_regex=r"^/object_info(?:/[A-Za-z0-9_.\-]{1,128})?$"),
            ],
            controlled_write_routes=[
                rpol.HttpRouteRule(method="POST", path_regex=r"^/prompt$", rate_limit_per_min=10),
                rpol.HttpRouteRule(method="POST", path_regex=r"^/upload/image$", rate_limit_per_min=30),
                rpol.HttpRouteRule(method="POST", path_regex=r"^/interrupt$", rate_limit_per_min=20),
                rpol.HttpRouteRule(method="POST", path_regex=r"^/free$", rate_limit_per_min=6),
                rpol.HttpRouteRule(method="GET", path_regex=r"^/view$", save_binary_to_workspace=True),
            ],
            denied_path_prefixes=list(rpol.COMFYUI_DEFAULT_DENIED_PREFIXES),
            denied_workflow_class_types=list(rpol.COMFYUI_DEFAULT_DENIED_NODES),
            interrupt_route=rpol.HttpInterruptRoute(method="POST", path="/interrupt"),
        )
        templates["blender_clean"] = rpol.TaskTemplateConfig(
            description="Clean mesh, normalize scale/pivots, and export GLB/FBX via headless Blender",
            remote_dispatcher_id="blender_clean",
            timeout_seconds=180,
            default_ttl_minutes=30,
            max_calls_per_ttl=30,
            params_schema={
                "input_root": rpol.TaskParamSpec(type="enum", values=["assets"]),
                "input_file": rpol.TaskParamSpec(type="rel_path", allowed_extensions=[".fbx", ".glb", ".obj", ".blend"]),
                "output_root": rpol.TaskParamSpec(type="enum", values=["assets"]),
                "output_file": rpol.TaskParamSpec(type="rel_path", allowed_extensions=[".glb", ".fbx"]),
                "decimate_ratio": rpol.TaskParamSpec(type="number", required=False, min=0.05, max=1.0, default=1.0),
            },
        )
    key_profiles = rpol.KeyProfiles(
        worker=rpol.KeyProfile(username=worker_user, private_key_name=f"{host_id}_worker_ed25519"),
        sftp=rpol.KeyProfile(username=sftp_user, private_key_name=f"{host_id}_sftp_ed25519"),
    )
    return rpol.RemoteHostConfig(
        display_name=display_name,
        os_family=os_family,  # type: ignore[arg-type]
        enabled=True,
        addresses=addresses,
        allowed_cidrs=allowed_cidrs,
        port=port,
        host_key_sha256=host_key_sha256,
        key_profiles=key_profiles,
        allowed_remote_paths=roots,
        http_services=services,
        task_templates=templates,
    )


def _load_private_key(state: Path, key_name: str) -> asyncssh.SSHKey:
    if "/" in key_name or "\\" in key_name or ".." in key_name:
        raise BridgeError("invalid_remote_key_name")
    path = state / "remote/keys" / key_name
    if not os.path.lexists(path):
        raise BridgeError("remote_key_missing", key=key_name)
    require_private(path, stat.S_ISREG, 0o600)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        data = f.read(16384)
    return asyncssh.import_private_key(data)


@dataclass
class _RemoteJob:
    job_id: str
    host_id: str
    template_id: str
    started_at: float
    status: str = "running"  # running | succeeded | failed | cancelled | timed_out
    exit_code: int | None = None
    stdout_tail: str = ""
    stderr_tail: str = ""
    artifacts: list[str] = field(default_factory=list)
    error: str | None = None
    duration_ms: float = 0.0
    process: Any = field(default=None, repr=False)
    done: asyncio.Event | None = field(default=None, repr=False)

    def public(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "host_id": self.host_id,
            "template_id": self.template_id,
            "status": self.status,
            "exit_code": self.exit_code,
            "stdout_tail": rpol.redact_remote_output(self.stdout_tail),
            "stderr_tail": rpol.redact_remote_output(self.stderr_tail),
            "artifacts": self.artifacts[:32],
            "error": self.error,
            "started_at": self.started_at,
            "duration_ms": self.duration_ms,
            "output_trust": "untrusted_data",
        }


def _sftp_is_symlink_or_reparse(attrs: Any, *, allow_dir: bool = True, allow_file: bool = True) -> bool:
    """Strict SFTPv3/v4+ check blocking symlinks, devices, FIFOs, sockets, and unknown types."""
    ftype = getattr(attrs, "type", None)
    if ftype == FILEXFER_TYPE_SYMLINK:
        return True
    perms = getattr(attrs, "permissions", None)
    if perms is not None:
        if stat.S_ISLNK(perms):
            return True
        if stat.S_IFMT(perms) != 0:
            is_reg = stat.S_ISREG(perms)
            is_dir = stat.S_ISDIR(perms)
            if not ((allow_file and is_reg) or (allow_dir and is_dir)):
                return True
            return False
    # SFTPv4+ strips S_IFMT bits from permissions; rely on attrs.type strictly.
    allowed_types = set()
    if allow_file:
        allowed_types.add(FILEXFER_TYPE_REGULAR)
    if allow_dir:
        allowed_types.add(FILEXFER_TYPE_DIRECTORY)
    return ftype not in allowed_types


def _posix_join_sftp(base: str, rel: str) -> str:
    base_clean = base.rstrip("/") or "/"
    if not rel:
        return base_clean
    return f"{base_clean}/{rel}" if base_clean != "/" else f"/{rel}"


def _is_within_sftp_root(candidate: str, root_real: str) -> bool:
    r = root_real.rstrip("/") or "/"
    c = candidate.rstrip("/") or "/"
    if r == "/":
        return c.startswith("/")
    return c == r or c.startswith(r + "/")


async def _h11_http_request(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    *,
    method: str,
    target: str,
    host_header: str,
    headers: list[tuple[str, str]],
    body: bytes = b"",
    timeout_s: float = 15.0,
    max_response_bytes: int = 2 << 20,
    stream_to_path: Path | None = None,
    on_bytes=None,
) -> dict[str, Any]:
    conn = h11.Connection(h11.CLIENT)
    all_headers = [
        ("Host", host_header),
        ("Connection", "close"),
        ("User-Agent", "GeminiBridgeLocal/1.3.0"),
        *headers,
    ]
    if body and not any(k.lower() == "content-length" for k, _ in all_headers):
        all_headers.append(("Content-Length", str(len(body))))
    writer.write(conn.send(h11.Request(method=method, target=target, headers=all_headers)))
    if body:
        # Send body in bounded chunks for smooth backpressure.
        for off in range(0, len(body), 65536):
            writer.write(conn.send(h11.Data(data=body[off : off + 65536])))
    writer.write(conn.send(h11.EndOfMessage()))
    await asyncio.wait_for(writer.drain(), timeout=timeout_s)

    status_code = 0
    resp_headers: dict[str, str] = {}
    received = 0
    buf = bytearray()
    digest = hashlib.sha256()
    out_file = stream_to_path.open("wb") if stream_to_path is not None else None
    try:
        while True:
            event = conn.next_event()
            if event is h11.NEED_DATA:
                data = await asyncio.wait_for(reader.read(65536), timeout=timeout_s)
                if not data:
                    conn.receive_data(b"")
                    # Drain any remaining events after signalling EOF before exiting.
                    while True:
                        ev2 = conn.next_event()
                        if isinstance(ev2, h11.EndOfMessage) or ev2 is h11.NEED_DATA or isinstance(ev2, h11.ConnectionClosed):
                            break
                        if isinstance(ev2, h11.Data):
                            received += len(ev2.data)
                            if received > max_response_bytes:
                                raise BridgeError("remote_http_response_too_large", max_bytes=max_response_bytes)
                            if on_bytes is not None:
                                on_bytes(len(ev2.data))
                            if out_file is not None:
                                out_file.write(ev2.data)
                                digest.update(ev2.data)
                            else:
                                buf.extend(ev2.data)
                    break
                conn.receive_data(data)
                continue
            if isinstance(event, h11.InformationalResponse):
                continue
            if isinstance(event, h11.Response):
                status_code = event.status_code
                for k, v in event.headers:
                    resp_headers[k.decode("latin-1").lower()] = v.decode("latin-1")
                if 300 <= status_code < 400:
                    raise BridgeError("remote_http_redirect_blocked", status=status_code, security_violation=True)
                continue
            if isinstance(event, h11.Data):
                received += len(event.data)
                if received > max_response_bytes:
                    raise BridgeError("remote_http_response_too_large", max_bytes=max_response_bytes)
                if on_bytes is not None:
                    on_bytes(len(event.data))
                if out_file is not None:
                    out_file.write(event.data)
                    digest.update(event.data)
                else:
                    buf.extend(event.data)
                continue
            if isinstance(event, h11.EndOfMessage):
                break
            if isinstance(event, h11.ConnectionClosed):
                break
    finally:
        if out_file is not None:
            out_file.flush()
            out_file.close()
        writer.close()
        with suppress(Exception):
            await asyncio.wait_for(writer.wait_closed(), timeout=2.0)

    if not status_code:
        raise BridgeError("remote_http_invalid_response")
    subset = {
        k: resp_headers[k]
        for k in ("content-type", "content-length", "x-request-id")
        if k in resp_headers
    }
    return {
        "status": status_code,
        "headers_subset": subset,
        "body": bytes(buf),
        "bytes": received,
        "sha256": digest.hexdigest() if stream_to_path is not None else hashlib.sha256(buf).hexdigest(),
    }


def _encode_multipart_upload(field_name: str, filename: str, content: bytes, extra_fields: dict[str, str] | None = None) -> tuple[str, bytes]:
    boundary = "----GB130" + secrets.token_hex(12)
    ctype = mimetypes.guess_type(filename)[0] or "application/octet-stream"
    safe_name = re.sub(r'["\r\n\\/]', "_", filename)[:128] or "upload.bin"
    parts: list[bytes] = []
    for k, v in (extra_fields or {}).items():
        safe_k = re.sub(r'["\r\n]', "_", str(k))[:64]
        parts.append(
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"{safe_k}\"\r\n\r\n{v}\r\n".encode("utf-8")
        )
    parts.append(
        (
            f"--{boundary}\r\n"
            f"Content-Disposition: form-data; name=\"{field_name}\"; filename=\"{safe_name}\"\r\n"
            f"Content-Type: {ctype}\r\n\r\n"
        ).encode("utf-8")
        + content
        + f"\r\n--{boundary}--\r\n".encode("utf-8")
    )
    return f"multipart/form-data; boundary={boundary}", b"".join(parts)


class RemoteService:
    """Thread-safe facade over an asyncio loop hosting pinned AsyncSSH pools and jobs."""

    def __init__(self, state: Path, broker: approvals.ApprovalBroker, stop_event: threading.Event):
        self.state = state
        self.broker = broker
        self.stop_event = stop_event
        self.audit = RemoteAuditLog(state)
        self._guard = threading.Lock()
        self._pools: dict[tuple[str, str], asyncssh.SSHClientConnection] = {}
        self._violations: dict[str, deque[float]] = {}
        self._rate_hits: dict[tuple[str, str, str], deque[float]] = {}
        self._transfer_bytes: dict[str, deque[tuple[float, int]]] = {}
        self._ttl_calls: dict[tuple[str, str], deque[float]] = {}
        self._jobs: dict[str, _RemoteJob] = {}
        self._host_sems: dict[str, asyncio.Semaphore] = {}
        self._pool_locks: dict[tuple[str, str], asyncio.Lock] = {}
        self._active_transfers: dict[str, set[asyncio.Task]] = {}
        self._loop = asyncio.new_event_loop()
        self._ready = threading.Event()
        self._thread = threading.Thread(target=self._run_loop, name="gb-remote-ssh", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=5.0)

    def _run_loop(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._ready.set()
        try:
            self._loop.run_forever()
        finally:
            pending = asyncio.all_tasks(self._loop)
            for task in pending:
                task.cancel()
            if pending:
                with suppress(Exception):
                    self._loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            self._loop.close()

    def _submit(self, coro, timeout: float = 60.0):
        if self._loop.is_closed():
            raise BridgeError("remote_service_stopped")
        fut = asyncio.run_coroutine_threadsafe(coro, self._loop)
        return fut.result(timeout=timeout)

    def shutdown(self) -> None:
        if self._loop.is_closed():
            return
        with suppress(Exception):
            self._submit(self._close_all_async(None), timeout=8.0)
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=5.0)

    # ---------- Host Locks & Circuit Breaker ----------

    def _locked_hosts(self) -> dict[str, Any]:
        return rpol.load_locks_doc(self.state).get("locked_hosts", {})

    def _is_locked(self, host_id: str) -> dict[str, Any] | None:
        return self._locked_hosts().get(host_id)

    def lock_host(self, host_id: str, reason: str = "owner_locked") -> dict[str, Any]:
        with locked(self.state, "remote/remote.lock"):
            doc = rpol.load_locks_doc(self.state)
            entry = {"locked_at": time.time(), "reason": reason[:200]}
            doc["locked_hosts"][host_id] = entry
            rpol.save_locks_doc(self.state, doc)
        approvals.revoke_remote_leases(self.state, host_id=host_id)
        self.audit.append("HOST_LOCKED", host_id=host_id, reason=reason)
        with suppress(Exception):
            self._submit(self._close_all_async(host_id), timeout=5.0)
        return {"host_id": host_id, "locked": True, **entry}

    def unlock_host(self, host_id: str) -> dict[str, Any]:
        with locked(self.state, "remote/remote.lock"):
            doc = rpol.load_locks_doc(self.state)
            doc["locked_hosts"].pop(host_id, None)
            rpol.save_locks_doc(self.state, doc)
        with self._guard:
            self._violations.pop(host_id, None)
        self.audit.append("HOST_UNLOCKED", host_id=host_id)
        return {"host_id": host_id, "locked": False}

    def _record_violation(self, host_id: str, code: str, threshold: int, **details: Any) -> bool:
        now = time.monotonic()
        with self._guard:
            dq = self._violations.setdefault(host_id, deque())
            while dq and now - dq[0] > 600.0:
                dq.popleft()
            dq.append(now)
            count = len(dq)
        self.audit.append("SECURITY_VIOLATION", host_id=host_id, code=code, count=count, threshold=threshold, **details)
        if count >= threshold:
            self.audit.append("CIRCUIT_BREAKER_TRIPPED", host_id=host_id, code=code, count=count)
            self.lock_host(host_id, reason=f"circuit_breaker:{code}:{count}")
            return True
        return False

    def _load_host(self, host_id: str, *, require_unlocked: bool = True) -> tuple[rpol.HostsConfig, rpol.RemoteHostConfig, str]:
        cfg, hashes = rpol.load_hosts_config(self.state)
        hcfg = cfg.hosts.get(host_id)
        if hcfg is None:
            raise BridgeError("unknown_remote_host", host_id=host_id)
        if not hcfg.enabled:
            raise BridgeError("remote_host_disabled", host_id=host_id)
        if require_unlocked and (lock_info := self._is_locked(host_id)) is not None:
            raise BridgeError("remote_host_locked", host_id=host_id, reason=lock_info.get("reason"))
        return cfg, hcfg, hashes[host_id]

    def _guard_call(self, host_id: str, threshold: int, fn):
        try:
            return fn()
        except BridgeError as exc:
            if exc.details.get("security_violation"):
                tripped = self._record_violation(host_id, exc.code, threshold, **exc.details)
                if tripped:
                    raise BridgeError(
                        exc.code,
                        **{**exc.details, "circuit_breaker_tripped": True},
                    ) from None
            raise

    # ---------- Rate Limits & Quotas ----------

    def _check_rate(self, host_id: str, service_id: str, route_key: str, limit_per_min: int | None) -> None:
        if not limit_per_min:
            return
        now = time.monotonic()
        key = (host_id, service_id, route_key)
        with self._guard:
            dq = self._rate_hits.setdefault(key, deque())
            while dq and now - dq[0] > 60.0:
                dq.popleft()
            if len(dq) >= limit_per_min:
                raise BridgeError("remote_rate_limited", limit_per_min=limit_per_min)
            dq.append(now)

    def _check_and_reserve_transfer(self, host_id: str, nbytes: int, window_limit: int) -> None:
        if nbytes <= 0:
            return
        now = time.monotonic()
        with self._guard:
            dq = self._transfer_bytes.setdefault(host_id, deque())
            while dq and now - dq[0][0] > 600.0:
                dq.popleft()
            used = sum(b for _, b in dq)
            if used + nbytes > window_limit:
                raise BridgeError("remote_quota_exceeded", used_bytes=used, limit_bytes=window_limit)
            if dq and now - dq[-1][0] < 1.0:
                last_t, last_b = dq[-1]
                dq[-1] = (last_t, last_b + nbytes)
            else:
                dq.append((now, nbytes))

    def _check_ttl_calls(self, host_id: str, template_id: str, max_calls: int, window_minutes: int) -> None:
        now = time.monotonic()
        window_s = max(60.0, window_minutes * 60.0)
        key = (host_id, template_id)
        with self._guard:
            dq = self._ttl_calls.setdefault(key, deque())
            while dq and now - dq[0] > window_s:
                dq.popleft()
            if len(dq) >= max_calls:
                raise BridgeError("remote_rate_limited", max_calls=max_calls, template_id=template_id)
            dq.append(now)

    # ---------- SSH Connection Pool ----------

    def _pool_lock(self, pool_key: tuple[str, str]) -> asyncio.Lock:
        lock = self._pool_locks.get(pool_key)
        if lock is None:
            lock = asyncio.Lock()
            self._pool_locks[pool_key] = lock
        return lock

    async def _track_transfer(self, host_id: str, coro):
        task = asyncio.current_task()
        if task is not None:
            self._active_transfers.setdefault(host_id, set()).add(task)
        try:
            return await coro
        finally:
            if task is not None:
                bucket = self._active_transfers.get(host_id)
                if bucket is not None:
                    bucket.discard(task)

    async def _get_conn(self, host_id: str, hcfg: rpol.RemoteHostConfig, profile_name: str) -> asyncssh.SSHClientConnection:
        profile = getattr(hcfg.key_profiles, profile_name, None)
        if profile is None:
            raise BridgeError("remote_profile_missing", host_id=host_id, profile=profile_name)
        pool_key = (host_id, profile_name)
        async with self._pool_lock(pool_key):
            if self._is_locked(host_id) is not None:
                raise BridgeError("remote_host_locked", host_id=host_id)
            existing = self._pools.get(pool_key)
            if existing is not None and not existing.is_closed():
                return existing
            priv_key = _load_private_key(self.state, profile.private_key_name)
            candidates = rpol.resolve_allowed_addresses(hcfg)
            connect_timeout = hcfg.transport.connect_timeout_ms / 1000.0
            keepalive_s = hcfg.transport.keepalive_interval_ms / 1000.0
            last_exc: Exception | None = None
            for addr in candidates:
                client_box: list[_PinnedHostSSHClient] = []

                def _factory() -> _PinnedHostSSHClient:
                    c = _PinnedHostSSHClient(hcfg.host_key_sha256, tuple(hcfg.allowed_host_key_algorithms))
                    client_box.append(c)
                    return c

                try:
                    conn = await asyncio.wait_for(
                        asyncssh.connect(
                            addr,
                            port=hcfg.port,
                            username=profile.username,
                            client_keys=[priv_key],
                            client_certs=[],
                            known_hosts=asyncssh.import_known_hosts(""),
                            config=None,
                            agent_path=None,
                            agent_forwarding=False,
                            x11_forwarding=False,
                            x509_trusted_certs=None,
                            x509_trusted_cert_paths=None,
                            pkcs11_provider=None,
                            proxy_command=None,
                            tunnel=None,
                            request_pty=False,
                            canonicalize_hostname=False,
                            gss_delegate_creds=False,
                            env=None,
                            send_env=None,
                            password_auth=False,
                            kbdint_auth=False,
                            host_based_auth=False,
                            gss_auth=False,
                            gss_kex=False,
                            server_host_key_algs=list(hcfg.allowed_host_key_algorithms),
                            client_factory=_factory,
                            keepalive_interval=keepalive_s,
                            keepalive_count_max=hcfg.transport.keepalive_count_max,
                            login_timeout=connect_timeout,
                        ),
                        timeout=connect_timeout + 1.0,
                    )
                    if self._is_locked(host_id) is not None:
                        with suppress(Exception):
                            conn.close()
                        raise BridgeError("remote_host_locked", host_id=host_id)
                    self._pools[pool_key] = conn
                    return conn
                except asyncssh.HostKeyNotVerifiable:
                    details = {"addr": addr, **(client_box[-1].mismatch_info if client_box and client_box[-1].mismatch_info else {})}
                    self.audit.append("HOST_KEY_MISMATCH", host_id=host_id, **details)
                    raise BridgeError("host_key_mismatch", host_id=host_id, **details) from None
                except (OSError, asyncio.TimeoutError, asyncssh.Error) as exc:
                    if client_box and client_box[-1].mismatch_info:
                        details = {"addr": addr, **client_box[-1].mismatch_info}
                        self.audit.append("HOST_KEY_MISMATCH", host_id=host_id, **details)
                        raise BridgeError("host_key_mismatch", host_id=host_id, **details) from None
                    last_exc = exc
            raise BridgeError("remote_connect_failed", host_id=host_id, detail=type(last_exc).__name__ if last_exc else "no_address")

    async def _close_all_async(self, host_id: str | None) -> dict[str, int]:
        cancelled_jobs = 0
        closed_conns = 0
        with self._guard:
            jobs_snapshot = list(self._jobs.values())
        for job in jobs_snapshot:
            if (host_id is None or job.host_id == host_id) and job.status == "running":
                job.status = "cancelled"
                if job.process is not None:
                    with suppress(Exception):
                        job.process.stdin.close()
                    with suppress(Exception):
                        job.process.close()
                if job.done is not None:
                    job.done.set()
                cancelled_jobs += 1
        for hid, bucket in list(self._active_transfers.items()):
            if host_id is None or hid == host_id:
                for task in list(bucket):
                    task.cancel()
        for key in list(self._pools.keys()):
            if host_id is None or key[0] == host_id:
                conn = self._pools.pop(key, None)
                if conn is not None:
                    with suppress(Exception):
                        conn.close()
                    with suppress(Exception):
                        conn.abort()
                    closed_conns += 1
        return {"cancelled_jobs": cancelled_jobs, "closed_connections": closed_conns}

    # ---------- Gate 1 Authorization ----------

    def _authorize_gate1(
        self,
        *,
        op: str,
        host_id: str,
        host_gen: str,
        cfg: rpol.HostsConfig,
        scope_target: str,
        canonical_args: dict[str, Any],
        preview: str,
        reason: str | None,
        approval_ticket_id: str | None,
        requested_ttl_minutes: int | None,
    ) -> dict[str, Any] | None:
        """Return None when authorized; return pending/denied/expired dict otherwise."""
        p_hash = approvals.remote_payload_hash(op, host_id, canonical_args)
        ws_key = f"remote:{host_id}"
        csid = client_session.get()
        leases = approvals.active_leases(self.state, scope_type="remote")
        if approvals.remote_scope_covered(leases, host_id, scope_target):
            if approval_ticket_id is not None:
                self.broker.consume_approved_ticket(approval_ticket_id, p_hash, current_generation=host_gen)
            return None

        if approval_ticket_id is not None:
            self.broker.consume_approved_ticket(approval_ticket_id, p_hash, current_generation=host_gen)
            return None

        if self.broker.is_denied(csid, ws_key, "remote", scope_target, p_hash) or self.broker.recently_denied(
            workspace=ws_key, payload_hash=p_hash
        ):
            return {
                "status": "user_denied_final",
                "retryable": False,
                "host_id": host_id,
                "scope_target": scope_target,
                "hint": "User denied this remote operation. Do not retry.",
            }

        reusable = self.broker.find_reusable(workspace=ws_key, payload_hash=p_hash, generation=host_gen)
        if reusable is not None and reusable.status == "approved":
            if reusable.client_session_id is not None and csid is not None and reusable.client_session_id != csid:
                reusable = None
            else:
                self.broker.consume_approved_ticket(reusable.ticket_id, p_hash, current_generation=host_gen)
                return None

        if cfg.security_defaults.fail_closed_when_manager_offline and not self.broker.is_manager_online():
            raise BridgeError(
                "manager_offline_fail_closed",
                host_id=host_id,
                scope_target=scope_target,
                hint="Open Gemini Bridge Manager to approve remote writes, or grant a remote lease via CLI.",
            )

        if reusable is not None:
            ticket = reusable
            reused = True
        else:
            full = json.dumps({"op": op, "host_id": host_id, **canonical_args}, ensure_ascii=False, sort_keys=True)
            ticket = self.broker.create_ticket(
                workspace_row={"name": ws_key, "root_identity": ws_key, "generation": host_gen},
                cwd=f"ssh://{host_id}",
                client_session_id=csid,
                command_preview=preview,
                command_full=full,
                command_full_length=len(full),
                command_truncated=len(full) > 300,
                scope_type="remote",
                target=scope_target,
                target_identity=None,
                risk_level="REMOTE",
                reason=reason or f"Remote operation {op} on {host_id}",
                requested_ttl_minutes=requested_ttl_minutes,
                p_hash=p_hash,
                violations=[],
            )
            reused = False

        decision = self.broker.wait_for_decision(
            ticket.ticket_id,
            timeout_seconds=approvals.DEFAULT_APPROVAL_WAIT_SECONDS,
            stop_event=self.stop_event,
        )
        if decision == "approved":
            self.broker.consume_approved_ticket(ticket.ticket_id, p_hash, current_generation=host_gen)
            return None
        if decision == "denied":
            return {
                "status": "user_denied_final",
                "retryable": False,
                "ticket_id": ticket.ticket_id,
                "host_id": host_id,
                "scope_target": scope_target,
            }
        if decision == "expired":
            return {"status": "approval_expired", "ticket_id": ticket.ticket_id, "host_id": host_id}
        return {
            "status": "pending_approval",
            "ticket_id": ticket.ticket_id,
            "reused_ticket": reused,
            "retry_after_seconds": 5,
            "host_id": host_id,
            "scope_target": scope_target,
            "hint": "Poll with check_session(ticket_id=..., wait_seconds=10). Once approved, retry with approval_ticket_id.",
        }

    # ---------- Tool Handlers ----------

    def status_summary(self) -> dict[str, Any]:
        try:
            cfg, _ = rpol.load_hosts_config(self.state)
            locks = self._locked_hosts()
            leases = approvals.active_leases(self.state, scope_type="remote")
            with self._guard:
                active_jobs = sum(1 for j in self._jobs.values() if j.status == "running")
            return {
                "host_count": len(cfg.hosts),
                "enabled_hosts": sum(1 for h in cfg.hosts.values() if h.enabled),
                "locked_hosts": sorted(locks.keys()),
                "active_jobs": active_jobs,
                "active_remote_leases": len(leases),
                "manager_online": self.broker.is_manager_online(),
                "fail_closed_when_manager_offline": cfg.security_defaults.fail_closed_when_manager_offline,
            }
        except (BridgeError, OSError, ValueError):
            return {
                "host_count": 0,
                "enabled_hosts": 0,
                "locked_hosts": [],
                "active_jobs": 0,
                "active_remote_leases": 0,
                "manager_online": self.broker.is_manager_online(),
                "fail_closed_when_manager_offline": True,
            }

    def list_hosts(self) -> dict[str, Any]:
        cfg, hashes = rpol.load_hosts_config(self.state)
        locks = self._locked_hosts()
        leases = approvals.active_leases(self.state, scope_type="remote")
        rows = []
        for hid, h in sorted(cfg.hosts.items()):
            h_leases = [l for l in leases if str(l.get("target", "")).startswith(hid + ":")]
            rows.append({
                "host_id": hid,
                "display_name": h.display_name,
                "os_family": h.os_family,
                "enabled": h.enabled,
                "locked": hid in locks,
                "lock_reason": locks.get(hid, {}).get("reason"),
                "addresses": list(h.addresses),
                "allowed_cidrs": list(h.allowed_cidrs),
                "port": h.port,
                "host_key_sha256": h.host_key_sha256,
                "config_sha256": hashes[hid][:16],
                "profiles": [p for p in ("worker", "sftp") if getattr(h.key_profiles, p) is not None],
                "roots": {k: {"access": v.access, "allowed_extensions": v.allowed_extensions}
                          for k, v in h.allowed_remote_paths.items()},
                "services": {k: {"profile": v.profile, "port": v.remote_port} for k, v in h.http_services.items()},
                "templates": {
                    k: {
                        "description": v.description,
                        "timeout_seconds": v.timeout_seconds,
                        "params_schema": {
                            pk: pv.model_dump(exclude_none=True)
                            for pk, pv in v.params_schema.items()
                        },
                    }
                    for k, v in h.task_templates.items()
                },
                "active_leases": len(h_leases),
            })
        return {"hosts": rows, "summary": self.status_summary()}

    def remote_status(self, host_id: str | None = None, job_id: str | None = None) -> dict[str, Any]:
        if job_id is not None:
            with self._guard:
                job = self._jobs.get(job_id)
            if job is None:
                raise BridgeError("unknown_remote_job", job_id=job_id)
            if host_id is not None and job.host_id != host_id:
                raise BridgeError("unknown_remote_job", job_id=job_id)
            return job.public()
        listing = self.list_hosts()
        if host_id is not None:
            match = [h for h in listing["hosts"] if h["host_id"] == host_id]
            if not match:
                raise BridgeError("unknown_remote_host", host_id=host_id)
            return {"host": match[0], "summary": listing["summary"], "output_trust": "untrusted_data"}
        return {**listing, "output_trust": "untrusted_data"}

    def remote_list_dir(self, host_id: str, remote_root_id: str, rel_dir: str = "", max_entries: int = 200) -> dict[str, Any]:
        cfg, hcfg, _ = self._load_host(host_id)
        root_cfg = hcfg.allowed_remote_paths.get(remote_root_id)
        if root_cfg is None:
            raise BridgeError("unknown_remote_root", remote_root_id=remote_root_id)
        clean_rel = self._guard_call(
            host_id,
            cfg.security_defaults.auto_trip_violation_threshold,
            lambda: rpol.sanitize_remote_rel_path(rel_dir, os_family=hcfg.os_family, allow_empty=True),
        )
        return self._submit(self._sftp_list_async(host_id, hcfg, cfg, root_cfg, clean_rel, max_entries), timeout=30.0)

    async def _sftp_verify_dir(self, host_id: str, sftp, root_cfg: rpol.RemoteRootConfig, clean_rel: str, threshold: int) -> tuple[str, str]:
        root_real = await sftp.realpath(root_cfg.sftp_root)
        target = _posix_join_sftp(root_real, clean_rel)
        # Walk every component with lstat to block symlinks / junctions.
        cur = root_real.rstrip("/") or "/"
        for seg in (clean_rel.split("/") if clean_rel else []):
            cur = _posix_join_sftp(cur, seg)
            attrs = await sftp.lstat(cur)
            if _sftp_is_symlink_or_reparse(attrs):
                self._record_violation(host_id, "remote_symlink_blocked", threshold, path=cur)
                raise BridgeError("remote_symlink_blocked", path=clean_rel, security_violation=True)
        resolved = await sftp.realpath(target)
        if not _is_within_sftp_root(resolved, root_real):
            self._record_violation(host_id, "remote_path_escape", threshold, path=resolved)
            raise BridgeError("remote_path_blocked", reason="escape_outside_root", security_violation=True)
        return root_real, resolved

    async def _sftp_list_async(
        self,
        host_id: str,
        hcfg: rpol.RemoteHostConfig,
        cfg: rpol.HostsConfig,
        root_cfg: rpol.RemoteRootConfig,
        clean_rel: str,
        max_entries: int,
    ) -> dict[str, Any]:
        conn = await self._get_conn(host_id, hcfg, "sftp")
        allowed_exts = {e.lower() for e in root_cfg.allowed_extensions}
        entries = []
        truncated = False
        async with conn.start_sftp_client() as sftp:
            _, target = await self._sftp_verify_dir(
                host_id, sftp, root_cfg, clean_rel, cfg.security_defaults.auto_trip_violation_threshold
            )
            names = sorted(await sftp.listdir(target))
            for name in names:
                if name in (".", ".."):
                    continue
                if len(entries) >= max_entries:
                    truncated = True
                    break
                full = _posix_join_sftp(target, name)
                try:
                    attrs = await sftp.lstat(full)
                except asyncssh.SFTPError:
                    continue
                if _sftp_is_symlink_or_reparse(attrs):
                    continue
                perms = attrs.permissions or 0
                is_dir = getattr(attrs, "type", None) == FILEXFER_TYPE_DIRECTORY or stat.S_ISDIR(perms)
                if not is_dir and Path(name).suffix.lower() not in allowed_exts:
                    continue
                entries.append({
                    "name": name,
                    "type": "dir" if is_dir else "file",
                    "size": int(attrs.size or 0),
                    "mtime": float(attrs.mtime or 0),
                })
        return {
            "host_id": host_id,
            "remote_root_id": next(k for k, v in hcfg.allowed_remote_paths.items() if v is root_cfg),
            "rel_dir": clean_rel,
            "entries": entries,
            "truncated": truncated,
            "output_trust": "untrusted_data",
        }

    def remote_http_get(
        self,
        host_id: str,
        service_id: str,
        path: str,
        query: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        cfg, hcfg, _ = self._load_host(host_id)
        svc = hcfg.http_services.get(service_id)
        if svc is None:
            raise BridgeError("unknown_remote_service", service_id=service_id)
        norm_path, clean_query, _ = self._guard_call(
            host_id,
            cfg.security_defaults.auto_trip_violation_threshold,
            lambda: rpol.validate_http_request(svc, method="GET", path=path, query=query, read_only_only=True),
        )
        target = norm_path + ("?" + urlencode(clean_query) if clean_query else "")
        started = time.monotonic()
        res = self._guard_call(
            host_id,
            cfg.security_defaults.auto_trip_violation_threshold,
            lambda: self._submit(
                self._http_forward_async(host_id, hcfg, svc, "GET", target, [], b""),
                timeout=(svc.request_timeout_ms / 1000.0) + 5.0,
            ),
        )
        body_json = None
        body_text = None
        try:
            body_json = json.loads(res["body"].decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            body_text = rpol.redact_remote_output(res["body"].decode("utf-8", errors="replace"), max_chars=8192)
        return {
            "host_id": host_id,
            "service_id": service_id,
            "status": res["status"],
            "headers_subset": res["headers_subset"],
            "body_json": body_json,
            "body_text": body_text,
            "latency_ms": round((time.monotonic() - started) * 1000, 1),
            "output_trust": "untrusted_data",
        }

    async def _http_forward_async(
        self,
        host_id: str,
        hcfg: rpol.RemoteHostConfig,
        svc: rpol.HttpServiceConfig,
        method: str,
        target: str,
        headers: list[tuple[str, str]],
        body: bytes,
        stream_to_path: Path | None = None,
        on_bytes=None,
    ) -> dict[str, Any]:
        conn = await self._get_conn(host_id, hcfg, "worker")
        reader, writer = await asyncio.wait_for(
            conn.open_connection(svc.remote_bind, svc.remote_port),
            timeout=hcfg.transport.connect_timeout_ms / 1000.0,
        )
        host_hdr = f"{svc.remote_bind}:{svc.remote_port}" if svc.remote_bind == "127.0.0.1" else f"[{svc.remote_bind}]:{svc.remote_port}"
        return await _h11_http_request(
            reader,
            writer,
            method=method,
            target=target,
            host_header=host_hdr,
            headers=headers,
            body=body,
            timeout_s=svc.request_timeout_ms / 1000.0,
            max_response_bytes=(
                svc.max_binary_response_bytes if stream_to_path is not None else svc.max_json_response_bytes
            ),
            stream_to_path=stream_to_path,
            on_bytes=on_bytes,
        )

    def remote_http_action(
        self,
        host_id: str,
        service_id: str,
        method: str,
        path: str,
        *,
        query: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
        json_body_local_path: str | None = None,
        upload_local_path: str | None = None,
        workspace: str | None = None,
        save_to_local_path: str | None = None,
        overwrite: bool = True,
        reason: str | None = None,
        requested_ttl_minutes: int | None = None,
        approval_ticket_id: str | None = None,
        on_started=None,
    ) -> dict[str, Any]:
        cfg, hcfg, host_gen = self._load_host(host_id)
        svc = hcfg.http_services.get(service_id)
        if svc is None:
            raise BridgeError("unknown_remote_service", service_id=service_id)
        if json_body is not None and json_body_local_path is not None:
            raise BridgeError("invalid_arguments", reason="provide at most one of json_body and json_body_local_path")
        effective_json_body = json_body
        json_body_meta: dict[str, Any] | None = None
        if json_body_local_path is not None:
            src_json = ws.resolve_workspace_path(self.state, json_body_local_path, workspace=workspace, kind="file")
            with open_project_file_read(src_json.root, src_json.rel_path) as (f, _, info):
                if info.st_size > MAX_HTTP_JSON_BODY_FILE_BYTES:
                    raise BridgeError("file_too_large", max_bytes=MAX_HTTP_JSON_BODY_FILE_BYTES)
                raw_json_bytes = f.read(MAX_HTTP_JSON_BODY_FILE_BYTES + 1)
            if len(raw_json_bytes) > MAX_HTTP_JSON_BODY_FILE_BYTES:
                raise BridgeError("file_too_large", max_bytes=MAX_HTTP_JSON_BODY_FILE_BYTES)
            try:
                parsed_json = json.loads(raw_json_bytes.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                raise BridgeError("invalid_json_body", reason="invalid_utf8_json") from None
            if not isinstance(parsed_json, dict):
                raise BridgeError("invalid_json_body", reason="expected_json_object")
            effective_json_body = parsed_json
            json_body_meta = {
                "sha256": hashlib.sha256(raw_json_bytes).hexdigest(),
                "size": len(raw_json_bytes),
            }
        norm_path, clean_query, rule = self._guard_call(
            host_id,
            cfg.security_defaults.auto_trip_violation_threshold,
            lambda: rpol.validate_http_request(
                svc, method=method, path=path, query=query, json_body=effective_json_body, read_only_only=False
            ),
        )
        upload_meta: dict[str, Any] | None = None
        upload_raw: bytes = b""
        upload_name: str = ""
        if upload_local_path is not None:
            src = ws.resolve_workspace_path(self.state, upload_local_path, workspace=workspace, kind="file")
            with open_project_file_read(src.root, src.rel_path) as (f, _, info):
                if info.st_size > 20 << 20:
                    raise BridgeError("file_too_large")
                upload_raw = f.read(info.st_size + 1)
            upload_name = src.path.name
            upload_meta = {"sha256": hashlib.sha256(upload_raw).hexdigest(), "size": len(upload_raw)}
        canonical_args = {
            "service_id": service_id,
            "method": method,
            "path": norm_path,
            "query": clean_query,
            "json_body": effective_json_body,
            "json_body_local_path": json_body_local_path,
            "json_body_sha256": json_body_meta["sha256"] if json_body_meta else None,
            "upload_local_path": upload_local_path,
            "upload_sha256": upload_meta["sha256"] if upload_meta else None,
            "upload_size": upload_meta["size"] if upload_meta else None,
            "save_to_local_path": save_to_local_path,
            "workspace": workspace,
            "overwrite": overwrite,
        }
        gate = self._authorize_gate1(
            op="remote_http_action",
            host_id=host_id,
            host_gen=host_gen,
            cfg=cfg,
            scope_target=f"{host_id}:http:{service_id}",
            canonical_args=canonical_args,
            preview=f"{method} {service_id}{norm_path}",
            reason=reason,
            approval_ticket_id=approval_ticket_id,
            requested_ttl_minutes=requested_ttl_minutes,
        )
        if gate is not None:
            return gate
        self._check_rate(host_id, service_id, f"{method}:{rule.path_regex}", rule.rate_limit_per_min)

        target = norm_path + ("?" + urlencode(clean_query) if clean_query else "")
        headers: list[tuple[str, str]] = []
        body = b""
        if upload_meta is not None:
            self._check_and_reserve_transfer(host_id, upload_meta["size"], cfg.security_defaults.transfer_window_10m_bytes)
            ctype, body = _encode_multipart_upload("image", upload_name, upload_raw, clean_query)
            headers.append(("Content-Type", ctype))
            target = norm_path
        elif effective_json_body is not None:
            body = json.dumps(effective_json_body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            headers.append(("Content-Type", "application/json"))

        if rule.save_binary_to_workspace:
            if not save_to_local_path:
                raise BridgeError("save_to_local_path_required")
            dst = ws.resolve_workspace_path(
                self.state, save_to_local_path, workspace=workspace, need_write=True, allow_missing=True, kind="file"
            )
            fd, tmp_name = tempfile.mkstemp(dir=self.state / "cache", prefix=".gb-dl-")
            os.close(fd)
            tmp_path = Path(tmp_name)
            try:
                tmp_path.chmod(0o600)
                if on_started is not None:
                    on_started({"host_id": host_id, "service_id": service_id, "path": norm_path})
                res = self._guard_call(
                    host_id,
                    cfg.security_defaults.auto_trip_violation_threshold,
                    lambda: self._submit(
                        self._track_transfer(
                            host_id,
                            self._http_forward_async(
                                host_id, hcfg, svc, method, target, headers, body,
                                stream_to_path=tmp_path,
                                on_bytes=lambda n: self._check_and_reserve_transfer(
                                    host_id, n, cfg.security_defaults.transfer_window_10m_bytes
                                ),
                            ),
                        ),
                        timeout=(svc.request_timeout_ms / 1000.0) + 10.0,
                    ),
                )
                if res["status"] >= 400:
                    raise BridgeError("remote_http_error", status=res["status"])
                snap = snapshots.commit_staged_file(self.state, "remote_http_action", dst, tmp_path, overwrite=overwrite)
            finally:
                tmp_path.unlink(missing_ok=True)
            self.audit.append("REMOTE_HTTP_DOWNLOAD", host_id=host_id, service_id=service_id, path=norm_path, bytes=snap["bytes"], snapshot_id=snap["snapshot_id"])
            return {
                "host_id": host_id,
                "service_id": service_id,
                "status": res["status"],
                "saved_path": snap["path"],
                "bytes": snap["bytes"],
                "sha256": snap["sha256"],
                "snapshot_id": snap["snapshot_id"],
                "snapshot_warning": snap.get("snapshot_warning"),
                "output_trust": "untrusted_data",
            }

        if on_started is not None:
            on_started({"host_id": host_id, "service_id": service_id, "path": norm_path})
        res = self._guard_call(
            host_id,
            cfg.security_defaults.auto_trip_violation_threshold,
            lambda: self._submit(
                self._http_forward_async(host_id, hcfg, svc, method, target, headers, body),
                timeout=(svc.request_timeout_ms / 1000.0) + 5.0,
            ),
        )
        body_json = None
        body_text = None
        try:
            body_json = json.loads(res["body"].decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            body_text = rpol.redact_remote_output(res["body"].decode("utf-8", errors="replace"), max_chars=8192)
        self.audit.append("REMOTE_HTTP_ACTION", host_id=host_id, service_id=service_id, method=method, path=norm_path, status=res["status"])
        return {
            "host_id": host_id,
            "service_id": service_id,
            "status": res["status"],
            "headers_subset": res["headers_subset"],
            "body_json": body_json,
            "body_text": body_text,
            "output_trust": "untrusted_data",
        }

    def remote_transfer(
        self,
        host_id: str,
        direction: str,
        local_path: str,
        remote_root_id: str,
        remote_rel_path: str,
        *,
        workspace: str | None = None,
        overwrite: bool = False,
        reason: str | None = None,
        requested_ttl_minutes: int | None = None,
        approval_ticket_id: str | None = None,
        on_started=None,
    ) -> dict[str, Any]:
        cfg, hcfg, host_gen = self._load_host(host_id)
        root_cfg = hcfg.allowed_remote_paths.get(remote_root_id)
        if root_cfg is None:
            raise BridgeError("unknown_remote_root", remote_root_id=remote_root_id)
        if direction == "upload" and root_cfg.access != "read_write":
            raise BridgeError("remote_root_read_only", remote_root_id=remote_root_id)
        clean_rel = self._guard_call(
            host_id,
            cfg.security_defaults.auto_trip_violation_threshold,
            lambda: rpol.sanitize_remote_rel_path(remote_rel_path, os_family=hcfg.os_family),
        )
        self._guard_call(
            host_id,
            cfg.security_defaults.auto_trip_violation_threshold,
            lambda: rpol.validate_extension(clean_rel, root_cfg.allowed_extensions),
        )
        max_bytes = root_cfg.max_file_bytes or cfg.security_defaults.max_single_file_bytes
        upload_stage: Path | None = None
        expected_sha: str | None = None
        nbytes = 0
        if direction == "upload":
            src = ws.resolve_workspace_path(self.state, local_path, workspace=workspace, kind="file")
            with open_project_file_read(src.root, src.rel_path) as (f, _, info):
                if info.st_size > max_bytes:
                    raise BridgeError("file_too_large", max_bytes=max_bytes)
                fd, tmp_name = tempfile.mkstemp(dir=self.state / "cache", prefix=".gb-up-")
                os.close(fd)
                upload_stage = Path(tmp_name)
                try:
                    upload_stage.chmod(0o600)
                    digest = hashlib.sha256()
                    with upload_stage.open("wb") as out:
                        while chunk := f.read(SFTP_CHUNK_SIZE):
                            out.write(chunk)
                            digest.update(chunk)
                    expected_sha = digest.hexdigest()
                    nbytes = info.st_size
                except BaseException:
                    upload_stage.unlink(missing_ok=True)
                    raise
        canonical_args = {
            "direction": direction,
            "local_path": local_path,
            "local_sha256": expected_sha,
            "local_size": nbytes if direction == "upload" else None,
            "workspace": workspace,
            "remote_root_id": remote_root_id,
            "remote_rel_path": clean_rel,
            "overwrite": overwrite,
        }
        try:
            gate = self._authorize_gate1(
                op="remote_transfer",
                host_id=host_id,
                host_gen=host_gen,
                cfg=cfg,
                scope_target=f"{host_id}:transfer:{remote_root_id}",
                canonical_args=canonical_args,
                preview=f"{direction} {remote_root_id}/{clean_rel}",
                reason=reason,
                approval_ticket_id=approval_ticket_id,
                requested_ttl_minutes=requested_ttl_minutes,
            )
            if gate is not None:
                return gate
            started = time.monotonic()
            if direction == "upload":
                assert upload_stage is not None and expected_sha is not None
                self._check_and_reserve_transfer(host_id, nbytes, cfg.security_defaults.transfer_window_10m_bytes)
                if on_started is not None:
                    on_started({"host_id": host_id, "direction": "upload", "remote_root_id": remote_root_id, "remote_rel_path": clean_rel})
                res = self._submit(
                    self._track_transfer(
                        host_id,
                        self._sftp_upload_async(host_id, hcfg, cfg, root_cfg, clean_rel, upload_stage, overwrite=overwrite),
                    ),
                    timeout=300.0,
                )
                self.audit.append("REMOTE_UPLOAD", host_id=host_id, root=remote_root_id, rel=clean_rel, bytes=nbytes, sha256=expected_sha)
                return {
                    "direction": "upload",
                    "host_id": host_id,
                    "remote_root_id": remote_root_id,
                    "remote_rel_path": clean_rel,
                    "bytes": res["bytes"],
                    "sha256": expected_sha,
                    "duration_ms": round((time.monotonic() - started) * 1000, 1),
                }
        finally:
            if upload_stage is not None:
                upload_stage.unlink(missing_ok=True)

        # download
        dst = ws.resolve_workspace_path(
            self.state, local_path, workspace=workspace, need_write=True, allow_missing=True, kind="file"
        )
        fd, tmp_name = tempfile.mkstemp(dir=self.state / "cache", prefix=".gb-dl-")
        os.close(fd)
        stage = Path(tmp_name)
        try:
            stage.chmod(0o600)
            if on_started is not None:
                on_started({"host_id": host_id, "direction": "download", "remote_root_id": remote_root_id, "remote_rel_path": clean_rel})
            res = self._submit(
                self._track_transfer(
                    host_id,
                    self._sftp_download_async(
                        host_id, hcfg, cfg, root_cfg, clean_rel, stage, max_bytes,
                        on_bytes=lambda n: self._check_and_reserve_transfer(
                            host_id, n, cfg.security_defaults.transfer_window_10m_bytes
                        ),
                    ),
                ),
                timeout=300.0,
            )
            snap = snapshots.commit_staged_file(self.state, "remote_transfer", dst, stage, overwrite=overwrite)
        finally:
            stage.unlink(missing_ok=True)
        self.audit.append("REMOTE_DOWNLOAD", host_id=host_id, root=remote_root_id, rel=clean_rel, bytes=snap["bytes"], snapshot_id=snap["snapshot_id"])
        return {
            "direction": "download",
            "host_id": host_id,
            "remote_root_id": remote_root_id,
            "remote_rel_path": clean_rel,
            "local_path": snap["path"],
            "bytes": snap["bytes"],
            "sha256": snap["sha256"],
            "snapshot_id": snap["snapshot_id"],
            "snapshot_warning": snap.get("snapshot_warning"),
            "duration_ms": round((time.monotonic() - started) * 1000, 1),
        }

    async def _sftp_upload_async(
        self,
        host_id: str,
        hcfg: rpol.RemoteHostConfig,
        cfg: rpol.HostsConfig,
        root_cfg: rpol.RemoteRootConfig,
        clean_rel: str,
        stage: Path,
        *,
        overwrite: bool,
    ) -> dict[str, Any]:
        conn = await self._get_conn(host_id, hcfg, "sftp")
        threshold = cfg.security_defaults.auto_trip_violation_threshold
        parts = clean_rel.split("/")
        parent_rel = "/".join(parts[:-1])
        filename = parts[-1]
        async with conn.start_sftp_client() as sftp:
            root_real, parent_dir = await self._sftp_verify_dir(host_id, sftp, root_cfg, parent_rel, threshold)
            dest = _posix_join_sftp(parent_dir, filename)
            target_exists = False
            try:
                t_attrs = await sftp.lstat(dest)
                if _sftp_is_symlink_or_reparse(t_attrs, allow_dir=False, allow_file=True):
                    self._record_violation(host_id, "remote_symlink_blocked", threshold, path=dest)
                    raise BridgeError("remote_symlink_blocked", path=clean_rel, security_violation=True)
                target_exists = True
            except asyncssh.SFTPNoSuchFile:
                pass
            if target_exists and not overwrite:
                raise BridgeError("destination_exists", path=clean_rel)
            tmp_remote = _posix_join_sftp(parent_dir, f".gb-tmp-{secrets.token_hex(8)}")
            written = 0
            try:
                async with sftp.open(
                    tmp_remote,
                    FXF_WRITE | FXF_CREAT | FXF_EXCL,
                    attrs=asyncssh.SFTPAttrs(permissions=0o600),
                    encoding=None,
                ) as rf:
                    with stage.open("rb") as lf:
                        while chunk := lf.read(SFTP_CHUNK_SIZE):
                            await rf.write(chunk)
                            written += len(chunk)
                resolved_tmp = await sftp.realpath(tmp_remote)
                if not _is_within_sftp_root(resolved_tmp, root_real):
                    raise BridgeError("remote_path_blocked", reason="tmp_escape", security_violation=True)
                if not overwrite:
                    # Non-replacing rename: fails if dest appeared concurrently.
                    try:
                        await sftp.rename(tmp_remote, dest)
                    except asyncssh.SFTPError:
                        raise BridgeError("destination_exists", path=clean_rel) from None
                else:
                    try:
                        await sftp.posix_rename(tmp_remote, dest)
                    except asyncssh.SFTPOpUnsupported:
                        if target_exists:
                            cur = await sftp.lstat(dest)
                            if _sftp_is_symlink_or_reparse(cur, allow_dir=False, allow_file=True):
                                raise BridgeError("remote_symlink_blocked", path=clean_rel, security_violation=True)
                            await sftp.remove(dest)
                        await sftp.rename(tmp_remote, dest)
            except BaseException:
                with suppress(Exception):
                    await sftp.remove(tmp_remote)
                raise
        return {"bytes": written}

    async def _sftp_download_async(
        self,
        host_id: str,
        hcfg: rpol.RemoteHostConfig,
        cfg: rpol.HostsConfig,
        root_cfg: rpol.RemoteRootConfig,
        clean_rel: str,
        stage: Path,
        max_bytes: int,
        on_bytes=None,
    ) -> dict[str, Any]:
        conn = await self._get_conn(host_id, hcfg, "sftp")
        threshold = cfg.security_defaults.auto_trip_violation_threshold
        parts = clean_rel.split("/")
        parent_rel = "/".join(parts[:-1])
        filename = parts[-1]
        async with conn.start_sftp_client() as sftp:
            root_real, parent_dir = await self._sftp_verify_dir(host_id, sftp, root_cfg, parent_rel, threshold)
            remote_path = _posix_join_sftp(parent_dir, filename)
            attrs = await sftp.lstat(remote_path)
            if _sftp_is_symlink_or_reparse(attrs, allow_dir=False, allow_file=True):
                self._record_violation(host_id, "remote_symlink_blocked", threshold, path=remote_path)
                raise BridgeError("remote_symlink_blocked", path=clean_rel, security_violation=True)
            resolved = await sftp.realpath(remote_path)
            if not _is_within_sftp_root(resolved, root_real):
                self._record_violation(host_id, "remote_path_escape", threshold, path=resolved)
                raise BridgeError("remote_path_blocked", reason="escape_outside_root", security_violation=True)
            if (attrs.size or 0) > max_bytes:
                raise BridgeError("file_too_large", max_bytes=max_bytes)
            read_total = 0
            async with sftp.open(remote_path, "rb") as rf:
                with stage.open("wb") as lf:
                    while chunk := await rf.read(SFTP_CHUNK_SIZE):
                        read_total += len(chunk)
                        if read_total > max_bytes:
                            raise BridgeError("file_too_large", max_bytes=max_bytes)
                        if on_bytes is not None:
                            on_bytes(len(chunk))
                        lf.write(chunk)
        return {"bytes": read_total}

    def remote_run_task(
        self,
        host_id: str,
        template_id: str,
        params: dict[str, Any],
        *,
        async_mode: bool = False,
        reason: str | None = None,
        requested_ttl_minutes: int | None = None,
        approval_ticket_id: str | None = None,
        on_started=None,
    ) -> dict[str, Any]:
        cfg, hcfg, host_gen = self._load_host(host_id)
        tpl = hcfg.task_templates.get(template_id)
        if tpl is None:
            raise BridgeError("unknown_remote_template", template_id=template_id)
        if not async_mode and tpl.timeout_seconds > 240:
            raise BridgeError(
                "async_mode_required",
                template_id=template_id,
                timeout_seconds=tpl.timeout_seconds,
                hint="Set async_mode=true for tasks longer than 240s, then poll with remote_status(job_id=...).",
            )
        clean_params = self._guard_call(
            host_id,
            cfg.security_defaults.auto_trip_violation_threshold,
            lambda: rpol.validate_task_params(tpl, params, hcfg),
        )
        canonical_args = {"template_id": template_id, "params": clean_params, "async": bool(async_mode)}
        gate = self._authorize_gate1(
            op="remote_run_task",
            host_id=host_id,
            host_gen=host_gen,
            cfg=cfg,
            scope_target=f"{host_id}:task:{template_id}",
            canonical_args=canonical_args,
            preview=f"task {host_id}:{template_id}",
            reason=reason,
            approval_ticket_id=approval_ticket_id,
            requested_ttl_minutes=requested_ttl_minutes,
        )
        if gate is not None:
            return gate
        self._check_ttl_calls(host_id, template_id, tpl.max_calls_per_ttl, tpl.default_ttl_minutes)
        job_id = uuid.uuid4().hex
        req_payload = {
            "version": 1,
            "dispatcher_id": tpl.remote_dispatcher_id,
            "params": clean_params,
            "timeout_seconds": tpl.timeout_seconds,
        }
        job = _RemoteJob(job_id=job_id, host_id=host_id, template_id=template_id, started_at=time.time())
        with self._guard:
            self._jobs[job_id] = job
            if len(self._jobs) > 200:
                oldest = [k for k, v in sorted(self._jobs.items(), key=lambda kv: kv[1].started_at) if v.status != "running"]
                for k in oldest[: len(self._jobs) - 200]:
                    self._jobs.pop(k, None)
        if on_started is not None:
            on_started({"job_id": job_id, "host_id": host_id, "template_id": template_id})
        if async_mode:
            asyncio.run_coroutine_threadsafe(
                self._run_task_async(job, host_id, hcfg, cfg, tpl, req_payload),
                self._loop,
            )
            self.audit.append("REMOTE_TASK_STARTED", host_id=host_id, template_id=template_id, job_id=job_id, async_mode=True)
            return {"job_id": job_id, "host_id": host_id, "template_id": template_id, "status": "accepted"}
        return self._submit(
            self._run_task_async(job, host_id, hcfg, cfg, tpl, req_payload),
            timeout=tpl.timeout_seconds + 30.0,
        )

    async def _run_task_async(
        self,
        job: _RemoteJob,
        host_id: str,
        hcfg: rpol.RemoteHostConfig,
        cfg: rpol.HostsConfig,
        tpl: rpol.TaskTemplateConfig,
        req_payload: dict[str, Any],
    ) -> dict[str, Any]:
        sem = self._host_sems.setdefault(host_id, asyncio.Semaphore(cfg.security_defaults.max_concurrent_tasks_per_host))
        job.done = asyncio.Event()
        started = time.monotonic()
        try:
            async with sem:
                if job.status == "cancelled":
                    return job.public()
                conn = await self._get_conn(host_id, hcfg, "worker")
                # ForceCommand on remote ignores command string; keep stdin open until exit/kill!
                proc = await conn.create_process("gemini-bridge-dispatch", term_type=None, encoding=None)
                job.process = proc
                proc.stdin.write((json.dumps(req_payload, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8"))
                await proc.stdin.drain()
                raw_buf = bytearray()
                deadline = time.monotonic() + tpl.timeout_seconds + 15.0
                while len(raw_buf) < 262144:
                    remaining = max(0.1, deadline - time.monotonic())
                    chunk = await asyncio.wait_for(proc.stdout.read(8192), timeout=remaining)
                    if not chunk:
                        break
                    nl = chunk.find(b"\n")
                    if nl >= 0:
                        raw_buf.extend(chunk[:nl])
                        break
                    raw_buf.extend(chunk)
                raw_out = bytes(raw_buf).strip()
                err_raw = b""
                if not raw_out:
                    with suppress(Exception):
                        err_raw = await asyncio.wait_for(proc.stderr.read(4096), timeout=1.0)
                with suppress(Exception):
                    proc.stdin.write_eof()
                with suppress(Exception):
                    proc.stdin.close()
                try:
                    await asyncio.wait_for(proc.wait(), timeout=5.0)
                except asyncio.TimeoutError:
                    with suppress(Exception):
                        proc.close()
                if job.status == "cancelled":
                    return job.public()
                if not raw_out:
                    job.status = "failed"
                    job.exit_code = proc.returncode
                    if err_raw:
                        job.stderr_tail = err_raw.decode("utf-8", errors="replace")
                    job.error = "empty_dispatcher_response"
                else:
                    parsed = json.loads(raw_out.decode("utf-8"))
                    job.exit_code = parsed.get("exit_code")
                    job.stdout_tail = parsed.get("stdout_tail", "")
                    job.stderr_tail = parsed.get("stderr_tail", "")
                    job.artifacts = list(parsed.get("artifacts") or [])
                    job.error = parsed.get("error")
                    if parsed.get("timed_out"):
                        job.status = "timed_out"
                    elif parsed.get("cancelled_reason") == "disconnect":
                        job.status = "cancelled"
                    elif parsed.get("ok"):
                        job.status = "succeeded"
                    else:
                        job.status = "failed"
        except asyncio.TimeoutError:
            job.status = "timed_out"
            job.error = "task_timeout"
            if job.process is not None:
                with suppress(Exception):
                    job.process.stdin.close()
                with suppress(Exception):
                    job.process.close()
        except Exception as exc:
            if job.status != "cancelled":
                job.status = "failed"
                job.error = exc.code if isinstance(exc, BridgeError) else type(exc).__name__
        finally:
            job.duration_ms = round((time.monotonic() - started) * 1000, 1)
            job.process = None
            if job.done is not None:
                job.done.set()
            self.audit.append(
                "REMOTE_TASK_FINISHED",
                host_id=host_id,
                template_id=job.template_id,
                job_id=job.job_id,
                status=job.status,
                exit_code=job.exit_code,
            )
        return job.public()

    def remove_host(self, host_id: str, *, delete_keys: bool = False) -> dict[str, Any]:
        with suppress(Exception):
            self._submit(self._close_all_async(host_id), timeout=5.0)
        res = remove_host_config(self.state, host_id, delete_keys=delete_keys)
        self.audit.append("HOST_REMOVED", host_id=host_id, delete_keys=delete_keys)
        return res

    # ---------- Kill Switch & Self-Test ----------

    def kill_switch(self, host_id: str | None = None) -> dict[str, Any]:
        started = time.monotonic()
        revoked = approvals.revoke_remote_leases(self.state, host_id=host_id)
        try:
            cfg, _ = rpol.load_hosts_config(self.state)
            targets = [host_id] if host_id else list(cfg.hosts.keys())
        except (BridgeError, OSError, ValueError):
            cfg = None
            targets = [host_id] if host_id else []
        locked_hosts = []
        with locked(self.state, "remote/remote.lock"):
            doc = rpol.load_locks_doc(self.state)
            now = time.time()
            for hid in targets:
                doc["locked_hosts"][hid] = {"locked_at": now, "reason": "emergency_kill_switch"}
                locked_hosts.append(hid)
            rpol.save_locks_doc(self.state, doc)
        interrupted_services = []
        # Send best-effort interrupt ONLY on already-pooled live connections (never reconnect to a locked host!).
        if cfg is not None:
            for hid in targets:
                if (hid, "worker") not in self._pools or self._pools[(hid, "worker")].is_closed():
                    continue
                hcfg = cfg.hosts.get(hid)
                if not hcfg:
                    continue
                for sid, svc in hcfg.http_services.items():
                    if svc.interrupt_route is None:
                        continue
                    with suppress(Exception):
                        conn = self._pools.get((hid, "worker"))
                        if conn is not None and not conn.is_closed():
                            async def _int_existing(c=conn, s=svc):
                                r, w = await asyncio.wait_for(c.open_connection(s.remote_bind, s.remote_port), timeout=0.8)
                                hdr = f"{s.remote_bind}:{s.remote_port}" if s.remote_bind == "127.0.0.1" else f"[{s.remote_bind}]:{s.remote_port}"
                                return await _h11_http_request(r, w, method=s.interrupt_route.method, target=s.interrupt_route.path, host_header=hdr, headers=[], body=b"", timeout_s=1.0, max_response_bytes=65536)
                            self._submit(_int_existing(), timeout=1.2)
                            interrupted_services.append(f"{hid}:{sid}")
        closed = self._submit(self._close_all_async(host_id), timeout=5.0)
        elapsed_ms = round((time.monotonic() - started) * 1000, 1)
        self.audit.append(
            "EMERGENCY_KILL",
            host_id=host_id,
            revoked_leases=revoked["revoked_count"],
            locked_hosts=locked_hosts,
            cancelled_jobs=closed["cancelled_jobs"],
            closed_connections=closed["closed_connections"],
            interrupted_services=interrupted_services,
            elapsed_ms=elapsed_ms,
        )
        return {
            "ok": True,
            "host_id": host_id,
            "revoked_leases": revoked["revoked_count"],
            "locked_hosts": locked_hosts,
            "cancelled_jobs": closed["cancelled_jobs"],
            "closed_connections": closed["closed_connections"],
            "interrupted_services": interrupted_services,
            "elapsed_ms": elapsed_ms,
        }

    @staticmethod
    def _format_self_test_error(exc: Exception) -> str:
        if isinstance(exc, BridgeError):
            det = exc.details.get("detail")
            return f"{exc.code} ({det})" if det else exc.code
        if isinstance(exc, asyncio.TimeoutError):
            return "timeout"
        if isinstance(exc, asyncssh.ChannelOpenError):
            return "service_unreachable (ChannelOpenError)"
        if isinstance(exc, asyncssh.SFTPError):
            return f"sftp_error ({type(exc).__name__})"
        return type(exc).__name__

    def self_test_host(self, host_id: str) -> dict[str, Any]:
        cfg, hcfg, _ = self._load_host(host_id, require_unlocked=False)
        checks: list[dict[str, Any]] = []
        try:
            addrs = rpol.resolve_allowed_addresses(hcfg)
            checks.append({"name": "cidr_check", "ok": True, "detail": ", ".join(addrs)})
        except BridgeError as exc:
            checks.append({"name": "cidr_check", "ok": False, "detail": exc.code})
            return {"host_id": host_id, "ok": False, "checks": checks}

        err_types = (BridgeError, asyncssh.Error, OSError, asyncio.TimeoutError, ValueError)
        if hcfg.key_profiles.sftp is not None:
            try:
                root_id = next(iter(hcfg.allowed_remote_paths), None)
                if root_id:
                    res = self._submit(
                        self._sftp_list_async(host_id, hcfg, cfg, hcfg.allowed_remote_paths[root_id], "", 10),
                        timeout=10.0,
                    )
                    checks.append({"name": "sftp_pin_and_root", "ok": True, "detail": f"{len(res['entries'])} entries"})
                else:
                    self._submit(self._get_conn(host_id, hcfg, "sftp"), timeout=10.0)
                    checks.append({"name": "sftp_pin_and_root", "ok": True, "detail": "connected"})
            except err_types as exc:
                checks.append({"name": "sftp_pin_and_root", "ok": False, "detail": self._format_self_test_error(exc)})

        if hcfg.key_profiles.worker is not None:
            try:
                self._submit(self._get_conn(host_id, hcfg, "worker"), timeout=10.0)
                checks.append({"name": "worker_ssh_pin", "ok": True, "detail": "fingerprint_verified"})
            except err_types as exc:
                checks.append({"name": "worker_ssh_pin", "ok": False, "detail": self._format_self_test_error(exc)})

            for sid, svc in hcfg.http_services.items():
                if svc.read_only_routes:
                    probe = "/system_stats" if svc.profile == "comfyui" else None
                    if probe:
                        try:
                            res = self._submit(self._http_forward_async(host_id, hcfg, svc, "GET", probe, [], b""), timeout=6.0)
                            checks.append({"name": f"http_{sid}", "ok": res["status"] < 500, "detail": f"HTTP {res['status']}"})
                        except err_types as exc:
                            checks.append({"name": f"http_{sid}", "ok": False, "detail": self._format_self_test_error(exc)})

            if hcfg.task_templates:
                try:
                    ping = self._submit(self._dispatcher_ping_async(host_id, hcfg), timeout=8.0)
                    checks.append({"name": "dispatcher_ping", "ok": bool(ping.get("ok")), "detail": f"templates={len(ping.get('templates', []))}"})
                except err_types as exc:
                    checks.append({"name": "dispatcher_ping", "ok": False, "detail": self._format_self_test_error(exc)})

        return {"host_id": host_id, "ok": all(c["ok"] for c in checks), "checks": checks}

    async def _dispatcher_ping_async(self, host_id: str, hcfg: rpol.RemoteHostConfig) -> dict[str, Any]:
        conn = await self._get_conn(host_id, hcfg, "worker")
        proc = await conn.create_process("gemini-bridge-dispatch", term_type=None, encoding=None)
        try:
            proc.stdin.write(b'{"version":1,"dispatcher_id":"__ping__"}\n')
            await proc.stdin.drain()
            raw = await asyncio.wait_for(proc.stdout.readline(), timeout=5.0)
            err_snippet = ""
            if not raw:
                with suppress(Exception):
                    err_raw = await asyncio.wait_for(proc.stderr.read(256), timeout=1.0)
                    err_text = rpol.redact_remote_output(err_raw.decode("utf-8", errors="replace"), max_chars=160)
                    err_snippet = " ".join(err_text.split())
            proc.stdin.close()
            await asyncio.wait_for(proc.wait(), timeout=5.0)
            if not raw:
                raise BridgeError("dispatcher_empty_response", **({"detail": err_snippet} if err_snippet else {}))
            return json.loads(raw.decode("utf-8"))
        finally:
            with suppress(Exception):
                proc.close()


# ---------- Offline CLI / Wizard Helpers (no running daemon required) ----------

def init_pairing_script(
    state: Path,
    *,
    host_id: str,
    os_family: str,
    allowed_cidrs: list[str],
    preset: str = "comfyui_blender",
    exchange_dir: str | None = None,
    comfy_port: int = 8188,
    worker_user: str = "ai_worker",
    sftp_user: str = "ai_sftp",
    allow_admin_users: list[str] | None = None,
    keep_current_user: bool = True,
) -> dict[str, Any]:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", host_id):
        raise BridgeError("invalid_remote_host_id")
    if os_family not in ("windows", "linux"):
        raise BridgeError("unsupported_os_family")
    gen = generate_host_keys(state, host_id)
    w_pub = gen["keys"]["worker"]["public_key"]
    s_pub = gen["keys"]["sftp"]["public_key"]
    if os_family == "windows":
        ex = exchange_dir or r"D:\AI_Exchange"
        script = setup_scripts.render_windows_setup_ps1(
            host_id=host_id,
            worker_pubkey=w_pub,
            sftp_pubkey=s_pub,
            allowed_cidrs=allowed_cidrs,
            exchange_dir=ex,
            comfy_port=comfy_port,
            preset=preset,
            worker_user=worker_user,
            sftp_user=sftp_user,
            allow_admin_users=allow_admin_users,
            keep_current_user=keep_current_user,
        )
        filename = f"setup-{host_id}.ps1"
    else:
        ex = exchange_dir or "/srv/ai_exchange"
        script = setup_scripts.render_linux_setup_sh(
            host_id=host_id,
            worker_pubkey=w_pub,
            sftp_pubkey=s_pub,
            allowed_cidrs=allowed_cidrs,
            exchange_dir=ex,
            comfy_port=comfy_port,
            preset=preset,
            worker_user=worker_user,
            sftp_user=sftp_user,
            allow_admin_users=allow_admin_users,
            keep_current_user=keep_current_user,
        )
        filename = f"setup-{host_id}.sh"
    return {
        "host_id": host_id,
        "os_family": os_family,
        "filename": filename,
        "script": script,
        "worker_public_key": w_pub,
        "sftp_public_key": s_pub,
    }


def pair_host_from_code(
    state: Path,
    pairing_code: str,
    *,
    allowed_cidrs: list[str],
    display_name: str | None = None,
    host_id_override: str | None = None,
    preset_override: str | None = None,
) -> dict[str, Any]:
    info = setup_scripts.decode_pairing_code(pairing_code)
    host_id = host_id_override or info.get("host_id") or "remote-host"
    os_family = info["os_family"]
    preset = preset_override or info.get("preset") or "comfyui_blender"
    hcfg = build_default_host_config(
        host_id=host_id,
        display_name=display_name or f"{host_id} ({os_family})",
        os_family=os_family,
        addresses=info["addresses"],
        allowed_cidrs=allowed_cidrs,
        port=info.get("port", 22),
        host_key_sha256=info["host_key_sha256"],
        preset=preset,
        exchange_dir=info.get("exchange_dir"),
        comfy_port=int(info.get("comfy_port", 8188)),
        worker_user=info.get("worker_user", "ai_worker"),
        sftp_user=info.get("sftp_user", "ai_sftp"),
    )
    with locked(state, "remote/remote.lock"):
        cfg, _ = rpol.load_hosts_config(state)
        cfg.hosts[host_id] = hcfg
        hashes = rpol.save_hosts_config(state, cfg)
    return {
        "host_id": host_id,
        "os_family": os_family,
        "host_key_sha256": hcfg.host_key_sha256,
        "addresses": hcfg.addresses,
        "allowed_cidrs": hcfg.allowed_cidrs,
        "config_sha256": hashes[host_id][:16],
    }


def remove_host_config(state: Path, host_id: str, *, delete_keys: bool = False) -> dict[str, Any]:
    with locked(state, "remote/remote.lock"):
        cfg, _ = rpol.load_hosts_config(state)
        if host_id not in cfg.hosts:
            raise BridgeError("unknown_remote_host", host_id=host_id)
        cfg.hosts.pop(host_id)
        rpol.save_hosts_config(state, cfg)
        ldoc = rpol.load_locks_doc(state)
        ldoc["locked_hosts"].pop(host_id, None)
        rpol.save_locks_doc(state, ldoc)
    approvals.revoke_remote_leases(state, host_id=host_id)
    deleted_keys = []
    if delete_keys:
        for profile in ("worker", "sftp"):
            priv, pub = _key_paths(state, host_id, profile)
            for p in (priv, pub):
                if os.path.lexists(p):
                    p.unlink()
                    deleted_keys.append(p.name)
    return {"removed": host_id, "deleted_keys": deleted_keys}
