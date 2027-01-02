"""Deterministic sandbox violation tracking, macOS Unified Log monitoring, and capability mapping."""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, asdict
import errno
import os
from pathlib import Path
import re
import select
import subprocess
import threading
import time
from typing import Literal

TAG_PREFIX = "MCP_SB:"
_TAG_RE = re.compile(r"MCP_SB:([0-9a-f]{8,32})")
_CONTINUATION_TAG_RE = re.compile(r"^MCP_SB:([0-9a-f]{8,32})$")
# macOS 27.3 compact format emits two lines per violation:
#   2026-12-31 11:19:58.545 E  kernel[0:42502f] [com.apple.sandbox.reporting:violation] Sandbox: cat(13647) deny(1) file-read-data /private/etc/hosts
#   MCP_SB:smoke123456
_SANDBOX_HEADER_RE = re.compile(
    r"Sandbox:\s+([^\s(]+)\(\d+\)\s+deny(?:\(\d+\))?\s+([^\s]+)(?:\s+(.*))?$"
)

PRESET_DOMAINS: dict[str, tuple[str, ...]] = {
    "pkg_js": ("registry.npmjs.org", "*.npmjs.org", "registry.yarnpkg.com"),
    "pkg_python": ("pypi.org", "files.pythonhosted.org"),
    "pkg_rust_go": ("crates.io", "static.crates.io", "index.crates.io", "proxy.golang.org", "sum.golang.org"),
}

CREDENTIAL_REL_PATHS: tuple[str, ...] = (
    ".ssh",
    ".aws",
    ".config/gcloud",
    ".azure",
    ".gnupg",
    ".kube",
    ".okta",
    ".vault-token",
    ".terraformrc",
    ".terraform.d",
    ".netrc",
    ".pgpass",
    ".npmrc",
    ".pypirc",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    "Library/Keychains",
    "Library/Caches/Google/Chrome",
    "Library/Caches/Firefox",
    "Library/Caches/Microsoft Edge",
    "Library/Caches/BraveSoftware",
    "Library/Caches/company.thebrowser.Browser",
    "Library/Caches/com.tinyspeck.slackmacgap",
    "Library/Caches/com.1password.1password",
    "Library/Application Support/Google/Chrome",
    "Library/Application Support/Firefox",
    "Library/Application Support/Microsoft Edge",
    "Library/Application Support/BraveSoftware",
    "Library/Application Support/Arc",
    "Library/Application Support/company.thebrowser.Browser",
    "Library/Application Support/Slack",
    "Library/Application Support/Claude",
    "Library/Application Support/Code",
    "Library/Application Support/Cursor",
    "Library/Application Support/1Password",
    "Library/Cookies",
    "Library/Safari",
    "Library/Group Containers",
    ".docker/config.json",
    ".git-credentials",
    ".config/gh",
    ".config/git/credentials",
    ".authinfo",
    ".authinfo.gpg",
    ".docker/run",
    ".docker/desktop",
    ".orbstack/run",
    ".colima",
    ".rd",
)

PROTECTED_BIN_REL_PATHS: tuple[str, ...] = (
    ".cargo/bin",
    ".local/bin",
    ".local/share/uv",
    ".local/share/fnm",
    "Library/Application Support/fnm",
    ".local/share/mise",
    ".asdf/shims",
    "Library/pnpm/pnpm",
    "Library/pnpm/global",
    "Library/LaunchAgents",
    "Applications",
    ".zshrc",
    ".zprofile",
    ".zshenv",
    ".bashrc",
    ".bash_profile",
    ".profile",
    ".rustup",
    "go/bin",
    ".bun/bin",
    ".deno/bin",
    ".volta/bin",
    ".pyenv/shims",
    ".rbenv/shims",
    ".nvm",
)

PROTECTED_ABS_ROOTS: tuple[str, ...] = (
    "/System",
    "/Library",
    "/Applications",
    "/usr",
    "/bin",
    "/sbin",
    "/private/etc",
    "/etc",
    "/private/var/run",
    "/private/var/db",
    "/private/var/root",
    "/private/var/at",
    "/private/var/cron",
    "/opt/homebrew/bin",
    "/opt/homebrew/sbin",
    "/usr/local/bin",
    "/private/var/run/docker.sock",
    "/private/var/run/mDNSResponder",
)

LOG_PREDICATE = (
    '(sender == "Sandbox" OR sender == "kernel" OR subsystem BEGINSWITH "com.apple.sandbox") '
    'AND eventMessage CONTAINS "MCP_SB:"'
)

MAX_EXEC_IDS = 500
MAX_PER_EXEC = 100
TTL_SECONDS = 600.0


@dataclass(frozen=True)
class Violation:
    ts: float
    exec_id: str
    source: Literal["seatbelt", "egress_proxy"]
    operation: str
    target: str
    process: str
    raw: str = ""

    def public(self) -> dict:
        return dict(
            source=self.source,
            operation=self.operation,
            target=self.target,
            process=self.process,
        )


def _domain_matches_pattern(host: str, pattern: str) -> bool:
    h = host.strip().lower().rstrip(".")
    p = pattern.strip().lower().rstrip(".")
    if not h or not p or p == "*":
        return False
    if p.startswith("*."):
        suffix = p[2:]
        return bool(suffix) and h.endswith("." + suffix) and len(h) > len(suffix) + 1
    return h == p


def is_protected_write_target(
    target_path: str | Path,
    *,
    home_dirs: tuple[Path, ...] = (),
    bridge_root: Path | None = None,
    bridge_state: Path | None = None,
) -> bool:
    """Return True if path must never be granted L2 fs_write carve-out."""
    try:
        resolved = Path(target_path).expanduser().resolve(strict=False)
    except (OSError, ValueError):
        return True
    if resolved in (Path("/"), Path("/Users"), Path("/private/var"), Path("/var")):
        return True
    for fixed in PROTECTED_ABS_ROOTS:
        root = Path(fixed).resolve(strict=False)
        if resolved == root or resolved.is_relative_to(root) or root.is_relative_to(resolved):
            return True
    for anchor in (bridge_state, bridge_root):
        if anchor is not None:
            a = Path(anchor).resolve(strict=False)
            if resolved == a or resolved.is_relative_to(a) or a.is_relative_to(resolved):
                return True
    parts_cf = [p.casefold() for p in resolved.parts]
    if ".git" in parts_cf or any(p.startswith("gemini-bridge-local-") for p in parts_cf):
        return True
    for home in home_dirs:
        h = Path(home).resolve(strict=False)
        if resolved == h or h.is_relative_to(resolved):
            return True
        for rel in (*CREDENTIAL_REL_PATHS, *PROTECTED_BIN_REL_PATHS):
            p = (h / rel).resolve(strict=False)
            if resolved == p or resolved.is_relative_to(p) or p.is_relative_to(resolved):
                return True
    return False


def detect_silent_auth_denials(violations: list[Violation]) -> list[str]:
    """Identify Keychain/SSH-agent denials that tools often mask as exit code 0."""
    hits: list[str] = []
    for v in violations:
        blob = f"{v.operation} {v.target}".casefold()
        if any(tok in blob for tok in (
            "com.apple.securityserver",
            "com.apple.securityd",
            "com.apple.security.agent",
            "library/keychains",
            "ssh-agent",
            "/agent.",
        )):
            label = f"{v.operation} {v.target}".strip()
            if label not in hits:
                hits.append(label)
    return hits


_BENIGN_VIOLATIONS: tuple[tuple[str, str], ...] = (
    ("file-write-data", "/dev/dtracehelper"),
    ("ipc-posix-shm-read-data", "apple.shm.notification_center"),
    ("system-info", "vfs.disk-space"),
    ("system-info", "net.link.addr"),
    ("mach-lookup", "com.apple.diagnosticd"),
    ("mach-lookup", "com.apple.logd"),
    ("mach-lookup", "com.apple.system.opendirectoryd.libinfo"),
)


def is_benign_violation(v: Violation) -> bool:
    if v.source != "seatbelt":
        return False
    pair = (v.operation.casefold(), v.target.casefold())
    return pair in _BENIGN_VIOLATIONS


def suggest_elevation(
    violations: list[Violation],
    *,
    workspace_root: Path | None = None,
    home_dirs: tuple[Path, ...] = (),
    bridge_root: Path | None = None,
    bridge_state: Path | None = None,
    allow_ro_only: bool = False,
) -> dict | None:
    """Deterministically map violations to the minimal capability suggestion."""
    if not violations or allow_ro_only:
        return None
    # Prioritize deterministic egress_proxy network denials before ancillary Seatbelt noise.
    ordered = sorted(
        (v for v in violations if not is_benign_violation(v)),
        key=lambda v: 0 if v.source == "egress_proxy" else 1,
    )
    if not ordered:
        return None
    hard_protected = False
    for v in ordered:
        op = v.operation.casefold()
        tgt = v.target.strip()
        tgt_cf = tgt.casefold()
        # 1. Explicit L3 indicators: Keychain / docker / orbstack / colima / SSH agent.
        if any(tok in tgt_cf for tok in (
            "com.apple.securityserver",
            "com.apple.securityd",
            "com.apple.security.agent",
            "docker.sock",
            ".docker/run",
            ".docker/desktop",
            ".orbstack/run",
            ".colima",
            "ssh_auth_sock",
            "/agent.",
        )):
            return dict(
                level="L3",
                scope_type="unsandboxed",
                target="host_unsandboxed",
                high_risk=True,
                reason=f"Blocked privileged host IPC/socket: {tgt[:120]}",
            )
        # 2. Network denials from egress proxy or Seatbelt.
        if v.source == "egress_proxy" or op.startswith("network-"):
            if tgt.startswith("/"):
                continue
            host = tgt
            if host.startswith("[") and "]" in host:
                host = host[1:host.index("]")]
            elif host.count(":") == 1:
                host = host.rsplit(":", 1)[0]
            host = host.strip().lower().rstrip(".")
            if host and not host.startswith(("127.0.0.1", "localhost", "::1")):
                from .local_egress_proxy import validate_domain_pattern
                try:
                    host = validate_domain_pattern(host)
                except ValueError:
                    continue
                for preset, patterns in PRESET_DOMAINS.items():
                    if any(_domain_matches_pattern(host, pat) for pat in patterns):
                        return dict(
                            level="L2",
                            scope_type="preset",
                            target=preset,
                            high_risk=False,
                            reason=f"Domain {host} belongs to preset {preset}",
                        )
                return dict(
                    level="L2",
                    scope_type="net_domain",
                    target=host,
                    high_risk=False,
                    reason=f"Blocked outbound network request to {host}",
                )
            continue
        # 3. GPU / Metal preset.
        if (
            "agxdeviceuserclient" in tgt_cf
            or "iosurfacerootuserclient" in tgt_cf
            or "com.apple.mtlcompilerservice" in tgt_cf
        ):
            return dict(
                level="L2",
                scope_type="preset",
                target="metal_gpu",
                high_risk=False,
                reason=f"Blocked Metal/GPU access: {tgt[:120]}",
            )
        # 4. Chromium / Playwright preset.
        if (
            "org.chromium." in tgt_cf
            or "com.apple.carenderserver" in tgt_cf
            or "ms-playwright" in tgt_cf
            or "/puppeteer" in tgt_cf
        ):
            return dict(
                level="L2",
                scope_type="preset",
                target="chromium",
                high_risk=False,
                reason=f"Blocked Chromium/Playwright access: {tgt[:120]}",
            )
        # 5. Xcode / SwiftPM preset.
        if (
            "deriveddata" in tgt_cf
            or "org.swift.swiftpm" in tgt_cf
            or "sandbox_apply" in tgt_cf
            or "xcrun_db" in tgt_cf
        ):
            return dict(
                level="L2",
                scope_type="preset",
                target="xcode_swift",
                high_risk=False,
                reason=f"Blocked Xcode/SwiftPM access: {tgt[:120]}",
            )
        # 6. Unreal Engine preset.
        if "application support/epic/unreal" in tgt_cf:
            return dict(
                level="L2",
                scope_type="preset",
                target="unreal",
                high_risk=False,
                reason=f"Blocked Unreal cache access: {tgt[:120]}",
            )
        # 7. External file-write* -> suggest parent directory ONLY if not protected.
        if op.startswith("file-write") and tgt.startswith("/"):
            candidate = Path(tgt)
            parent = candidate if candidate.is_dir() else candidate.parent
            if is_protected_write_target(
                candidate,
                home_dirs=home_dirs,
                bridge_root=bridge_root,
                bridge_state=bridge_state,
            ) or is_protected_write_target(
                parent,
                home_dirs=home_dirs,
                bridge_root=bridge_root,
                bridge_state=bridge_state,
            ):
                hard_protected = True
                continue
            if workspace_root is not None:
                ws_root = Path(workspace_root).resolve(strict=False)
                if parent.resolve(strict=False).is_relative_to(ws_root):
                    hard_protected = True
                    continue
            return dict(
                level="L2",
                scope_type="fs_write",
                target=str(parent),
                high_risk=False,
                reason=f"Blocked write outside workspace: {tgt[:120]}",
            )
        if op.startswith("file-read") and tgt.startswith("/"):
            if is_protected_write_target(
                tgt,
                home_dirs=home_dirs,
                bridge_root=bridge_root,
                bridge_state=bridge_state,
            ):
                hard_protected = True
    if hard_protected:
        return dict(
            level="NONE",
            scope_type="protected",
            target="",
            high_risk=True,
            hard_protected=True,
            reason="Blocked access to protected credentials, bridge state, or repository metadata.",
        )
    return None


class ViolationStore:
    """Thread-safe sliding-window store keyed by per-command exec_id."""

    def __init__(self, *, ttl_seconds: float = TTL_SECONDS, max_exec_ids: int = MAX_EXEC_IDS):
        self._ttl = ttl_seconds
        self._max_exec_ids = max_exec_ids
        self._lock = threading.Lock()
        self._by_exec: dict[str, tuple[float, deque[Violation]]] = {}
        self.monitor: LogStreamMonitor | None = None

    def _prune_locked(self, now: float) -> None:
        cutoff = now - self._ttl
        expired = [k for k, (ts, _) in self._by_exec.items() if ts < cutoff]
        for key in expired:
            self._by_exec.pop(key, None)
        while len(self._by_exec) > self._max_exec_ids:
            oldest = min(self._by_exec.items(), key=lambda kv: kv[1][0])[0]
            self._by_exec.pop(oldest, None)

    def record(self, violation: Violation) -> None:
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            entry = self._by_exec.get(violation.exec_id)
            if entry is None:
                bucket: deque[Violation] = deque(maxlen=MAX_PER_EXEC)
                self._by_exec[violation.exec_id] = (now, bucket)
            else:
                _, bucket = entry
                self._by_exec[violation.exec_id] = (now, bucket)
            bucket.append(violation)

    def get(self, exec_id: str) -> list[Violation]:
        with self._lock:
            entry = self._by_exec.get(exec_id)
            return list(entry[1]) if entry is not None else []

    def wait_and_get(self, exec_id: str, *, drain_ms: int = 150) -> list[Violation]:
        """Allow Unified Log async flush to land before final attribution (filtering benign OS noise)."""
        def _significant(items: list[Violation]) -> list[Violation]:
            return [v for v in items if not is_benign_violation(v)]

        if drain_ms <= 0:
            return _significant(self.get(exec_id))
        monitor_active = self.monitor is not None and self.monitor.healthy
        existing = _significant(self.get(exec_id))
        if not monitor_active:
            return existing
        deadline = time.monotonic() + (drain_ms / 1000.0)
        while time.monotonic() < deadline:
            current = _significant(self.get(exec_id))
            if len(current) > len(existing):
                # Give sibling lines from the same flush a tiny window to land.
                time.sleep(min(0.04, max(0.0, deadline - time.monotonic())))
                return _significant(self.get(exec_id))
            if existing and time.monotonic() + 0.04 >= deadline:
                return current
            time.sleep(0.02)
        return _significant(self.get(exec_id))


class LogStreamParser:
    """Line-by-line parser supporting macOS 27.3 two-line compact Sandbox logs."""

    def __init__(self, store: ViolationStore):
        self.store = store
        self._remainder = b""
        self._pending_header: tuple[str, str, str, str] | None = None  # (proc, op, target, raw)

    def feed(self, chunk: bytes) -> int:
        if not chunk:
            return 0
        data = self._remainder + chunk
        lines = data.split(b"\n")
        self._remainder = lines.pop()
        if len(self._remainder) > 16384:
            self._remainder = self._remainder[-16384:]
        emitted = 0
        for raw_line in lines:
            text = raw_line.decode("utf-8", errors="replace").strip()
            if not text:
                continue
            header_match = _SANDBOX_HEADER_RE.search(text)
            if header_match:
                proc = header_match.group(1)
                op = header_match.group(2)
                target = (header_match.group(3) or "").strip()
                self._pending_header = (proc, op, target, text[:512])
                continue
            tag_match = _CONTINUATION_TAG_RE.fullmatch(text)
            if tag_match:
                if self._pending_header is not None:
                    proc, op, target, raw = self._pending_header
                    self._pending_header = None
                else:
                    proc, op, target, raw = "unknown", "sandbox-deny", "", text[:512]
                self.store.record(Violation(
                    ts=time.time(),
                    exec_id=tag_match.group(1),
                    source="seatbelt",
                    operation=op,
                    target=target,
                    process=proc,
                    raw=raw,
                ))
                emitted += 1
        return emitted


class LogStreamMonitor:
    """Single persistent /usr/bin/log stream reader attached to the Aqua Daemon."""

    def __init__(self, store: ViolationStore, stop_event: threading.Event):
        self.store = store
        self.store.monitor = self
        self._stop = stop_event
        self._proc: subprocess.Popen | None = None
        self._thread: threading.Thread | None = None
        self._healthy = False
        self._lock = threading.Lock()
        self.ready = threading.Event()

    @property
    def healthy(self) -> bool:
        with self._lock:
            return self._healthy and self._proc is not None and self._proc.poll() is None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._run, name="seatbelt-log-monitor", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        with self._lock:
            proc = self._proc
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            if self._thread.is_alive() and proc is not None and proc.poll() is None:
                try:
                    proc.kill()
                    proc.wait(timeout=1.0)
                except (OSError, subprocess.TimeoutExpired):
                    pass

    def _run(self) -> None:
        backoff = 0.5
        log_bin = "/usr/bin/log"
        if not os.path.exists(log_bin):
            return
        while not self._stop.is_set():
            parser = LogStreamParser(self.store)
            proc = None
            try:
                proc = subprocess.Popen(
                    [log_bin, "stream", "--style", "compact", "--predicate", LOG_PREDICATE],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    stdin=subprocess.DEVNULL,
                    close_fds=True,
                )
                fd = proc.stdout.fileno()
                os.set_blocking(fd, False)
                with self._lock:
                    self._proc = proc
                    self._healthy = True
                backoff = 0.5
                self.ready.set()
                while not self._stop.is_set() and proc.poll() is None:
                    try:
                        readable, _, _ = select.select([fd], [], [], 0.25)
                    except (OSError, ValueError):
                        break
                    if not readable:
                        continue
                    try:
                        chunk = os.read(fd, 65536)
                    except BlockingIOError:
                        continue
                    except OSError as exc:
                        if exc.errno == errno.EINTR:
                            continue
                        break
                    if not chunk:
                        break
                    parser.feed(chunk)
            except OSError:
                pass
            finally:
                with self._lock:
                    self._healthy = False
                    if self._proc is proc:
                        self._proc = None
                if proc is not None:
                    try:
                        if proc.poll() is None:
                            proc.terminate()
                            proc.wait(timeout=1.5)
                    except (OSError, subprocess.TimeoutExpired):
                        try:
                            proc.kill()
                            proc.wait(timeout=1.5)
                        except (OSError, subprocess.TimeoutExpired):
                            pass
                    if proc.stdout is not None:
                        try:
                            proc.stdout.close()
                        except OSError:
                            pass
            if not self._stop.is_set():
                self._stop.wait(backoff)
                backoff = min(10.0, backoff * 2.0)
