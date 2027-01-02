"""Pluggable command isolation backends and 6-section dynamic macOS Seatbelt builder."""
from __future__ import annotations

from abc import ABC, abstractmethod
import ctypes
from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Callable

from .local_violations import CREDENTIAL_REL_PATHS, TAG_PREFIX, is_protected_write_target

_CS_DARWIN_USER_TEMP_DIR = 65537
_CS_DARWIN_USER_CACHE_DIR = 65538

_L1_CACHE_REL_DIRS: tuple[str, ...] = (
    ".npm/_cacache",
    ".npm/_logs",
    ".cache/npm",
    "Library/Caches/npm",
    "Library/pnpm/store",
    ".pnpm-store",
    "Library/Caches/pnpm",
    ".cache/yarn",
    "Library/Caches/Yarn",
    ".cache/node-gyp",
    ".cache/pip",
    "Library/Caches/pip",
    ".cache/uv",
    "Library/Caches/uv",
    ".cache/pre-commit",
    ".cargo/registry",
    ".cargo/git",
    "Library/Caches/cargo",
    "Library/Caches/go-build",
    ".cache/go-build",
    "go/pkg/mod/cache",
    ".cache/golangci-lint",
)

_L1_CACHE_REL_LITERALS: tuple[str, ...] = (
    ".cargo/.package-cache",
    ".cargo/.package-cache-mutate",
    ".cargo/.global-cache",
)

_L2_PRESET_CACHE_REL_DIRS: dict[str, tuple[str, ...]] = {
    "xcode_swift": (
        "Library/Developer/Xcode/DerivedData",
        "Library/Caches/org.swift.swiftpm",
        "Library/org.swift.swiftpm",
    ),
    "chromium": (
        "Library/Caches/ms-playwright",
        ".cache/puppeteer",
    ),
    "unreal": (
        "Library/Application Support/Epic/UnrealBuildTool",
        "Library/Application Support/Epic/UnrealEngine",
    ),
}

_PROTECTED_GIT_SUBPATHS: tuple[str, ...] = (
    ".git/hooks",
    ".git/config",
    ".git/config.worktree",
    ".gitmodules",
    ".vscode",
    ".cursor",
    ".claude",
    ".mcp.json",
)

_PROTECTED_UNLINK_SUBPATHS: tuple[str, ...] = (
    ".git",
    ".git/hooks",
    ".git/config",
    ".git/config.worktree",
    ".gitmodules",
    ".vscode",
    ".cursor",
    ".claude",
    ".mcp.json",
)

_LIBC = None


def darwin_confstr_dir(code: int) -> Path | None:
    """Resolve macOS per-user temporary or cache dir via libSystem confstr."""
    global _LIBC
    if sys.platform != "darwin":
        return None
    try:
        if _LIBC is None:
            _LIBC = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
        buf = ctypes.create_string_buffer(2048)
        n = _LIBC.confstr(code, buf, len(buf))
        if n <= 0 or n > len(buf):
            return None
        raw = buf.value.decode("utf-8", errors="replace").rstrip("/")
        if not raw:
            return None
        p = Path(raw)
        return p.resolve(strict=False)
    except (OSError, AttributeError, ValueError):
        return None


def _sbpl_regex_literal(text: str) -> str:
    """Escape a literal path for SBPL #\"...\" raw regex (SBPL does not allow backslash-escaped '\"')."""
    out: list[str] = []
    for ch in text:
        if ch == '"':
            out.append("[^/]")
        elif ch in r'.^$*+?{}[]|\()':
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def _sbpl_ci_literal(text: str) -> str:
    """Escape a literal string as a case-insensitive POSIX ERE for SBPL #\"...\"."""
    out: list[str] = []
    for ch in text:
        if "a" <= ch <= "z" or "A" <= ch <= "Z":
            out.append(f"[{ch.lower()}{ch.upper()}]")
        else:
            out.append(_sbpl_regex_literal(ch))
    return "".join(out)


def _real_safe_dir(path: Path, *, home: Path | None = None) -> tuple[Path | None, list[Path]]:
    """Resolve a writable cache directory safely without creating it or following symlinks.

    Returns (target_dir, missing_intermediate_parents).
    """
    try:
        if home is not None:
            home_r = home.resolve(strict=False)
            if path.is_relative_to(home):
                cur = home
                for part in path.relative_to(home).parts:
                    cur = cur / part
                    if cur.is_symlink():
                        return None, []
            elif path.is_relative_to(home_r):
                cur = home_r
                for part in path.relative_to(home_r).parts:
                    cur = cur / part
                    if cur.is_symlink():
                        return None, []
        if path.is_symlink():
            return None, []
        if path.exists():
            resolved = path.resolve(strict=True)
            if not resolved.is_dir():
                return None, []
            return resolved, []
        # Find deepest existing non-symlink ancestor without mutating $HOME.
        anc = path.parent
        missing_rev: list[Path] = []
        while anc != anc.parent and not anc.exists():
            if anc.is_symlink():
                return None, []
            missing_rev.append(anc)
            anc = anc.parent
        if anc.is_symlink() or not anc.is_dir():
            return None, []
        anc_r = anc.resolve(strict=True)
        rel = path.relative_to(anc)
        target = anc_r / rel
        missing_parents: list[Path] = []
        cur = anc_r
        for part in rel.parts[:-1]:
            cur = cur / part
            missing_parents.append(cur)
        return target, missing_parents
    except (OSError, ValueError):
        return None, []


def discover_git_protected_paths(workspace_root: Path) -> tuple[list[Path], list[Path]]:
    """Discover exact .git metadata files/dirs inside workspace (and linked worktrees/modules)."""
    write_paths: list[Path] = []
    unlink_paths: list[Path] = []
    ws = workspace_root.resolve(strict=False)
    for rel in _PROTECTED_GIT_SUBPATHS:
        write_paths.append(ws / rel)
    for rel in _PROTECTED_UNLINK_SUBPATHS:
        unlink_paths.append(ws / rel)
    dot_git = ws / ".git"
    try:
        if dot_git.is_dir() and not dot_git.is_symlink():
            wt_dir = dot_git / "worktrees"
            if wt_dir.is_dir() and not wt_dir.is_symlink():
                for child in wt_dir.iterdir():
                    cfg = child / "config.worktree"
                    write_paths.append(cfg)
                    unlink_paths.append(cfg)
            mod_dir = dot_git / "modules"
            if mod_dir.is_dir() and not mod_dir.is_symlink():
                for root_s, _, _ in os.walk(mod_dir, followlinks=False):
                    rp = Path(root_s)
                    if (rp / "HEAD").is_file():
                        write_paths.append(rp / "config")
                        write_paths.append(rp / "hooks")
                        unlink_paths.append(rp / "config")
                        unlink_paths.append(rp / "hooks")
        elif dot_git.is_file() and not dot_git.is_symlink() and dot_git.stat().st_size <= 4096:
            m = re.fullmatch(r"gitdir: ([^\r\n\x00]+)\r?\n?", dot_git.read_text(errors="replace"))
            if m:
                gd = (ws / m.group(1)).resolve(strict=False)
                for name in ("config", "config.worktree", "hooks"):
                    write_paths.append(gd / name)
                    unlink_paths.append(gd / name)
                commondir_file = gd / "commondir"
                if (commondir_file.is_file() and not commondir_file.is_symlink()
                        and commondir_file.stat().st_size <= 4096):
                    common_rel = commondir_file.read_text(errors="replace").strip()
                    if common_rel and "\0" not in common_rel:
                        common_dir = (gd / common_rel).resolve(strict=False)
                        for name in ("config", "hooks"):
                            write_paths.append(common_dir / name)
                            unlink_paths.append(common_dir / name)
    except OSError:
        pass
    dedup_w = list(dict.fromkeys(p.resolve(strict=False) for p in write_paths))
    dedup_u = list(dict.fromkeys(p.resolve(strict=False) for p in unlink_paths))
    return dedup_w, dedup_u


@dataclass
class PolicySpec:
    exec_id: str
    level: str  # "L0" | "L1" | "L2" | "L3"
    workspace: str
    workspace_root: Path
    cwd: Path
    effective_home: Path
    real_home: Path
    bridge_root: Path
    bridge_state: Path
    private_tmpdir: Path
    darwin_temp_dir: Path | None = None
    darwin_cache_dir: Path | None = None
    writable_dirs: list[Path] = field(default_factory=list)
    writable_literals: list[Path] = field(default_factory=list)
    creatable_parent_dirs: list[Path] = field(default_factory=list)
    exec_cache_dirs: list[Path] = field(default_factory=list)
    no_exec_dirs: list[Path] = field(default_factory=list)
    pty_slave: Path | None = None
    allow_localhost: bool = True
    proxy_http_port: int | None = None
    proxy_socks_port: int | None = None
    allow_tls_mach: bool = False
    presets: tuple[str, ...] = ()
    git_protected_write: list[Path] = field(default_factory=list)
    git_protected_unlink: list[Path] = field(default_factory=list)


@dataclass
class PreparedLaunch:
    argv: list[str]
    env: dict[str, str]
    level: str
    backend: str
    sbpl_summary: str
    cleanup: Callable[[], None]


class ExecutionBackend(ABC):
    name: str

    @abstractmethod
    def self_check(self) -> dict:
        ...

    @abstractmethod
    def prepare(self, spec: PolicySpec, argv: list[str], env: dict[str, str]) -> PreparedLaunch:
        ...


class SeatbeltProfileBuilder:
    """Build 6-section dynamic macOS Seatbelt SBPL using strictly parameterized paths."""

    def build(self, spec: PolicySpec) -> tuple[str, list[str]]:
        params: dict[str, str] = {}
        param_index = 0

        def bind(key: str, path: Path) -> str:
            params[key] = str(path.resolve(strict=False))
            return f'(param "{key}")'

        def bind_auto(prefix: str, path: Path) -> str:
            nonlocal param_index
            key = f"{prefix}_{param_index}"
            param_index += 1
            return bind(key, path)

        msg = f'(with message "{TAG_PREFIX}{spec.exec_id}")'
        ws_param = bind("WORKSPACE_DIR", spec.workspace_root)
        tmp_param = bind("PRIVATE_TMPDIR", spec.private_tmpdir)
        home_param = bind("HOME_DIR", spec.effective_home)
        state_param = bind("BRIDGE_STATE_DIR", spec.bridge_state)
        root_param = bind("BRIDGE_ROOT_DIR", spec.bridge_root)

        homes = [spec.effective_home.resolve(strict=False)]
        real_home_resolved = spec.real_home.resolve(strict=False)
        home_params = [home_param]
        if real_home_resolved != homes[0]:
            homes.append(real_home_resolved)
            home_params.append(bind("REAL_HOME_DIR", real_home_resolved))

        lines: list[str] = [
            "(version 1)",
            f"(deny default {msg})",
            "",
            ";; === Section 2: Base Process, Signal, IPC, Mach & System Info ===",
            "(allow process-exec)",
            "(allow process-fork)",
            "(allow signal (target same-sandbox))",
            "(allow process-info* (target same-sandbox))",
            "(allow mach-host*)",
            "(allow ipc-posix-sem)",
            "(allow ipc-sysv-sem)",
            '(allow ipc-posix-shm-read-data ipc-posix-shm-write-create ipc-posix-shm-write-unlink (ipc-posix-name-regex #"^/__KMP_REGISTERED_LIB"))',
            '(allow ipc-posix-shm-read-data (ipc-posix-name "apple.shm.notification_center"))',
            "(allow sysctl-read)",
            '(allow system-info (info-type "vfs.disk-space"))',
            '(allow file-ioctl (literal "/dev/tty") (literal "/dev/dtracehelper"))',
            "(allow file-read-metadata)",
            '(allow iokit-open (iokit-user-client-class "RootDomainUserClient"))',
            "(allow mach-lookup",
            '  (global-name "com.apple.bsd.dirhelper")',
            '  (global-name "com.apple.system.opendirectoryd.membership")',
            '  (global-name "com.apple.system.opendirectoryd.libinfo")',
            '  (global-name "com.apple.FSEvents")',
            '  (global-name "com.apple.sysmond")',
            '  (global-name "com.apple.sysmond.system")',
            '  (global-name "com.apple.system.logger")',
            '  (global-name "com.apple.system.notification_center")',
            '  (global-name "com.apple.logd")',
            '  (global-name "com.apple.diagnosticd")',
        ]
        if spec.allow_tls_mach:
            lines.extend([
                '  (global-name "com.apple.trustd.agent")',
                '  (global-name "com.apple.ocspd")',
                '  (global-name "com.apple.SystemConfiguration.configd")',
                '  (global-name "com.apple.SystemConfiguration.DNSConfiguration")',
            ])
        if "metal_gpu" in spec.presets:
            lines.append('  (global-name "com.apple.MTLCompilerService")')
        if "chromium" in spec.presets:
            lines.append('  (global-name "com.apple.CARenderServer")')
        lines.append(")")

        if "metal_gpu" in spec.presets:
            lines.extend([
                '(allow iokit-open (iokit-user-client-class "AGXDeviceUserClient") (iokit-user-client-class "IOSurfaceRootUserClient"))',
            ])
        if "chromium" in spec.presets:
            lines.append('(allow mach-register (global-name-regex #"^org\\.chromium\\."))')

        pty_param = bind("PTY_SLAVE", spec.pty_slave) if spec.pty_slave is not None else None
        if pty_param is not None:
            lines.append(f'(allow file-ioctl (literal {pty_param}) (literal "/dev/ptmx"))')
        lines.extend([
            "",
            ";; === Section 3: File Read Baseline (credentials blocked in Section 6) ===",
            "(allow file-read*)",
            "",
            ";; === Section 4: File Write Allowlist ===",
            "(allow file-write*",
            '  (literal "/dev/null")',
            '  (literal "/dev/zero")',
            '  (literal "/dev/tty")',
            '  (literal "/dev/dtracehelper")',
            f"  (subpath {tmp_param})",
        ])
        if pty_param is not None:
            lines.append(f"  (literal {pty_param})")
            lines.append('  (literal "/dev/ptmx")')
        if spec.level in ("L1", "L2"):
            lines.append(f"  (subpath {ws_param})")
            if spec.darwin_cache_dir is not None:
                lines.append(f"  (subpath {bind('DARWIN_USER_CACHE_DIR', spec.darwin_cache_dir)})")
            for wdir in spec.writable_dirs:
                lines.append(f"  (subpath {bind_auto('EXTRA_W', wdir)})")
            for wlit in spec.writable_literals:
                lines.append(f"  (literal {bind_auto('EXTRA_LIT', wlit)})")
        lines.append(")")
        if spec.level in ("L1", "L2") and spec.creatable_parent_dirs:
            lines.append("(allow file-write-create")
            for mpd in spec.creatable_parent_dirs:
                lines.append(f"  (literal {bind_auto('MK_PARENT', mpd)})")
            lines.append(")")

        lines.extend(["", ";; === Section 5: Network Policy ==="])
        if spec.level in ("L1", "L2"):
            if spec.allow_localhost:
                lines.extend([
                    '(allow network-bind (local ip "localhost:*"))',
                    '(allow network-inbound (local ip "localhost:*"))',
                    '(allow network-outbound (remote ip "localhost:*"))',
                ])
            else:
                if spec.proxy_http_port is not None:
                    lines.append(f'(allow network-outbound (remote ip "localhost:{spec.proxy_http_port}"))')
                if spec.proxy_socks_port is not None:
                    lines.append(f'(allow network-outbound (remote ip "localhost:{spec.proxy_socks_port}"))')
            lines.extend([
                f"(allow network-outbound (remote unix-socket (subpath {tmp_param})))",
                f"(allow network-outbound (remote unix-socket (subpath {ws_param})))",
                f"(allow network-bind (local unix-socket (subpath {tmp_param})))",
                f"(allow network-bind (local unix-socket (subpath {ws_param})))",
                f"(allow network-inbound (local unix-socket (subpath {tmp_param})))",
                f"(allow network-inbound (local unix-socket (subpath {ws_param})))",
            ])

        lines.extend([
            "",
            ";; === Section 6: Mandatory Final Deny Rules (last-match-wins) ===",
            ";; 6.1 Beltdown fence: protect .git & editor executable metadata (exact + nested case-insensitive)",
        ])
        ws_re = _sbpl_regex_literal(str(spec.workspace_root.resolve(strict=False)).rstrip("/"))
        ci_git = _sbpl_ci_literal(".git")
        ci_hooks = _sbpl_ci_literal("hooks")
        ci_config = _sbpl_ci_literal("config")
        ci_config_wt = _sbpl_ci_literal("config.worktree")
        ci_worktrees = _sbpl_ci_literal("worktrees")
        ci_modules = _sbpl_ci_literal("modules")
        ci_gitmodules = _sbpl_ci_literal(".gitmodules")
        ci_vscode = _sbpl_ci_literal(".vscode")
        ci_cursor = _sbpl_ci_literal(".cursor")
        ci_claude = _sbpl_ci_literal(".claude")
        ci_mcp_json = _sbpl_ci_literal(".mcp.json")
        nested_write_regexes = (
            f"^{ws_re}/(.*/)?{ci_git}/({ci_hooks}|{ci_config}|{ci_config_wt})(/.*)?$",
            f"^{ws_re}/(.*/)?{ci_git}/{ci_worktrees}/[^/]+/{ci_config_wt}$",
            f"^{ws_re}/(.*/)?{ci_git}/{ci_modules}/(.*/)?({ci_hooks}|{ci_config})(/.*)?$",
            f"^{ws_re}/(.*/)?{ci_gitmodules}$",
            f"^{ws_re}/(.*/)?{ci_vscode}(/.*)?$",
            f"^{ws_re}/(.*/)?{ci_cursor}(/.*)?$",
            f"^{ws_re}/(.*/)?{ci_claude}(/.*)?$",
            f"^{ws_re}/(.*/)?{ci_mcp_json}$",
        )
        nested_unlink_regexes = (
            f"^{ws_re}/(.*/)?{ci_git}$",
            f"^{ws_re}/(.*/)?{ci_git}/({ci_hooks}|{ci_config}|{ci_config_wt})$",
            f"^{ws_re}/(.*/)?{ci_gitmodules}$",
            f"^{ws_re}/(.*/)?{ci_vscode}$",
            f"^{ws_re}/(.*/)?{ci_cursor}$",
            f"^{ws_re}/(.*/)?{ci_claude}$",
            f"^{ws_re}/(.*/)?{ci_mcp_json}$",
        )
        lines.append(f"(deny file-write* {msg}")
        for gp in spec.git_protected_write:
            lines.append(f"  (subpath {bind_auto('GIT_PROT', gp)})")
        for rx in nested_write_regexes:
            lines.append(f'  (regex #"{rx}")')
        lines.append(")")
        lines.append(f"(deny file-write-unlink {msg}")
        for up in spec.git_protected_unlink:
            lines.append(f"  (literal {bind_auto('UNLINK_PROT', up)})")
        for rx in nested_unlink_regexes:
            lines.append(f'  (regex #"{rx}")')
        lines.append(")")

        # 6.2 Write-XOR-Execute on writable cache dirs.
        if spec.no_exec_dirs:
            lines.append(";; 6.2 Write-XOR-Execute on cache directories")
            lines.append(f"(deny process-exec {msg}")
            for nd in spec.no_exec_dirs:
                lines.append(f"  (subpath {bind_auto('NOEXEC', nd)})")
            lines.append(")")
        if spec.exec_cache_dirs:
            lines.append("(allow process-exec")
            for ed in spec.exec_cache_dirs:
                lines.append(f"  (subpath {bind_auto('EXEC_CACHE', ed)})")
            lines.append(")")

        # 6.3 Credential Fence across effective home AND real home (+ sibling bridge installs).
        lines.append(";; 6.3 Credential Fence & Bridge State Isolation")
        lines.append(f"(deny file-read* file-write* {msg}")
        lines.append(f"  (subpath {state_param})")
        for h_path in homes:
            esc_share = _sbpl_regex_literal(str((h_path / ".local/share").resolve(strict=False)))
            ci_prefix = _sbpl_ci_literal("gemini-bridge-local-")
            lines.append(f'  (regex #"^{esc_share}/{ci_prefix}[^/]+/state(/.*)?$")')
        for hp in home_params:
            for rel in CREDENTIAL_REL_PATHS:
                lines.append(f'  (subpath (string-append {hp} "/{rel}"))')
        lines.append(")")
        lines.append(f"(deny file-write* {msg}")
        lines.append(f"  (subpath {root_param})")
        for h_path in homes:
            esc_share = _sbpl_regex_literal(str((h_path / ".local/share").resolve(strict=False)))
            ci_prefix = _sbpl_ci_literal("gemini-bridge-local-")
            lines.append(f'  (regex #"^{esc_share}/{ci_prefix}[^/]+(/.*)?$")')
        lines.append(")")

        # Narrow read-only exception for SSH public keys & known_hosts (must follow deny).
        lines.append("(allow file-read*")
        for h_path, hp in zip(homes, home_params):
            lines.append(f'  (literal (string-append {hp} "/.ssh/known_hosts"))')
            lines.append(f'  (literal (string-append {hp} "/.ssh/allowed_signers"))')
            esc_ssh = _sbpl_regex_literal(str(h_path / ".ssh"))
            lines.append(f'  (regex #"^{esc_ssh}/[^/]+\\.pub$")')
        lines.append(")")

        # 6.4 Privileged Unix sockets & mDNSResponder (blocks Docker/OrbStack/Colima/SSH-Agent/DNS leaks).
        lines.extend([
            ";; 6.4 Privileged Unix Sockets & DNS Leak Fence",
            f"(deny file-read* file-write* network-outbound {msg}",
            '  (literal "/private/var/run/docker.sock")',
            '  (literal "/private/var/run/mDNSResponder")',
            '  (regex #"^/private/tmp/com\\.apple\\.launchd\\.[^/]+/Listeners$")',
            '  (regex #"^/private/tmp/ssh-[^/]+/agent\\.[0-9]+$")',
        ])
        for hp in home_params:
            for rel in (".docker/run", ".docker/desktop", ".orbstack/run", ".colima", ".rd"):
                lines.append(f'  (subpath (string-append {hp} "/{rel}"))')
        lines.append(")")
        ci_gb_daemon = _sbpl_ci_literal("gb-daemon-")
        ci_gbl = _sbpl_ci_literal("gbl-")
        lines.extend([
            f"(deny network-outbound {msg}",
            f'  (remote unix-socket (subpath {state_param}))',
            f'  (remote unix-socket (regex #"^/private/tmp/{ci_gb_daemon}[a-fA-F0-9]+/"))',
            f'  (remote unix-socket (regex #"^/private/tmp/{ci_gbl}"))',
            ")",
        ])

        # 6.5 Explicit Keychain Mach deny with tag (so silent Keychain failures are caught).
        lines.extend([
            ";; 6.5 Keychain IPC explicit deny",
            f"(deny mach-lookup {msg}",
            '  (global-name "com.apple.SecurityServer")',
            '  (global-name "com.apple.securityd.xpc")',
            '  (global-name "com.apple.security.agent")',
            ")",
            ";; 6.6 Host TTY isolation (block sniffing/injection on other user terminals)",
            f"(deny file-read* file-write* file-ioctl {msg}",
            '  (regex #"^/dev/ttys[0-9]+$")',
            ")",
        ])
        if pty_param is not None:
            lines.extend([
                "(allow file-read* file-write* file-ioctl",
                f"  (literal {pty_param})",
                ")",
            ])

        d_args: list[str] = []
        for k, v in params.items():
            d_args.extend(["-D", f"{k}={v}"])
        return "\n".join(lines) + "\n", d_args


class SeatbeltBackend(ExecutionBackend):
    name = "seatbelt"

    def __init__(self) -> None:
        self._builder = SeatbeltProfileBuilder()

    def self_check(self) -> dict:
        exe = "/usr/bin/sandbox-exec"
        if not os.path.exists(exe):
            return {"ok": False, "error": "sandbox-exec_missing"}
        profile = (
            '(version 1)(allow default)'
            '(deny file-read* (with message "MCP_SB:selfcheck") (literal "/nonexistent-gb-probe"))'
        )
        try:
            proc = subprocess.run(
                [exe, "-p", profile, "/usr/bin/true"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=5,
            )
            if proc.returncode == 0:
                return {"ok": True, "error": None}
            return {"ok": False, "error": (proc.stderr or f"exit_{proc.returncode}").strip()[:200]}
        except (OSError, subprocess.SubprocessError) as exc:
            return {"ok": False, "error": type(exc).__name__}

    def prepare(self, spec: PolicySpec, argv: list[str], env: dict[str, str]) -> PreparedLaunch:
        private_tmp = spec.private_tmpdir.resolve(strict=False)
        private_tmp.mkdir(mode=0o700, parents=True, exist_ok=True)
        private_tmp = private_tmp.resolve(strict=True)
        spec.private_tmpdir = private_tmp

        if spec.darwin_temp_dir is None:
            spec.darwin_temp_dir = darwin_confstr_dir(_CS_DARWIN_USER_TEMP_DIR)
        if spec.darwin_cache_dir is None:
            spec.darwin_cache_dir = darwin_confstr_dir(_CS_DARWIN_USER_CACHE_DIR)

        if not spec.git_protected_write and not spec.git_protected_unlink:
            spec.git_protected_write, spec.git_protected_unlink = discover_git_protected_paths(spec.workspace_root)

        homes = [spec.effective_home.resolve(strict=False)]
        if spec.real_home.resolve(strict=False) != homes[0]:
            homes.append(spec.real_home.resolve(strict=False))

        no_exec: list[Path] = []
        if spec.darwin_cache_dir is not None:
            dc = spec.darwin_cache_dir.resolve(strict=False)
            if dc not in no_exec:
                no_exec.append(dc)
        for h in homes:
            for rel in (".cache", "Library/Caches"):
                p = (h / rel).resolve(strict=False)
                if p not in no_exec:
                    no_exec.append(p)

        creatable_parents: list[Path] = list(spec.creatable_parent_dirs)
        exec_caches: list[Path] = list(spec.exec_cache_dirs)
        if spec.level in ("L1", "L2"):
            eff_home = spec.effective_home.resolve(strict=False)
            home_tuple = tuple(homes)
            for rel in _L1_CACHE_REL_DIRS:
                cand, missing_parents = _real_safe_dir(eff_home / rel, home=eff_home)
                if cand is not None and not is_protected_write_target(
                    cand,
                    home_dirs=home_tuple,
                    bridge_root=spec.bridge_root,
                    bridge_state=spec.bridge_state,
                ):
                    if cand not in spec.writable_dirs:
                        spec.writable_dirs.append(cand)
                    if cand not in no_exec:
                        no_exec.append(cand)
                    for mp in missing_parents:
                        if not is_protected_write_target(
                            mp,
                            home_dirs=home_tuple,
                            bridge_root=spec.bridge_root,
                            bridge_state=spec.bridge_state,
                        ):
                            creatable_parents.append(mp)
            for rel in _L1_CACHE_REL_LITERALS:
                lit = eff_home / rel
                if lit.parent.is_dir() and not lit.is_symlink():
                    lit_r = lit.resolve(strict=False)
                    if lit_r not in spec.writable_literals:
                        spec.writable_literals.append(lit_r)
            for preset in spec.presets:
                for rel in _L2_PRESET_CACHE_REL_DIRS.get(preset, ()):
                    cand, missing_parents = _real_safe_dir(eff_home / rel, home=eff_home)
                    if cand is not None and not is_protected_write_target(
                        cand,
                        home_dirs=home_tuple,
                        bridge_root=spec.bridge_root,
                        bridge_state=spec.bridge_state,
                    ):
                        if cand not in spec.writable_dirs:
                            spec.writable_dirs.append(cand)
                        if preset == "chromium" and cand not in exec_caches:
                            exec_caches.append(cand)
                        for mp in missing_parents:
                            if not is_protected_write_target(
                                mp,
                                home_dirs=home_tuple,
                                bridge_root=spec.bridge_root,
                                bridge_state=spec.bridge_state,
                            ):
                                creatable_parents.append(mp)

        spec.no_exec_dirs = list(dict.fromkeys(no_exec))
        spec.creatable_parent_dirs = list(dict.fromkeys(p.resolve(strict=False) for p in creatable_parents))
        spec.exec_cache_dirs = list(dict.fromkeys(p.resolve(strict=False) for p in exec_caches))
        spec.writable_dirs = list(dict.fromkeys(p.resolve(strict=False) for p in spec.writable_dirs))
        spec.writable_literals = list(dict.fromkeys(p.resolve(strict=False) for p in spec.writable_literals))

        sbpl, d_args = self._builder.build(spec)
        child_env = dict(env)
        child_env["TMPDIR"] = str(private_tmp)
        child_env.setdefault("GOTELEMETRY", "off")
        # Redirect Apple's xcrun shim DB into private_tmp for all Seatbelt levels
        # so DARWIN_USER_TEMP_DIR does not need to be writable.
        child_env["xcrun_db"] = str(private_tmp / "xcrun_db")
        if "xcode_swift" in spec.presets:
            child_env["SWIFTC_DISABLE_SANDBOX"] = "YES"

        wrapped = ["/usr/bin/sandbox-exec", "-p", sbpl, *d_args, "--", *argv]

        def cleanup() -> None:
            shutil.rmtree(private_tmp, ignore_errors=True)

        summary = (
            f"level={spec.level} presets={','.join(spec.presets) or 'none'} "
            f"localhost={'on' if spec.allow_localhost else 'off'} "
            f"extra_w={len(spec.writable_dirs)}"
        )
        return PreparedLaunch(
            argv=wrapped,
            env=child_env,
            level=spec.level,
            backend=self.name,
            sbpl_summary=summary,
            cleanup=cleanup,
        )


class HostUnsandboxedBackend(ExecutionBackend):
    """L3 break-glass backend. Used ONLY with an approved L3 ticket or active L3 lease."""

    name = "host_unsandboxed"

    def self_check(self) -> dict:
        return {"ok": True, "error": None}

    def prepare(self, spec: PolicySpec, argv: list[str], env: dict[str, str]) -> PreparedLaunch:
        return PreparedLaunch(
            argv=list(argv),
            env=dict(env),
            level="L3",
            backend=self.name,
            sbpl_summary="level=L3 unsandboxed=true",
            cleanup=lambda: None,
        )


def make_private_tmpdir(exec_id: str, bridge_state: Path) -> Path:
    """Create a per-command private TMPDIR path strictly outside BRIDGE_STATE_DIR."""
    base = Path(tempfile.gettempdir()).resolve(strict=False)
    state_r = bridge_state.resolve(strict=False)
    if base == state_r or base.is_relative_to(state_r):
        base = Path("/private/tmp")
    return base / f"gb-run-{exec_id}"
