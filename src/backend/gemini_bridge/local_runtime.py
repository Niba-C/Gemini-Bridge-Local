"""Per-invocation local game/test environment; these are trusted project programs, not a sandbox."""
import json
import logging
import os
import re
import secrets
import select
import shutil
import stat
import struct
import signal
import sys
import subprocess
import tempfile
import threading
from pathlib import Path

from .audit import format_controlled_tool_error, format_safe_error

_LOGGER = logging.getLogger("gemini_bridge.local_runtime")

if os.name != "nt":
    import pwd


MACOS_DEFAULT_PATH_PREFIXES = (
    "/opt/homebrew/bin",
    "~/.local/bin",
    "~/.cargo/bin",
    "/usr/local/go/bin",
    "~/go/bin",
    "/usr/local/bin",
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/sbin",
)

MACOS_ENV_ALLOWLIST = (
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "TERM",
    "COLORTERM",
    "XDG_DATA_HOME",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_STATE_HOME",
    "UV_PYTHON_INSTALL_DIR",
    "UV_CACHE_DIR",
    "UV_TOOL_DIR",
    "UV_TOOL_BIN_DIR",
    "UV_PYTHON_PREFERENCE",
)

BLOCKED_ENV_EXACT = frozenset({
    "HOME",
    "PATH",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONSTARTUP",
    "NODE_OPTIONS",
    "RUBYOPT",
    "PERL5OPT",
    "BASH_ENV",
    "ENV",
    "ZDOTDIR",
    "CDPATH",
    "IFS",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "GIT_SSH_COMMAND",
    "GIT_SSH",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
})

PRIVILEGED_HANDLE_ENV = frozenset({
    "SSH_AUTH_SOCK",
    "DOCKER_HOST",
    "GPG_AGENT_INFO",
})

BLOCKED_ENV_PREFIXES = (
    "DYLD_",
    "LD_",
    "GIT_CONFIG_",
    "AWS_",
    "AZURE_",
    "GCP_",
    "GOOGLE_",
    "OPENAI_",
    "ANTHROPIC_",
    "GEMINI_",
    "HF_",
)

BLOCKED_ENV_SUBSTRINGS = (
    "KEY",
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "COOKIE",
    "CREDENTIAL",
    "AUTH",
)


def macos_real_home() -> Path:
    """Resolve the real macOS user home directory from the account database."""
    if os.name != "nt":
        try:
            home = Path(pwd.getpwuid(os.getuid()).pw_dir).expanduser().resolve()
            if home.is_dir():
                return home
        except KeyError:
            pass
    home = Path.home().expanduser().resolve()
    if not home.is_dir():
        raise FileNotFoundError(f"User home directory is not available: {home}")
    return home


_SEMVER_DIR_RE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")
_ALIAS_NAME_RE = re.compile(r"^[A-Za-z0-9._/*-]+$")
_MAX_VERSION_DIRS = 256
_MAX_ALIAS_BYTES = 128
_MAX_ALIAS_HOPS = 4


def _is_trusted_bin_dir(path: Path) -> bool:
    """Return True iff path resolves to a directory owned by root/current user with no untrusted writable ancestors."""
    try:
        if not path.exists():
            return False
        resolved = path.resolve(strict=True)
        st = resolved.stat()
        uid = os.getuid() if hasattr(os, "getuid") else 0
        if not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, uid) or (st.st_mode & 0o002):
            return False
        # Walk ancestors up to '/' rejecting non-root/non-user ownership or world-writable non-sticky dirs.
        cur = resolved.parent
        for _ in range(32):
            ast_info = cur.stat()
            if ast_info.st_uid not in (0, uid):
                return False
            if (ast_info.st_mode & 0o002) and not (ast_info.st_mode & stat.S_ISVTX):
                return False
            if cur == cur.parent:
                break
            cur = cur.parent
        return True
    except OSError:
        return False


def _parse_semver_dir(name: str) -> tuple[int, int, int] | None:
    m = _SEMVER_DIR_RE.fullmatch(name)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _read_small_alias_file(path: Path) -> str | None:
    try:
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > _MAX_ALIAS_BYTES:
            return None
        uid = os.getuid() if hasattr(os, "getuid") else 0
        if st.st_uid not in (0, uid) or (st.st_mode & 0o002):
            return None
        raw = path.read_text(encoding="ascii").strip()
        if not raw or not _ALIAS_NAME_RE.fullmatch(raw) or ".." in raw or raw.startswith("/"):
            return None
        return raw
    except (OSError, UnicodeDecodeError):
        return None


def _resolve_nvm_bin(home: Path) -> Path | None:
    nvm_dir = home / ".nvm"
    versions_dir = nvm_dir / "versions" / "node"
    if not versions_dir.is_dir():
        return None
    installed: list[tuple[tuple[int, int, int], str, Path]] = []
    try:
        with os.scandir(versions_dir) as it:
            for count, entry in enumerate(it):
                if count >= _MAX_VERSION_DIRS:
                    break
                if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                    continue
                sv = _parse_semver_dir(entry.name)
                if sv is None:
                    continue
                bin_dir = Path(entry.path) / "bin"
                if _is_trusted_bin_dir(bin_dir):
                    installed.append((sv, entry.name, bin_dir.resolve()))
    except OSError:
        return None
    if not installed:
        return None
    installed.sort(key=lambda item: item[0], reverse=True)

    # Resolve ~/.nvm/alias/default with bounded hop count (supports lts/* and numeric prefixes like '24').
    alias_dir = nvm_dir / "alias"
    target = _read_small_alias_file(alias_dir / "default") if alias_dir.is_dir() else None
    seen: set[str] = set()
    hops = 0
    while target and hops < _MAX_ALIAS_HOPS and target not in seen:
        seen.add(target)
        # Try matching installed versions directly (exact or prefix like '24', 'v24', '24.18').
        norm = target if target.startswith("v") else f"v{target}"
        if norm[1:2].isdigit():
            for _, ver_name, bin_dir in installed:
                if ver_name == norm or ver_name.startswith(norm + "."):
                    return bin_dir
        # Otherwise follow alias file inside ~/.nvm/alias/ (e.g. lts/* -> lts/krypton -> v24.x).
        parts = target.split("/")
        if any(p in ("", ".", "..") for p in parts):
            break
        cand = alias_dir.joinpath(*parts)
        try:
            if not cand.resolve().is_relative_to(alias_dir.resolve()):
                break
        except OSError:
            break
        nxt = _read_small_alias_file(cand)
        if not nxt:
            break
        target = nxt
        hops += 1

    # Fallback: highest installed semver version.
    return installed[0][2]


def _resolve_fnm_bin(base_dir: Path) -> Path | None:
    if not base_dir.is_dir():
        return None
    default_bin = base_dir / "aliases" / "default" / "installation" / "bin"
    if _is_trusted_bin_dir(default_bin):
        return default_bin.resolve()
    versions_dir = base_dir / "node-versions"
    if not versions_dir.is_dir():
        return None
    installed: list[tuple[tuple[int, int, int], Path]] = []
    try:
        with os.scandir(versions_dir) as it:
            for count, entry in enumerate(it):
                if count >= _MAX_VERSION_DIRS:
                    break
                if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                    continue
                sv = _parse_semver_dir(entry.name)
                if sv is None:
                    continue
                bin_dir = Path(entry.path) / "installation" / "bin"
                if _is_trusted_bin_dir(bin_dir):
                    installed.append((sv, bin_dir.resolve()))
    except OSError:
        return None
    if not installed:
        return None
    installed.sort(key=lambda item: item[0], reverse=True)
    return installed[0][1]


def discover_macos_dev_bin_dirs(home: Path | None = None) -> tuple[str, ...]:
    """Deterministically discover trusted macOS developer toolchain bin directories.

    Includes Node version managers (nvm, fnm, volta, mise, asdf), bun/deno, and
    standard Homebrew/user/system prefixes. Every returned path is verified as a
    non-world-writable directory owned by root or the current user.
    """
    resolved_home = home or macos_real_home()
    candidates: list[Path] = []

    nvm_bin = _resolve_nvm_bin(resolved_home)
    if nvm_bin is not None:
        candidates.append(nvm_bin)

    for fnm_root in (
        resolved_home / ".local" / "share" / "fnm",
        resolved_home / "Library" / "Application Support" / "fnm",
    ):
        fnm_bin = _resolve_fnm_bin(fnm_root)
        if fnm_bin is not None:
            candidates.append(fnm_bin)

    for rel in (
        ".pyenv/shims", ".rbenv/shims", "Library/pnpm",
        ".volta/bin",
        ".local/share/mise/shims",
        ".asdf/shims",
        ".bun/bin",
        ".deno/bin",
    ):
        cand = resolved_home / rel
        if _is_trusted_bin_dir(cand):
            candidates.append(cand.resolve())

    for entry in MACOS_DEFAULT_PATH_PREFIXES:
        raw = resolved_home / entry[2:] if entry.startswith("~/") else Path(entry)
        if _is_trusted_bin_dir(raw):
            candidates.append(raw.resolve())

    deduped: list[str] = []
    seen: set[str] = set()
    for path in candidates:
        s = str(path)
        if s in seen:
            continue
        seen.add(s)
        deduped.append(s)
    return tuple(deduped)


def build_macos_path(home: Path | None = None, base_path: str | None = None) -> str:
    """Build a deduplicated macOS PATH without relying on interactive shell rc files."""
    resolved_home = home or macos_real_home()
    candidates = list(discover_macos_dev_bin_dirs(resolved_home))
    existing = (base_path if base_path is not None else os.environ.get("PATH", "")).split(os.pathsep)
    deduped: list[str] = []
    seen: set[str] = set()
    for item in [*candidates, *existing]:
        cleaned = item.strip()
        if not cleaned or cleaned in seen:
            continue
        seen.add(cleaned)
        deduped.append(cleaned)
    return os.pathsep.join(deduped)


def is_blocked_env_key(key: str) -> bool:
    upper = key.upper()
    if upper in BLOCKED_ENV_EXACT or any(upper.startswith(prefix) for prefix in BLOCKED_ENV_PREFIXES):
        return True
    words = set(upper.split("_"))
    if upper in {"DISABLE_AUTH", "SKIP_AUTH"}:
        return False
    return bool(words.intersection(BLOCKED_ENV_SUBSTRINGS) or
                words.intersection({"AUTHORIZATION","CREDENTIALS","APIKEY","ACCESSTOKEN","PRIVATEKEY"}))


def macos_stdio_env(
    extra_env: dict[str, str] | None = None,
    *,
    allowed_keys: tuple[str, ...] | list[str] | set[str] = (),
) -> dict[str, str]:
    """Build a clean, allowlisted macOS environment for stdio child processes."""
    home = macos_real_home()
    env: dict[str, str] = {
        "HOME": str(home),
        "PATH": build_macos_path(home),
    }
    for key in MACOS_ENV_ALLOWLIST:
        value = os.environ.get(key)
        if value:
            env[key] = value
    for key in allowed_keys:
        if is_blocked_env_key(key):
            continue
        value = os.environ.get(key)
        if value is not None:
            env[key] = value
    if extra_env:
        for key, value in extra_env.items():
            if is_blocked_env_key(key):
                raise ValueError(f"Environment variable {key!r} is not allowed in macOS stdio runtime.")
            env[key] = value
    return env


def resolve_executable(executable: str, env: dict[str, str] | None = None) -> str | None:
    """Resolve an executable against the constructed PATH for pinning Tier 2 tasks."""
    if not executable or "\0" in executable:
        return None
    search_path = (env or macos_stdio_env()).get("PATH", os.defpath)
    found = shutil.which(executable, path=search_path)
    if found is None:
        return None
    return str(Path(found).resolve())


def desktop_env():
    # Choose what a child needs, rather than trying to enumerate service secrets.
    env = {k: os.environ[k] for k in ("HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE",
           "DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR", "WAYLAND_DISPLAY", "PULSE_SERVER") if k in os.environ}
    env["PATH"] = os.environ.get("PATH", os.defpath)
    env.setdefault("DISPLAY", ":0")
    if "XAUTHORITY" not in env and (Path.home() / ".Xauthority").is_file():
        env["XAUTHORITY"] = str(Path.home() / ".Xauthority")
    return env


def reap_dead_dirs(base):
    """A killed service cannot run finally blocks; never touch another live instance's runs."""
    if base.is_dir():
        for folder in base.glob("run-*-*"):
            pid = folder.name.split("-", 2)[1]
            if pid.isdecimal():
                try:
                    if os.name == "nt":
                        import win32api
                        import pywintypes
                        try:
                            win32api.OpenProcess(0x1000, False, int(pid)).Close()
                        except pywintypes.error as exc:
                            if exc.winerror == 87:
                                raise ProcessLookupError from exc
                    else:
                        os.kill(int(pid), 0)
                except ProcessLookupError:
                    shutil.rmtree(folder, ignore_errors=True)
                except PermissionError:
                    continue


_JOB_CLOSE_LOCK = threading.Lock()


def close_windows_job(proc) -> None:
    """Close and detach any Windows Job handle attached to `proc`, preserving ownership if close fails."""
    with _JOB_CLOSE_LOCK:
        job = getattr(proc, "windows_job", None)
        if job is None:
            return
        if getattr(proc, "_windows_job_close_failed", False) is True:
            raise SessionCleanupError("Windows Job handle state is unknown after prior close failure")
        close_fn = getattr(job, "close", None)
        if not callable(close_fn):
            close_fn = getattr(job, "Close", None)
        if not callable(close_fn):
            raise SessionCleanupError("Windows Job handle has no callable close/Close method")
        try:
            close_fn()
        except Exception as exc:
            proc._windows_job_close_failed = True
            raise SessionCleanupError(
                f"Windows Job close failed: {format_controlled_tool_error(exc)}"
            ) from exc
        proc.windows_job = None


def _darwin_all_pids() -> list[int]:
    """Enumerate all visible POSIX PIDs on macOS via libproc without spawning `ps`."""
    import ctypes
    import ctypes.util

    lib_path = ctypes.util.find_library("System")
    if not lib_path:
        raise RuntimeError("libproc unavailable: System library not found")
    lib = ctypes.CDLL(lib_path)
    proc_listpids = lib.proc_listpids
    proc_listpids.argtypes = [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_int]
    proc_listpids.restype = ctypes.c_int
    byte_size = proc_listpids(1, 0, None, 0)
    if byte_size <= 0:
        raise RuntimeError(f"proc_listpids size query failed (returned {byte_size})")
    count = (byte_size // ctypes.sizeof(ctypes.c_int32)) + 64
    buf = (ctypes.c_int32 * count)()
    actual = proc_listpids(1, 0, buf, ctypes.sizeof(buf))
    if actual <= 0:
        raise RuntimeError(f"proc_listpids enumeration failed (returned {actual})")
    return [int(buf[i]) for i in range(actual // ctypes.sizeof(ctypes.c_int32)) if buf[i] > 0]


def _darwin_ps_pids() -> list[int]:
    """Fallback PID enumeration on macOS via `ps` if libproc enumeration fails."""
    res = subprocess.run(
        ["ps", "-axo", "pid="],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"ps fallback failed with exit code {res.returncode}")
    pids: list[int] = []
    for line in res.stdout.splitlines():
        token = line.strip()
        if token.isdigit():
            pids.append(int(token))
    return pids


class SessionCleanupError(RuntimeError):
    """Raised when session/process-group cleanup or verification could not be completed."""


def _scan_session_pids(sid: int) -> tuple[list[int], list[str]]:
    """Return `(matching_pids, verification_errors)` for POSIX session `sid` (excluding current process)."""
    if os.name == "nt" or sid <= 0:
        return [], []
    self_pid = os.getpid()
    candidates: list[int] = []
    if sys.platform == "darwin":
        try:
            candidates = _darwin_all_pids()
        except (OSError, AttributeError, RuntimeError) as libproc_exc:
            _LOGGER.warning(
                "macOS libproc PID enumeration failed (%s); falling back to ps",
                format_controlled_tool_error(libproc_exc),
            )
            try:
                candidates = _darwin_ps_pids()
            except (OSError, subprocess.SubprocessError, RuntimeError) as ps_exc:
                raise SessionCleanupError(
                    f"Unable to verify macOS session {sid}: libproc failed ({format_controlled_tool_error(libproc_exc)}) "
                    f"and ps failed ({format_controlled_tool_error(ps_exc)})"
                ) from ps_exc
    elif sys.platform.startswith("linux"):
        try:
            candidates = [int(entry.name) for entry in Path("/proc").iterdir() if entry.name.isdigit()]
        except OSError as exc:
            raise SessionCleanupError(
                f"Unable to enumerate Linux /proc for session {sid}: {format_controlled_tool_error(exc)}"
            ) from exc
    matches: list[int] = []
    unverified: list[int] = []
    errors: list[str] = []
    for pid in candidates:
        if pid <= 0 or pid == self_pid:
            continue
        try:
            if os.getsid(pid) == sid:
                matches.append(pid)
        except ProcessLookupError:
            continue
        except (PermissionError, OSError) as exc:
            unverified.append(pid)
            if len(errors) < 5:
                errors.append(f"getsid({pid}): {format_controlled_tool_error(exc)}")
    if unverified:
        summary = "; ".join(errors)
        if len(unverified) > len(errors):
            summary += f"; ... ({len(unverified)} total unverified PIDs)"
        return matches, [f"Unable to verify session {sid} ownership for {len(unverified)} PID(s): {summary}"]
    return matches, []


def _session_pids(sid: int) -> list[int]:
    """Return PIDs currently belonging to POSIX session `sid` (excluding current process)."""
    matches, errors = _scan_session_pids(sid)
    if errors:
        raise SessionCleanupError("; ".join(errors))
    return matches


def signal_session(proc, sig):
    sid = getattr(proc, "pid", None)
    if not isinstance(sid, int) or sid <= 0:
        return
    errors: list[str] = []
    if sys.platform.startswith("linux"):
        try:
            subprocess.run(["pkill", "-" + sig.name[3:], "-s", str(sid)], capture_output=True)
        except (FileNotFoundError, OSError, subprocess.SubprocessError):
            pass
    try:
        os.killpg(sid, sig)
    except ProcessLookupError:
        pass
    except (PermissionError, OSError) as exc:
        errors.append(f"killpg({sid}, {sig.name}): {format_controlled_tool_error(exc)}")
    try:
        pids, scan_errors = _scan_session_pids(sid)
        errors.extend(scan_errors)
    except SessionCleanupError as exc:
        errors.append(format_safe_error(exc, redact_path=True))
        pids = []
    for pid in pids:
        try:
            os.kill(pid, sig)
        except ProcessLookupError:
            continue
        except (PermissionError, OSError) as exc:
            errors.append(f"kill({pid}, {sig.name}): {format_controlled_tool_error(exc)}")
    if errors:
        raise SessionCleanupError("; ".join(errors))


def _process_group_alive(pgid: int) -> bool:
    """Return True if any process remains in POSIX process group `pgid`."""
    if os.name == "nt" or pgid <= 0:
        return False
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError as exc:
        raise SessionCleanupError(
            f"Unable to probe process group {pgid}: {format_controlled_tool_error(exc)}"
        ) from exc


def _session_alive(sid: int) -> bool:
    """Return True if any process remains in POSIX session `sid` or its original process group."""
    if os.name == "nt" or sid <= 0:
        return False
    return _process_group_alive(sid) or bool(_session_pids(sid))


def session_has_live_processes(sid: int) -> bool:
    """Read-only check whether any process remains in POSIX session/process-group `sid` (sends no signals)."""
    return _session_alive(sid)


def probe_process_identity(pid: int) -> dict[str, object] | None:
    """Return kernel-level process identity (start time, sid, pgid, comm) or None if dead."""
    if os.name == "nt" or not isinstance(pid, int) or pid <= 0:
        return None
    if sys.platform == "darwin":
        import ctypes
        import ctypes.util
        import errno as _errno

        lib_path = ctypes.util.find_library("System")
        if not lib_path:
            raise OSError("libproc unavailable: System library not found")
        lib = ctypes.CDLL(lib_path, use_errno=True)
        proc_pidinfo = lib.proc_pidinfo
        proc_pidinfo.argtypes = [
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_uint64,
            ctypes.c_void_p,
            ctypes.c_int,
        ]
        proc_pidinfo.restype = ctypes.c_int
        buf = ctypes.create_string_buffer(136)
        ctypes.set_errno(0)
        ret = proc_pidinfo(pid, 3, 0, buf, 136)
        if ret <= 0:
            err = ctypes.get_errno()
            if err == _errno.ESRCH or err == 0:
                return None
            if err == _errno.EPERM:
                raise PermissionError(err, os.strerror(err))
            raise OSError(err, os.strerror(err))
        raw = bytes(buf)
        pbi_pid = struct.unpack_from("<I", raw, 12)[0]
        pbi_ppid = struct.unpack_from("<I", raw, 16)[0]
        pbi_comm = raw[48:64].split(b"\x00", 1)[0].decode("utf-8", "replace")
        pbi_name = raw[64:96].split(b"\x00", 1)[0].decode("utf-8", "replace")
        pbi_pgid = struct.unpack_from("<I", raw, 100)[0]
        pbi_start_tvsec = struct.unpack_from("<Q", raw, 120)[0]
        pbi_start_tvusec = struct.unpack_from("<Q", raw, 128)[0]
        try:
            sid: int | None = os.getsid(pid)
        except ProcessLookupError:
            return None
        except PermissionError:
            sid = None
        return {
            "platform": "darwin",
            "pid": pbi_pid,
            "ppid": pbi_ppid,
            "pgid": pbi_pgid,
            "sid": sid,
            "comm": pbi_comm,
            "name": pbi_name,
            "start_tvsec": pbi_start_tvsec,
            "start_tvusec": pbi_start_tvusec,
        }
    if sys.platform.startswith("linux"):
        try:
            stat_text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
        except (FileNotFoundError, ProcessLookupError):
            return None
        rparen = stat_text.rfind(")")
        if rparen < 0:
            return None
        fields = stat_text[rparen + 2 :].split()
        if len(fields) < 20:
            return None
        try:
            comm = Path(f"/proc/{pid}/comm").read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            comm = ""
        return {
            "platform": "linux",
            "pid": pid,
            "ppid": int(fields[1]),
            "pgid": int(fields[2]),
            "sid": int(fields[3]),
            "comm": comm,
            "starttime_ticks": int(fields[19]),
        }
    return None


def _is_valid_identity_record(expected: dict[str, object] | None, pid: int) -> bool:
    if not isinstance(expected, dict) or expected.get("pid") != pid:
        return False
    if sys.platform == "darwin":
        return expected.get("start_tvsec") is not None and expected.get("start_tvusec") is not None
    if sys.platform.startswith("linux"):
        return expected.get("starttime_ticks") is not None
    return False


def verify_process_identity(pid: int | None, expected: dict[str, object] | None) -> str:
    """Verify whether `pid` is 'dead', 'match', 'mismatch' (e.g. PID reuse), or 'unverified'."""
    if os.name == "nt" or not isinstance(pid, int) or pid <= 0:
        return "unverified"
    if not _is_valid_identity_record(expected, pid):
        return "unverified"
    try:
        actual = probe_process_identity(pid)
    except ProcessLookupError:
        return "dead"
    except (PermissionError, OSError):
        return "unverified"
    if actual is None:
        return "dead"
    platform = actual.get("platform")
    if platform == "darwin":
        if (
            actual.get("start_tvsec") != expected.get("start_tvsec")
            or actual.get("start_tvusec") != expected.get("start_tvusec")
        ):
            return "mismatch"
    elif platform == "linux":
        if actual.get("starttime_ticks") != expected.get("starttime_ticks"):
            return "mismatch"
    else:
        return "unverified"
    if expected.get("sid") is not None and actual.get("sid") is not None and expected.get("sid") != actual.get("sid"):
        return "mismatch"
    return "match"


class _SidProxy:
    def __init__(self, pid: int) -> None:
        self.pid = pid


def _stop_posix_session(sid: int | None, proc=None) -> None:
    """Terminate and verify a POSIX session, either backed by a Popen `proc` or detached `sid`."""
    main_alive = proc.poll() is None if proc is not None else False
    cleanup_errors: list[str] = []

    def _record_error(exc: Exception | str) -> None:
        msg = (
            format_controlled_tool_error(exc)
            if isinstance(exc, BaseException)
            else format_safe_error(exc, redact_path=True)
        )
        if msg and msg not in cleanup_errors:
            cleanup_errors.append(msg)

    def _check_session_alive() -> tuple[bool, bool, bool]:
        if not isinstance(sid, int) or sid <= 0:
            return False, True, True
        pg_alive = False
        pg_verified = True
        pg_verified_dead = False
        try:
            pg_alive = _process_group_alive(sid)
            pg_verified_dead = not pg_alive
        except SessionCleanupError as exc:
            _record_error(exc)
            pg_verified = False
        if pg_alive:
            return True, pg_verified, False
        try:
            pids, scan_errors = _scan_session_pids(sid)
            if scan_errors:
                _record_error("; ".join(scan_errors))
                return bool(pids), False, pg_verified_dead
            return bool(pids), pg_verified, pg_verified_dead
        except SessionCleanupError as exc:
            _record_error(exc)
            return False, False, pg_verified_dead

    session_alive, verified, _ = _check_session_alive()
    if not main_alive and not session_alive and verified:
        return

    target = proc if proc is not None else (_SidProxy(sid) if isinstance(sid, int) and sid > 0 else None)
    if target is not None:
        try:
            signal_session(target, signal.SIGTERM)
        except SessionCleanupError as exc:
            _record_error(exc)

    import time as _time
    deadline = _time.monotonic() + 1.2
    if proc is not None and main_alive:
        try:
            proc.wait(timeout=1.2)
        except subprocess.TimeoutExpired:
            pass
    while isinstance(sid, int) and _time.monotonic() < deadline:
        alive, step_verified, pg_verified_dead = _check_session_alive()
        if not alive and step_verified:
            break
        if not alive and not step_verified and pg_verified_dead:
            break
        _time.sleep(0.05)

    still_alive, end_verified, _ = _check_session_alive()
    final_alive, final_verified = still_alive, end_verified
    proc_alive = proc.poll() is None if proc is not None else False
    if proc_alive or still_alive or not end_verified:
        if target is not None:
            try:
                signal_session(target, signal.SIGKILL)
            except SessionCleanupError as exc:
                _record_error(exc)
        if proc is not None and proc.poll() is None:
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                _record_error(f"Main process {sid} did not exit after SIGKILL")
        kill_deadline = _time.monotonic() + 1.0
        while isinstance(sid, int) and _time.monotonic() < kill_deadline:
            alive, step_verified, pg_verified_dead = _check_session_alive()
            if not alive and step_verified:
                break
            if not alive and not step_verified and pg_verified_dead:
                break
            _time.sleep(0.05)
        final_alive, final_verified, _ = _check_session_alive()
        if final_alive and final_verified:
            _record_error(f"Session {sid} still has surviving processes after SIGKILL")

    proc_done = proc.poll() is not None if proc is not None else True
    if proc_done and not final_alive and final_verified:
        return

    if not final_verified and not cleanup_errors:
        _record_error(f"Unable to verify cleanup for session {sid}")
    if cleanup_errors:
        raise SessionCleanupError("; ".join(cleanup_errors))


def stop_detached_session(sid: int) -> None:
    """Terminate and verify a detached POSIX session without a Popen handle."""
    if os.name == "nt" or not isinstance(sid, int) or sid <= 0:
        return
    _stop_posix_session(sid, proc=None)


def stop_session(proc):
    """Terminate the task process and any surviving descendants in its session/process group."""
    if os.name == "nt":
        cleanup_errors: list[str] = []
        try:
            close_windows_job(proc)
        except Exception as exc:
            cleanup_errors.append(format_controlled_tool_error(exc))

        if proc.poll() is None:
            try:
                proc.terminate()
            except OSError as exc:
                if proc.poll() is None:
                    cleanup_errors.append(f"proc.terminate(): {format_controlled_tool_error(exc)}")
            if proc.poll() is None:
                try:
                    proc.wait(timeout=1.5)
                except subprocess.TimeoutExpired:
                    pass
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError as exc:
                if proc.poll() is None:
                    cleanup_errors.append(f"proc.kill(): {format_controlled_tool_error(exc)}")
            if proc.poll() is None:
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    cleanup_errors.append("Main process did not exit after kill")
        else:
            try:
                proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                if proc.poll() is None:
                    cleanup_errors.append("Main process did not exit")

        if proc.poll() is None and not cleanup_errors:
            cleanup_errors.append("Main process exit could not be verified")
        if cleanup_errors:
            raise SessionCleanupError("; ".join(cleanup_errors))
        return
    sid = getattr(proc, "pid", None)
    _stop_posix_session(sid, proc=proc)


class LocalRun:
    def __init__(self, base, private_display=False, *, isolate_xdg=True, env=None):
        base.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.dir = Path(tempfile.mkdtemp(prefix=f"run-{os.getpid()}-", dir=base))
        if env is not None:
            self.env = dict(env)
        elif not isolate_xdg and sys.platform == "darwin":
            self.env = macos_stdio_env()
        else:
            self.env = desktop_env()
        self.display = None
        self.private_display = private_display
        self._closed = False
        self._lock = threading.Lock()
        try:
            if isolate_xdg:
                for label in ("DATA", "CONFIG", "CACHE", "STATE"):
                    path = self.dir / label.lower()
                    path.mkdir(mode=0o700)
                    self.env[f"XDG_{label}_HOME"] = str(path)
            if private_display:
                self._start_display()
        except BaseException:
            self.close()
            raise

    def _start_display(self):
        if not sys.platform.startswith("linux"):
            raise ValueError("Private game recording requires Linux.")
        # Let Xvfb allocate its display atomically. A wildcard *record* lets Xlib
        # find this random cookie before the display number is known. The file is private.
        auth = self.dir / "Xauthority"
        fields = (b"", b"", b"MIT-MAGIC-COOKIE-1", secrets.token_bytes(16))
        auth.write_bytes(struct.pack(">H", 65535) + b"".join(struct.pack(">H", len(v)) + v for v in fields))
        auth.chmod(0o600)
        self.env.pop("WAYLAND_DISPLAY", None)
        self.env.pop("PULSE_SERVER", None)
        self.env["XAUTHORITY"] = str(auth)
        self.display = subprocess.Popen(
            ["Xvfb", "-displayfd", "1", "-auth", str(auth), "-nolisten", "tcp", "-noreset",
             "-screen", "0", "1920x1080x24"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env=self.env, start_new_session=True)
        if not select.select([self.display.stdout], [], [], 5)[0]:
            raise RuntimeError("Private X11 display did not start in 5 seconds.")
        number = self.display.stdout.readline(12).strip()
        self.display.stdout.close()
        if not number.isdigit():
            raise RuntimeError("Could not allocate a private X11 display.")
        self.env["DISPLAY"] = ":" + number.decode("ascii")
        subprocess.run(["xdpyinfo"], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                       timeout=3, check=True, env=self.env)

    def close(self):
        with self._lock:
            if self._closed:
                return
            if self.display is not None:
                if not self.display.stdout.closed:
                    self.display.stdout.close()
                if self.display.poll() is None:
                    self.display.terminate()
                    try:
                        self.display.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        self.display.kill()
                        self.display.wait(timeout=2)
            shutil.rmtree(self.dir)
            self._closed = True


def _game_metadata(path, *, plist=False):
    """Bounded data-only discovery. Never import a project's modules or executables."""
    import json
    import plistlib
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 2**20:
            return {}
        raw = path.read_bytes()
        data = plistlib.loads(raw) if plist else json.loads(raw.decode("utf-8-sig"))
        return data if isinstance(data, dict) else {}
    except (ValueError, OSError, plistlib.InvalidFileException, RecursionError, TypeError):
        return {}


def _safe_glob(base: Path, pattern: str) -> list[Path]:
    try:
        return sorted(base.glob(pattern))
    except OSError:
        return []


def _safe_is_file(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


def _safe_is_dir(path: Path) -> bool:
    try:
        return path.is_dir()
    except OSError:
        return False


def discover_game_toolchains(project_root=None):
    home = macos_real_home()
    found = {key: [] for key in ("blender", "unreal", "xcode", "toolchains", "godot", "unity", "native")}
    for base in (Path("/Applications"), home / "Applications"):
        for name in ("Blender", "Godot", "Xcode"):
            for app in sorted(_safe_glob(base, name + "*.app"), reverse=True):
                info = _game_metadata(app / "Contents/Info.plist", plist=True)
                exe = app / "Contents/MacOS" / name
                if _safe_is_file(exe):
                    found[name.lower()].append(dict(path=str(exe), version=info.get("CFBundleShortVersionString")))
        for app in _safe_glob(base / "Unity/Hub/Editor", "*/Unity.app"):
            exe = app / "Contents/MacOS/Unity"
            if _safe_is_file(exe):
                found["unity"].append(dict(path=str(exe), version=app.parent.name))
    chains = set()
    for base in (Path("/Library/Developer"), home / "Library/Developer"):
        chains.update(_safe_glob(base / "Toolchains", "*.xctoolchain"))
    for xcode in found["xcode"]:
        chains.update(_safe_glob(Path(xcode["path"]).parents[1] / "Developer/Toolchains", "*.xctoolchain"))
    # Recent Xcode releases mount optional Metal toolchains as cryptex assets.
    chains.update(_safe_glob(Path("/private/var/run/com.apple.security.cryptexd/mnt"), "*MetalToolchain*/Metal.xctoolchain"))
    for root in sorted(chains):
        info = _game_metadata(root / "Info.plist", plist=True) or _game_metadata(root / "ToolchainInfo.plist", plist=True)
        identifier = str(info.get("Identifier", root.stem))
        metal = "metal" in identifier.casefold() or root.stem == "Metal"
        found["toolchains"].append(dict(path=str(root), identifier=identifier,
            name="MetalToolchain" if metal else root.stem,
            version=info.get("ShortVersionString", info.get("CFBundleShortVersionString")),
            metal=str(root / "usr/bin/metal") if _safe_is_file(root / "usr/bin/metal") else None))
    roots = set(_safe_glob(Path("/Users/Shared/Epic Games"), "UE_*"))
    if os.environ.get("UE_ROOT", "").startswith("/"):
        roots.add(Path(os.environ["UE_ROOT"]))
    for root in sorted(roots, reverse=True):
        base = root / "Engine"
        version = _game_metadata(base / "Build/Build.version")
        if not _safe_is_dir(base):
            continue
        entry = {"path": str(root), "version": ".".join(str(version.get(k, 0)) for k in
                 ("MajorVersion", "MinorVersion", "PatchVersion")) if version else None}
        for key, file in {"editor": "Binaries/Mac/UnrealEditor.app/Contents/MacOS/UnrealEditor",
                          "editor_cmd": "Binaries/Mac/UnrealEditor-Cmd",
                          "build": "Build/BatchFiles/Mac/Build.sh", "uat": "Build/BatchFiles/RunUAT.sh"}.items():
            if _safe_is_file(base / file):
                entry[key] = str(base / file)
        found["unreal"].append(entry)
    trusted = build_macos_path(home, base_path="/usr/bin:/bin:/usr/sbin:/sbin")
    for name in ("clang++", "cmake", "ninja", "make", "swift", "swiftc", "ccache"):
        try:
            exe = shutil.which(name, path=trusted)
        except OSError:
            exe = None
        found["native"].append(dict(name=name, path=exe, version=None))
    return found


ALWAYS_PRUNE = frozenset({".git","node_modules","__pycache__",".venv",".cache",".tox",
                          ".pytest_cache",".mypy_cache",".swiftpm",".build",".godot",".import",
                          "deriveddatacache","intermediate","saved"})
CONDITIONAL_PRUNE = frozenset({"dist","build","vendor","target","binaries","library","temp","obj","logs"})


def checked_gitdir(repo, workspace_root=None):
    """Accept local worktrees and submodules only with real metadata directories."""
    from .sensitive_files import is_sensitive_relpath
    path = repo/".git"
    try:
        st = path.lstat()
        if stat.S_ISDIR(st.st_mode):
            return path
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or not 0 < st.st_size <= 4096:
            return None
        match = re.fullmatch(r"gitdir: ([^\r\n\x00]+)\r?\n?", path.read_text())
        if not match:
            return None
        gitdir = (repo/match[1]).resolve(strict=True)
        uid = os.getuid() if hasattr(os, "getuid") else 0
        def valid(folder):
            safe = "/".join(part for part in folder.parts if part.casefold() != ".git")
            return (folder.is_dir() and folder.stat().st_uid == uid and
                    not is_sensitive_relpath(safe)[0] and
                    not any(part.startswith("gemini-bridge-local-v") for part in folder.parts) and
                    not (folder/"HEAD").is_symlink() and (folder/"HEAD").is_file())
        if not valid(gitdir):
            return None
        common_path = None
        common = gitdir/"commondir"
        if os.path.lexists(common):
            st = common.lstat()
            if (not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_size>4096):
                return None
            common_path = (gitdir/common.read_text().strip()).resolve(strict=True)
            if not valid(common_path):
                return None
        if workspace_root is not None:
            ws_root = Path(workspace_root).resolve()
            if not gitdir.is_relative_to(ws_root):
                # Reject arbitrary external --separate-git-dir pointers.
                # Only allow genuine worktrees (with matching back-pointer + commondir)
                # or genuine submodules nested under a .git/modules/ directory.
                is_worktree = False
                if common_path is not None and os.path.lexists(gitdir/"gitdir"):
                    back = gitdir/"gitdir"
                    bst = back.lstat()
                    if stat.S_ISREG(bst.st_mode) and bst.st_nlink == 1 and 0 < bst.st_size <= 4096:
                        back_target = (gitdir / back.read_text().strip()).resolve(strict=False)
                        if back_target == path.resolve(strict=False):
                            is_worktree = True
                parts_lower = [p.casefold() for p in gitdir.parts]
                is_submodule = False
                for idx in range(len(parts_lower) - 2):
                    if parts_lower[idx] == ".git" and parts_lower[idx + 1] == "modules":
                        cfg = gitdir / "config"
                        if os.path.lexists(cfg):
                            cst = cfg.lstat()
                            if stat.S_ISREG(cst.st_mode) and cst.st_nlink == 1 and cst.st_size <= 65536:
                                in_core = False
                                for raw_ln in cfg.read_text(errors="replace").splitlines():
                                    ln = raw_ln.strip()
                                    if ln.startswith("[") and ln.endswith("]"):
                                        in_core = ln[1:-1].strip().casefold() == "core"
                                    elif in_core and re.match(r"(?i)^worktree\s*=", ln):
                                        wt_val = ln.split("=", 1)[1].strip().strip('"')
                                        if wt_val and (gitdir / wt_val).resolve(strict=False) == repo.resolve(strict=False):
                                            is_submodule = True
                                            break
                        break
                if not (is_worktree or is_submodule):
                    return None
        return gitdir
    except (OSError, RuntimeError, ValueError):
        return None


_GIT_HARDENED_CONFIG = (
    ("core.fsmonitor", "false"),
    ("core.hooksPath", "/dev/null"),
    ("core.sshCommand", "/usr/bin/false"),
    ("core.pager", "cat"),
    ("diff.external", ""),
    ("protocol.file.allow", "never"),
    ("core.excludesFile", "/dev/null"),
    ("submodule.recurse", "false"),
    ("log.showSignature", "false"),
    ("color.ui", "false"),
    ("core.quotePath", "false"),
)


def git_command(repo):
    env = dict(PATH="/usr/bin:/bin:/usr/sbin:/sbin", LANG="C", GIT_OPTIONAL_LOCKS="0",
               GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="", GIT_NO_LAZY_FETCH="1",
               GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
               GIT_CEILING_DIRECTORIES=str(repo.parent),
               GIT_CONFIG_COUNT=str(len(_GIT_HARDENED_CONFIG)))
    cmd = ["/usr/bin/git", "--no-pager", "--no-optional-locks"]
    for idx, (key, value) in enumerate(_GIT_HARDENED_CONFIG):
        env[f"GIT_CONFIG_KEY_{idx}"] = key
        env[f"GIT_CONFIG_VALUE_{idx}"] = value
        cmd.extend(["-c", f"{key}={value}"])
    cmd.extend(["-c", "core.worktree="+str(repo)])
    return cmd, env


def safe_git_config(cmd, env, root):
    # A repository can define filters or Git 2.54+ hook.*.command entries that
    # Git launches during ordinary working-tree operations. Fail closed.
    for pattern in (r"^filter\..*\.(clean|process)$", r"^hook\..*\.command$"):
        proc = subprocess.run(cmd+["config","--get-regexp",pattern],
                              cwd=root, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=2)
        if proc.returncode != 1:
            return False
    return True


def environment(root):
    data = dict(package_managers=[],python_envs=[],manifests=[],npm_scripts=[],git=None)
    if root is None:
        return data
    def regular(name):
        try:
            st = (root/name).lstat()
            return stat.S_ISREG(st.st_mode) and st.st_nlink == 1
        except OSError:
            return False
    data["package_managers"] = [f for f in ("uv.lock","poetry.lock","pnpm-lock.yaml","bun.lock",
                                             "bun.lockb","yarn.lock","package-lock.json") if regular(f)]
    data["manifests"] = [f for f in ("Cargo.toml","Package.swift","CMakePresets.json","pyproject.toml",
                                      "package.json","Makefile") if regular(f)]
    for name in (".venv","venv","conda-meta"):
        d = root/name
        if not d.is_symlink() and d.is_dir():
            interp = (root if name=="conda-meta" else d)/"bin/python"
            data["python_envs"].append(dict(path=name, interpreter=str(interp.relative_to(root))
                                             if interp.is_file() else None))
    try:
        if "package.json" in data["manifests"]:
            from .platform_files import open_project_file_read
            with open_project_file_read(root,"package.json") as (stream,_,st):
                if st.st_size<=256<<10:
                    scripts=json.loads(stream.read(1+(256<<10))).get("scripts")
                    if isinstance(scripts,dict):
                        data["npm_scripts"] = list(scripts)[:64]
    except (OSError, ValueError, AttributeError, RecursionError):
        pass
    if checked_gitdir(root, workspace_root=root):
        cmd,env = git_command(root)
        try:
            # Refuse to trigger project-defined clean/process filters while probing.
            with tempfile.TemporaryFile() as out:
                if safe_git_config(cmd, env, root):
                    res=subprocess.run(cmd+["status","--porcelain=v1","--ignore-submodules=all"],
                                       cwd=root,env=env,stdout=out,stderr=subprocess.DEVNULL,timeout=2)
                    if not res.returncode and out.tell()<=4<<20:
                        out.seek(0)
                        data["git"]=dict(dirty_count=sum(1 for _ in out))
        except (OSError,subprocess.TimeoutExpired):
            pass
    return data


def detect_project_engine(project_root):
    PRUNE = ALWAYS_PRUNE | CONDITIONAL_PRUNE
    details = {}
    kinds = []
    if project_root is not None:
        dirs = [(project_root, 0)]
        for base, depth in dirs:
            try:
                with os.scandir(base) as entries:
                    for e in entries:
                        if e.name.startswith(".") or e.name.casefold() in PRUNE or e.is_symlink():
                            continue
                        p = Path(e.path)
                        if e.is_dir(follow_symlinks=False):
                            if depth < 3 and len(dirs) < 512:
                                dirs.append((p, depth + 1))
                            if p.relative_to(project_root).as_posix() == "Tools/Blender":
                                details["blender"] = True
                        elif e.is_file(follow_symlinks=False):
                            if e.name.endswith(".uproject") and len(details.get("unreal", [])) < 32:
                                doc = _game_metadata(p)
                                def names(key):
                                    values = doc.get(key, [])
                                    return [v["Name"] for v in values[:256] if isinstance(v, dict)
                                            and isinstance(v.get("Name"), str)] if isinstance(values, list) else []
                                details.setdefault("unreal", []).append({
                                    "path": str(p.relative_to(project_root)),
                                    "EngineAssociation": doc.get("EngineAssociation"),
                                    "Modules": names("Modules"), "Plugins": names("Plugins")})
                            elif depth == 0 and e.name == "CMakeLists.txt":
                                details["cmake"] = True
                            elif e.name == "project.godot":
                                details["godot"] = True
                            elif (base.name == "ProjectSettings" and e.name == "ProjectVersion.txt"
                                  and "unity" not in details):
                                with p.open(errors="replace") as f:
                                    match = re.search(r"m_EditorVersion:\s*(\S+)", f.read(8192))
                                details["unity"] = {"m_EditorVersion": match[1] if match else None}
                            elif e.name == "package.json":
                                details["node"] = True
                            elif e.name in ("pyproject.toml", "requirements.txt", "setup.py"):
                                details["python"] = True
                            elif p.suffix.lower() == ".blend":
                                details["blender"] = True
            except OSError:
                continue
        kinds = list(details)
    details.setdefault("blender", False)
    return {"kind": "multi" if len(kinds) > 1 else next(iter(kinds), "unknown"), "details": details, "environment": environment(project_root)}


def valid_host_key(key):
    return (isinstance(key, str) and bool(re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", key))
            and not is_blocked_env_key(key))


def build_host_dev_env(project_root, extra_env, allowed_env_vars):
    home = macos_real_home()
    games = discover_game_toolchains(project_root)
    bins = [str(Path(item["path"]).parent) for name in ("blender", "unity", "godot") for item in games[name]]
    bins.extend(str(Path(item["editor_cmd"]).parent) for item in games["unreal"] if "editor_cmd" in item)
    env = {k: os.environ[k] for k in ("USER", "LOGNAME", "TMPDIR", "LANG", "LC_ALL", "TERM") if k in os.environ}
    env.update(HOME=str(home), PATH=build_macos_path(home, base_path=os.pathsep.join(
        ["/usr/bin", "/bin", "/usr/sbin", "/sbin", *bins])))
    env.setdefault("USER", pwd.getpwuid(os.getuid()).pw_name)
    env.setdefault("LOGNAME", env["USER"])
    env.setdefault("TMPDIR", tempfile.gettempdir())
    env.setdefault("LANG", "en_US.UTF-8")
    env.setdefault("LC_ALL", env["LANG"])
    env.setdefault("TERM", "dumb")
    allowed = {k for k in allowed_env_vars if valid_host_key(k)}
    for k, v in {**{k: os.environ[k] for k in allowed if k in os.environ}, **(extra_env or {})}.items():
        if (not valid_host_key(k) or k not in allowed or not isinstance(v, str)
                or "\0" in v or len(v.encode()) > 4096):
            raise ValueError("environment_variable_rejected")
        env[k] = v
    return env


PROXY_KEYS = frozenset(k for name in ("HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","NO_PROXY")
                       for k in (name,name.lower()))


def redact_proxy(text):
    return re.sub(r"(?i)([a-z][a-z0-9+.-]*://)[^\s/@]+@", r"\1***@", text)


def validate_proxy(data):
    if not isinstance(data, dict) or any(
        k not in PROXY_KEYS or not isinstance(v, str) or len(v.encode())>2048 or
        re.search(r"[\x00-\x1f\x7f-\x9f]", v) for k,v in data.items()):
        raise ValueError("invalid_network_env")
    return data


def network_env(state):
    from .local_agent_state import require_private
    from .local_host_policy import read
    path = state/"network-env.json"
    try:
        require_private(path)
        return validate_proxy(read(path, 128 << 10))
    except FileNotFoundError:
        return {}


def build_agent_env(extra_env=None, *, state=None, sandbox_level="L1", proxy_env=None):
    """Preserve developer toolchains without copying provider credentials to a job."""
    home = Path.home()
    variables = {"TOOLCHAINS", "DEVELOPER_DIR", "UE_ROOT", "BLENDER_USER_SCRIPTS",
                 "VIRTUAL_ENV", "SDKROOT", "JAVA_HOME", "GOROOT", "GOPATH", "RUSTUP_HOME",
                 "CARGO_HOME", "MACOSX_DEPLOYMENT_TARGET", "CC", "CXX", "SHELL", "LANGUAGE",
                 "PKG_CONFIG_PATH", "PYTHONUNBUFFERED", "PYTHONDONTWRITEBYTECODE", "UV_OFFLINE",
                 "UV_PYTHON_DOWNLOADS", "NVM_DIR", "PNPM_HOME", "XCODE_SELECT_PATH"}
    prefixes = ("LC_", "CMAKE_", "CONDA_", "NVM_", "HOMEBREW_", "XDG_", "BLENDER_USER_")
    sandboxed = sandbox_level in ("L0", "L1", "L2")
    env = {k: v for k, v in os.environ.items() if not is_blocked_env_key(k) and
           (not sandboxed or k not in PRIVILEGED_HANDLE_ENV) and
           (k in MACOS_ENV_ALLOWLIST or k in variables or k.startswith(prefixes))}
    if not sandboxed:
        for k in PRIVILEGED_HANDLE_ENV:
            if k in os.environ:
                env[k] = os.environ[k]
    extra = [home / ".local/bin", home / ".cargo/bin", Path("/opt/homebrew/bin"),
             Path("/opt/homebrew/sbin"), Path("/usr/local/bin")]
    for key in ("VIRTUAL_ENV", "CONDA_PREFIX"):
        if env.get(key):
            extra.insert(0, Path(env[key]) / "bin")
    if env.get("NVM_BIN"):
        extra.insert(0, Path(env["NVM_BIN"]))
    games = discover_game_toolchains()
    for key in ("blender", "unity", "godot", "xcode"):
        extra.extend(Path(app["path"]).parent for app in games[key])
    extra.extend(Path(app["editor_cmd"]).parent for app in games["unreal"] if "editor_cmd" in app)
    bins = [str(p) for p in extra if p.is_absolute() and p.is_dir()]
    bins.extend(p for p in build_macos_path(home).split(os.pathsep) if p.startswith("/"))
    bins.extend(["/usr/bin", "/bin", "/usr/sbin", "/sbin"])
    env.update(HOME=str(home), PATH=os.pathsep.join(dict.fromkeys(bins)))
    env.setdefault("USER", pwd.getpwuid(os.getuid()).pw_name)
    env.setdefault("LOGNAME", env["USER"])
    env.setdefault("TMPDIR", tempfile.gettempdir())
    env.setdefault("LANG", "en_US.UTF-8")
    env.setdefault("TERM", "xterm-256color")
    if not sandboxed and state is not None:
        env.update(network_env(state))
    for key, value in (extra_env or {}).items():
        if key in PROXY_KEYS:
            if sandboxed:
                raise ValueError("environment_variable_rejected")
            validate_proxy({key:value})
        if sandboxed and key in PRIVILEGED_HANDLE_ENV:
            raise ValueError("environment_variable_rejected")
        if (not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]{0,127}", key)
                or is_blocked_env_key(key) or key.upper() in {"TMPDIR", "SHELL", "USER", "LOGNAME", "PWD"}
                or not isinstance(value, str) or "\0" in value or len(value.encode()) > 65536):
            raise ValueError("environment_variable_rejected")
        env[key] = value
    if sandboxed and proxy_env:
        validate_proxy(proxy_env)
        env.update(proxy_env)
    return env
