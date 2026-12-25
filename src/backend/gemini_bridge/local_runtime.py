"""Per-invocation local game/test environment; these are trusted project programs, not a sandbox."""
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
    "NODE_OPTIONS",
    "RUBYOPT",
    "PERL5OPT",
    "BASH_ENV",
    "ENV",
    "CDPATH",
    "IFS",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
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
    return any(marker in upper for marker in BLOCKED_ENV_SUBSTRINGS)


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
    if os.name == "nt":
        from .windows_jobs import environment
        return environment()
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
