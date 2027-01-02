"""Cross-platform zero-shell SSH ForceCommand task dispatcher (stdlib Python 3.10+).

Reads exactly one NDJSON request line from stdin, ignores SSH_ORIGINAL_COMMAND,
monitors stdin EOF to kill orphaned child trees immediately on SSH disconnect,
and binds child processes to a Win32 Job Object (KILL_ON_JOB_CLOSE) on Windows
or a dedicated process group on POSIX.
"""
from __future__ import annotations

import argparse
import ctypes
import json
import os
from pathlib import Path
import platform
import signal
import stat
import subprocess
import sys
import threading
import time
from typing import Any

MAX_REQUEST_BYTES = 65536
MAX_TAIL_BYTES = 65536
WINDOWS_RESERVED = frozenset({
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
})


def _sanitize_rel(rel: str, is_windows: bool) -> str:
    if not isinstance(rel, str) or not rel or len(rel) > 1024:
        raise ValueError("invalid_rel_path")
    if any(ord(c) < 32 or ord(c) == 127 for c in rel) or "\\" in rel or ":" in rel:
        raise ValueError("invalid_rel_path")
    if rel.startswith(("/", "~")) or "//" in rel:
        raise ValueError("invalid_rel_path")
    parts = rel.split("/")
    for seg in parts:
        if not seg or seg in (".", ".."):
            raise ValueError("invalid_rel_path")
        if is_windows:
            if seg.endswith((" ", ".")) or seg.split(".", 1)[0].upper() in WINDOWS_RESERVED:
                raise ValueError("invalid_rel_path")
    return "/".join(parts)


def _is_link_or_junction(path: Path, is_windows: bool) -> bool:
    if path.is_symlink():
        return True
    if is_windows:
        if hasattr(path, "is_junction") and path.is_junction():
            return True
        try:
            st = path.lstat()
            reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
            if getattr(st, "st_file_attributes", 0) & reparse_flag:
                return True
        except OSError:
            pass
    return False


def _safe_under_root(root_dir: Path, rel: str, *, must_exist: bool, is_windows: bool) -> Path:
    clean = _sanitize_rel(rel, is_windows)
    root_real = root_dir.resolve(strict=True)
    cur = root_real
    parts = clean.split("/")
    for idx, seg in enumerate(parts):
        cur = cur / seg
        if _is_link_or_junction(cur, is_windows):
            raise ValueError("symlink_blocked")
        if idx < len(parts) - 1 and cur.exists() and not cur.is_dir():
            raise ValueError("invalid_parent_dir")
    resolved = cur.resolve(strict=must_exist)
    if not resolved.is_relative_to(root_real):
        raise ValueError("path_outside_root")
    if must_exist and not resolved.is_file():
        raise ValueError("not_a_regular_file")
    return resolved


class _Win32Job:
    """Minimal ctypes wrapper for Win32 Job Object with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE (64-bit safe)."""

    def __init__(self) -> None:
        self.handle = None
        self._lock = threading.Lock()
        if sys.platform != "win32":
            return
        from ctypes import wintypes

        class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_int64),
                ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class IO_COUNTERS(ctypes.Structure):
            _fields_ = [(n, ctypes.c_uint64) for n in (
                "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
            )]

        class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
                ("IoInfo", IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        kernel32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
        kernel32.SetInformationJobObject.restype = wintypes.BOOL
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
        kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
        kernel32.TerminateJobObject.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        self._kernel32 = kernel32
        handle = kernel32.CreateJobObjectW(None, None)
        if not handle:
            raise OSError("CreateJobObjectW failed")
        info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
        info.BasicLimitInformation.LimitFlags = 0x2000
        # JobObjectExtendedLimitInformation = 9
        ok = kernel32.SetInformationJobObject(handle, 9, ctypes.byref(info), ctypes.sizeof(info))
        if not ok:
            kernel32.CloseHandle(handle)
            raise OSError("SetInformationJobObject failed")
        self.handle = handle

    def assign(self, pid: int) -> None:
        if sys.platform != "win32":
            return
        with self._lock:
            handle = self.handle
            if not handle:
                raise OSError("job_closed")
            # PROCESS_SET_QUOTA | PROCESS_TERMINATE = 0x0101
            proc_handle = self._kernel32.OpenProcess(0x0101, False, pid)
            if not proc_handle:
                raise OSError("OpenProcess failed")
            try:
                if not self._kernel32.AssignProcessToJobObject(handle, proc_handle):
                    raise OSError("AssignProcessToJobObject failed")
            finally:
                self._kernel32.CloseHandle(proc_handle)

    def terminate_and_close(self) -> None:
        if sys.platform != "win32":
            return
        with self._lock:
            handle = self.handle
            self.handle = None
        if not handle:
            return
        try:
            self._kernel32.TerminateJobObject(handle, 1)
        finally:
            self._kernel32.CloseHandle(handle)


def _kill_proc_tree(proc: subprocess.Popen, job: _Win32Job) -> None:
    if sys.platform == "win32":
        job.terminate_and_close()
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
    else:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass


def _build_argv(tpl: dict[str, Any], params: dict[str, Any], roots: dict[str, Path], is_windows: bool) -> tuple[list[str], list[str]]:
    kind = tpl.get("kind")
    if kind == "blender_clean":
        in_root = roots[params["input_root"]]
        out_root = roots[params["output_root"]]
        in_file = _safe_under_root(in_root, params["input_file"], must_exist=True, is_windows=is_windows)
        out_file = _safe_under_root(out_root, params["output_file"], must_exist=False, is_windows=is_windows)
        if in_file.suffix.lower() not in (".fbx", ".glb", ".obj", ".blend"):
            raise ValueError("disallowed_input_extension")
        if out_file.suffix.lower() not in (".glb", ".fbx"):
            raise ValueError("disallowed_output_extension")
        out_file.parent.mkdir(parents=True, exist_ok=True)
        ratio = float(params.get("decimate_ratio", 1.0))
        if not (0.05 <= ratio <= 1.0):
            raise ValueError("invalid_decimate_ratio")
        argv = [
            tpl["executable"],
            "--background",
            "--factory-startup",
            "--disable-autoexec",
            "--python-exit-code", "1",
            "--python", tpl["script"],
            "--",
            "--input", str(in_file),
            "--output", str(out_file),
            "--decimate-ratio", f"{ratio:.4f}",
        ]
        return argv, [str(out_file)]
    if kind == "argv_template":
        argv = [str(x) for x in tpl["argv_prefix"]]
        return argv, []
    raise ValueError("unsupported_template_kind")


def _emit(obj: dict[str, Any]) -> None:
    sys.stdout.buffer.write((json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8"))
    sys.stdout.buffer.flush()


def _drain_stream(stream, buf: bytearray) -> None:
    while True:
        chunk = stream.read(4096)
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > MAX_TAIL_BYTES:
            del buf[: len(buf) - MAX_TAIL_BYTES]


def main() -> int:
    parser = argparse.ArgumentParser(description="Gemini Bridge restricted remote task dispatcher")
    parser.add_argument("--config", type=Path, required=True)
    args = parser.parse_args()
    cfg = json.loads(args.config.read_text(encoding="utf-8"))
    is_windows = sys.platform == "win32"
    roots = {k: Path(v) for k, v in cfg.get("roots", {}).items()}
    templates = cfg.get("templates", {})

    raw = sys.stdin.buffer.readline(MAX_REQUEST_BYTES + 1)
    if not raw or len(raw) > MAX_REQUEST_BYTES:
        _emit({"ok": False, "error": "invalid_request"})
        return 2
    try:
        req = json.loads(raw.decode("utf-8"))
    except ValueError:
        _emit({"ok": False, "error": "invalid_json"})
        return 2
    if not isinstance(req, dict) or req.get("version") != 1:
        _emit({"ok": False, "error": "invalid_version"})
        return 2
    disp_id = req.get("dispatcher_id")
    if disp_id == "__ping__":
        _emit({
            "ok": True,
            "os": platform.system().lower(),
            "python": platform.python_version(),
            "templates": sorted(templates.keys()),
        })
        return 0
    tpl = templates.get(disp_id)
    if not isinstance(tpl, dict):
        _emit({"ok": False, "error": "unknown_dispatcher_id"})
        return 3
    params = req.get("params") or {}
    if not isinstance(params, dict):
        _emit({"ok": False, "error": "invalid_params"})
        return 4
    timeout_s = min(int(req.get("timeout_seconds", tpl.get("timeout_seconds", 180))), int(tpl.get("timeout_seconds", 180)))
    try:
        argv, artifacts = _build_argv(tpl, params, roots, is_windows)
    except (KeyError, ValueError, OSError) as exc:
        _emit({"ok": False, "error": f"bad_params:{exc}"})
        return 5

    job = _Win32Job()
    started = time.monotonic()
    cancel_reason: list[str] = []
    lock = threading.Lock()
    popen_kwargs: dict[str, Any] = dict(
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
    )
    if is_windows:
        # CREATE_NEW_PROCESS_GROUP = 0x200
        popen_kwargs["creationflags"] = 0x200
    else:
        popen_kwargs["start_new_session"] = True
    try:
        proc = subprocess.Popen(argv, **popen_kwargs)
    except OSError as exc:
        job.terminate_and_close()
        _emit({"ok": False, "error": f"spawn_failed:{type(exc).__name__}:{exc}"})
        return 6
    try:
        job.assign(proc.pid)
    except OSError:
        _kill_proc_tree(proc, job)
        proc.wait(timeout=5)
        _emit({"ok": False, "error": "job_object_assign_failed"})
        return 6

    out_buf, err_buf = bytearray(), bytearray()
    t_out = threading.Thread(target=_drain_stream, args=(proc.stdout, out_buf), daemon=True)
    t_err = threading.Thread(target=_drain_stream, args=(proc.stderr, err_buf), daemon=True)
    t_out.start()
    t_err.start()
    finished = threading.Event()

    def watch_stdin() -> None:
        while not finished.is_set():
            try:
                data = sys.stdin.buffer.read(4096)
            except Exception:
                data = b""
            if not data:
                if not finished.is_set():
                    with lock:
                        if not cancel_reason:
                            cancel_reason.append("disconnect")
                    _kill_proc_tree(proc, job)
                break

    watcher = threading.Thread(target=watch_stdin, daemon=True)
    watcher.start()
    timed_out = False
    try:
        exit_code = proc.wait(timeout=max(1, timeout_s))
    except subprocess.TimeoutExpired:
        timed_out = True
        with lock:
            if not cancel_reason:
                cancel_reason.append("timeout")
        _kill_proc_tree(proc, job)
        exit_code = proc.wait(timeout=5)
    finally:
        finished.set()
        job.terminate_and_close()
    t_out.join(timeout=2)
    t_err.join(timeout=2)
    _emit({
        "ok": exit_code == 0 and not timed_out and not cancel_reason,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "cancelled_reason": cancel_reason[0] if cancel_reason else None,
        "stdout_tail": out_buf.decode("utf-8", errors="replace"),
        "stderr_tail": err_buf.decode("utf-8", errors="replace"),
        "artifacts": artifacts,
        "duration_ms": round((time.monotonic() - started) * 1000, 1),
    })
    return 0 if (exit_code == 0 and not timed_out and not cancel_reason) else 1


if __name__ == "__main__":
    raise SystemExit(main())
