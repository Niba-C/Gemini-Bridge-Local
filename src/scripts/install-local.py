"""Install Gemini Bridge Local 1.3.0 (offline host agent)."""
import argparse
import ast
import ctypes
import json
from hashlib import sha256
import os
from pathlib import Path
import shlex
import stat
import shutil
import struct
import subprocess
import sys
import uuid
import tempfile
from contextlib import contextmanager

HERE = Path(__file__).resolve().parent
LOCAL_VERSION = "1.3.0"
MARKER = f"gemini-bridge-local/{LOCAL_VERSION}/1\n"
LEGACY_DEFAULTS = {
    "gemini-bridge-local-v1.2.0",
    "gemini-bridge-local-v1.1.0",
    "gemini-bridge-local-v1.0.0",
    "gemini-bridge-local-v0.1.1",
    "gemini-bridge-local-v0.2.0",
    "gemini-bridge-local-v0.3.0-d1",
    "gemini-bridge-local-v0.3.0",
    "gemini-bridge-local-v0.3.0-a-canary",
    "gemini-bridge-local-v0.4.0-dev",
    "gemini-bridge-local-v0.4.0-rc1",
    "gemini-bridge-local-v0.5.0-dev",
    "gemini-bridge-local-v0.5.0",
    "gemini-bridge-local-v0.6.0",
    "gemini-bridge-local-v0.6.1",
    "gemini-bridge-local-v0.7.0",
    "gemini-bridge-local-v0.8.0", "gemini-bridge-local-v0.8.1", "gemini-bridge-local-v0.9.0",
}


def write_new(path, text, mode):
    with path.open("x", encoding="utf-8") as stream:
        stream.write(text)
    path.chmod(mode)


def verify_packaged_files():
    """Check an extracted release's file set, not the authenticity of the ZIP."""
    root = HERE.parent
    manifest = root / "SHA256SUMS"
    if not os.path.lexists(manifest):
        if root.name.startswith("gemini-bridge-local-v") or (root / "offline").exists():
            raise ValueError("The extracted Local package must include SHA256SUMS.")
        return  # Isolated source-copy development fixtures, not a package.
    try:
        if manifest.is_symlink() or not manifest.is_file() or manifest.stat().st_size > 131072:
            raise ValueError
        listed = set()
        rows = manifest.read_text(encoding="ascii").splitlines()
        if not 1 <= len(rows) <= 512:
            raise ValueError
        for row in rows:
            expected, name = row.split("  ", 1)
            path = root / name
            if (not name or not path.is_relative_to(root) or path.resolve() != path or
                    not path.is_file() or name in listed or path.stat().st_size > 8 * 1024 * 1024 or
                    len(expected) != 64 or sha256(path.read_bytes()).hexdigest() != expected):
                raise ValueError
            listed.add(name)
        # In particular, reject a Python module slipped in alongside the
        # manifest, since installation automatically copies package modules.
        modules = {p.relative_to(root).as_posix() for p in (root / "backend/gemini_bridge").rglob("*.py")}
        required = modules | {"scripts/install-local.py", "scripts/requirements-local.txt",
                              "backend/gemini_bridge/local_rc.py"}
        files = {p.relative_to(root).as_posix() for p in root.rglob("*")
                 if p.is_file() and p.name not in {"SHA256SUMS", ".DS_Store"}}
        required.update({"scripts/offline_cache.py", "offline/cache-000.bin"})
        if (not required <= listed or files != listed or any(p.is_symlink() for p in root.rglob("*"))):
            raise ValueError
    except (OSError, UnicodeError, ValueError):
        raise ValueError("Local package files do not match SHA256SUMS; use a clean verified ZIP.") from None


def verify_source_version():
    source = HERE.parent / "backend/gemini_bridge/local_rc.py"
    if source.is_symlink():
        raise ValueError("Expected a regular Local release source file.")
    try:
        tree = ast.parse(source.read_text(encoding="utf-8"))
    except (OSError, SyntaxError, UnicodeError):
        raise ValueError("Local release metadata could not be verified.") from None
    values = [node.value.value for node in tree.body if isinstance(node, ast.Assign)
              and isinstance(node.value, ast.Constant)
              and any(isinstance(t, ast.Name) and t.id == "LOCAL_VERSION" for t in node.targets)]
    if values != [LOCAL_VERSION]:
        raise ValueError(f"Local release version mismatch; use the verified {LOCAL_VERSION} source package.")


@contextmanager
def offline_env():
    env = dict(os.environ, UV_OFFLINE="1", UV_PYTHON_DOWNLOADS="never", UV_NO_PROGRESS="1")
    offline = HERE.parent / "offline"
    if offline.is_dir():
        sys.path.insert(0, str(HERE))
        from offline_cache import unpack
        with tempfile.TemporaryDirectory(prefix="gb130-offline-") as folder:
            cache = Path(folder).resolve()
            unpack(offline, cache)
            yield dict(env, UV_CACHE_DIR=str(cache))
    elif "UV_CACHE_DIR" in env:
        yield env
    else:
        with tempfile.TemporaryDirectory(prefix="gb130-dev-cache-") as folder:
            cache = Path(folder)/"cache"
            shutil.copytree(HERE.parents[1]/"vendor/uv-offline-cache", cache, symlinks=True)
            yield dict(env, UV_CACHE_DIR=str(cache))


def _path_identity(path):
    st = Path(path).lstat()
    vol = st.st_dev
    if sys.platform == "darwin":
        try:
            class _AttrList(ctypes.Structure):
                _fields_ = [
                    ("bitmapcount", ctypes.c_uint16),
                    ("reserved", ctypes.c_uint16),
                    ("commonattr", ctypes.c_uint32),
                    ("volattr", ctypes.c_uint32),
                    ("dirattr", ctypes.c_uint32),
                    ("fileattr", ctypes.c_uint32),
                    ("forkattr", ctypes.c_uint32),
                ]
            libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
            attrs = _AttrList(5, 0, 0, 0x80040000, 0, 0, 0)
            buf = ctypes.create_string_buffer(64)
            if libc.getattrlist(os.fsencode(path), ctypes.byref(attrs), buf, 64, 1) == 0:
                if struct.unpack_from("I", buf, 0)[0] >= 20:
                    raw = buf.raw[4:20]
                    if any(raw):
                        vol = str(uuid.UUID(bytes=raw))
        except (OSError, AttributeError, ValueError, struct.error):
            pass
    return [vol, st.st_ino]


def install(prefix):
    verify_packaged_files()
    verify_source_version()
    uv = shutil.which("uv", path=os.environ.get("PATH", "") + os.pathsep + str(Path.home()/".local/bin"))
    if not uv:
        raise ValueError("Install uv and Python 3.12 first.")
    if not prefix.is_absolute() or any(ord(c) < 32 for c in str(prefix)):
        raise ValueError("Choose an absolute installation directory without control characters.")
    if prefix.is_symlink():
        raise ValueError("The installation directory cannot be a link.")
    root = prefix.resolve()
    # Check both the spelling selected by the owner and its resolved location.
    # An ancestor symlink must not hide a prior default or a marked custom prefix.
    ancestors = (*prefix.parents, *root.parents)
    if (any(p.name.casefold() in LEGACY_DEFAULTS for p in (prefix, root, *ancestors))
            or any(os.path.lexists(parent / ".local-rc") for parent in ancestors)):
        raise ValueError(f"Choose a separate {LOCAL_VERSION} install directory; do not nest it in an existing bridge.")
    if ":" in str(root):
        raise ValueError("Choose a path without the Python search-path separator ':'.")
    runtime, state = root / "runtime", root / "state"
    marker = root / ".local-rc"
    if not root.exists():
        root.mkdir(parents=True, mode=0o700)
        write_new(marker, MARKER, 0o600)
        state.mkdir(mode=0o700)
        write_new(state / "projects.json", '{"default":null,"projects":{}}\n', 0o600)
        write_new(state / "workspace-mode.json", json.dumps({
            "format": 1, "version": LOCAL_VERSION, "installation": uuid.uuid4().hex,
            "prefix_identity": _path_identity(root),
            "state_identity": _path_identity(state),
            "mode": "unselected", "registration": None,
        }) + "\n", 0o600)
    elif (
        not root.is_dir() or root.stat().st_uid != os.getuid() or root.stat().st_mode & 0o077
        or marker.is_symlink() or not marker.is_file() or marker.read_text() != MARKER
        or state.is_symlink() or not state.is_dir() or state.stat().st_uid != os.getuid()
        or state.stat().st_mode & 0o077
        or any(os.path.lexists(p) for p in (runtime, root / "bridge", root / "gemini", state / "enabled"))
    ):
        raise ValueError("Refusing an existing install or foreign directory. Choose a fresh --prefix.")
    # Stage-0 development and older prefixes never silently acquire a mode.
    # Reject missing/foreign identity before creating a runtime or changing state.
    identity_path = state / "workspace-mode.json"
    try:
        info = identity_path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_nlink != 1 or not 0 < info.st_size <= 8192):
            raise ValueError
        identity = json.loads(identity_path.read_text(encoding="utf-8"))
        if (identity["format"] != 1 or identity["version"] != LOCAL_VERSION
                or identity["prefix_identity"] != _path_identity(root)
                or identity["state_identity"] != _path_identity(state)):
            raise ValueError
    except (OSError, ValueError, KeyError, TypeError):
        raise ValueError("No matching installation identity. Choose a new --prefix.") from None
    # Never update a live environment in-place or link files back into the source checkout.
    runtime.mkdir(mode=0o700)
    created = []
    try:
        opts = [uv, "--no-config", "--no-python-downloads"]
        opts.append("--offline")
        with offline_env() as env:
            subprocess.run([*opts, "venv", "--no-project", "--python", "3.12", str(runtime)], check=True, env=env)
            py = runtime / "bin/python"
            subprocess.run([*opts, "pip", "sync", "--python", str(py), "--require-hashes",
                            "--only-binary", ":all:", "--compile-bytecode", "--link-mode", "copy", str(HERE / "requirements-local.txt")],
                           check=True, env=env)
        site = Path(subprocess.check_output([str(py), "-IB", "-c",
                    "import sysconfig; print(sysconfig.get_path('purelib'))"], text=True).strip())
        if not site.resolve().is_relative_to(runtime):
            raise ValueError("Unexpected Python package destination.")
        source = HERE.parent / "backend/gemini_bridge"
        for item in source.rglob("*.py"):
            if item.is_symlink() or not item.resolve().is_relative_to(source):
                raise ValueError("Unexpected linked source file.")
            dest = site / "gemini_bridge" / item.relative_to(source)
            dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            shutil.copyfile(item, dest)
        subprocess.run([str(py), "-IB", "-c",
                        "from gemini_bridge import local_rc, local_agent_mcp, local_host_daemon; "
                        "import sys; "
                        "sys.exit('Local release mismatch') if local_rc.LOCAL_VERSION != sys.argv[1] else None; "
                        "local_rc.initialize_install(); local_rc.check_install()", LOCAL_VERSION], check=True)
        base = "#!/bin/sh\numask 077\n"
        invocation = "exec " + shlex.quote(str(py)) + " -IB -m gemini_bridge.local_rc "
        for name, script in (
            ("bridge", invocation + 'owner "$@"\n'),
            ("gemini", invocation + 'stdio "$@"\n'),
        ):
            write_new(root / name, base + script, 0o700)
            created.append(root / name)
    except BaseException:
        for launcher in created:
            launcher.unlink()
        runtime.rename(root / ("incomplete-" + uuid.uuid4().hex))
        raise
    print("Installed (disabled). Register a workspace, then enable:")
    print(shlex.quote(str(root / "bridge")), "--help")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", type=Path, default=Path.home() / ".local/share" / f"gemini-bridge-local-v{LOCAL_VERSION}")
    parser.add_argument("--offline", action="store_true", help="require the local hashed wheel cache (default)")
    args = parser.parse_args()
    if sys.platform != "darwin" or os.uname().machine != "arm64":
        parser.error("This offline package targets Apple Silicon macOS.")
    os.umask(0o077)
    try:
        install(args.prefix.expanduser())
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"Local install failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
