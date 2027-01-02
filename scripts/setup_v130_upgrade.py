#!/usr/bin/env python3
"""Install a fresh offline v1.3.0 prefix beside previous versions. Never reconfigure a client."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile

BASE = Path(__file__).resolve().parent
VERSION = "1.3.0"
NAME = f"gemini-bridge-local-v{VERSION}"
DEFAULT_PREFIX = Path.home() / ".local/share" / NAME
OLD_PREFIX = Path.home() / ".local/share/gemini-bridge-local-v0.9.0"
V100_PREFIX = Path.home() / ".local/share/gemini-bridge-local-v1.0.0"
V110_PREFIX = Path.home() / ".local/share/gemini-bridge-local-v1.1.0"
V120_PREFIX = Path.home() / ".local/share/gemini-bridge-local-v1.2.0"
DIST = BASE / "dist"
ZIP = DIST / (NAME + "-macos.zip")
APP = DIST / "Gemini Bridge Manager.app"
INSTALLED_APP = "Gemini Bridge Manager 1.3.0.app"
BINARY = Path("Contents/MacOS/GeminiBridgeManager")
LABEL = "com.geminibridge.local.v130.daemon"


def run(*cmd):
    env = dict(os.environ, UV_OFFLINE="1", UV_PYTHON_DOWNLOADS="never", PYTHONDONTWRITEBYTECODE="1")
    proc = subprocess.run(cmd, text=True, capture_output=True, timeout=240, env=env)
    if proc.returncode:
        raise RuntimeError((proc.stderr or proc.stdout or "Operation failed").strip()[-1800:])
    return proc.stdout.strip()


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def app_manifest(app):
    paths = sorted(app.rglob("*"))
    if app.is_symlink() or any(p.is_symlink() for p in paths):
        raise ValueError("Refusing links in the Manager app.")
    return "".join(f"{digest(path)}  {app.name}/{path.relative_to(app).as_posix()}\n"
                   for path in paths if path.is_file())


def verify_app(app, *, checksum=False):
    run("/usr/bin/codesign", "--verify", "--strict", app)
    info = plistlib.loads((app / "Contents/Info.plist").read_bytes())
    if (info.get("CFBundleShortVersionString") != VERSION or info.get("CFBundleVersion") != VERSION
            or info.get("CFBundleIdentifier") != "local.gemini-bridge.manager.v130"
            or info.get("CFBundleExecutable") != BINARY.name
            or not info.get("NSLocalNetworkUsageDescription")):
        raise ValueError("Unexpected Manager app identity.")
    manifest = app_manifest(app)
    if checksum and manifest != app.with_suffix(".app.sha256").read_text():
        raise ValueError("Unexpected Manager files.")
    return dict(app_binary_sha256=digest(app / BINARY),
                app_manifest_sha256=hashlib.sha256(manifest.encode()).hexdigest())


def verified_zip(archive=ZIP):
    checksum = digest(archive)
    if archive.with_suffix(".zip.sha256").read_text() != f"{checksum}  {archive.name}\n":
        raise ValueError("Release ZIP checksum mismatch.")
    with zipfile.ZipFile(archive) as z:
        names = z.namelist()
        if (z.testzip() or not 1 < len(names) <= 513 or len(names) != len(set(names))
                or sum(i.file_size for i in z.infolist()) > 160 << 20):
            raise ValueError("Invalid ZIP.")
        for info in z.infolist():
            name = info.filename
            if (not name.startswith(NAME + "/") or ".." in Path(name).parts or Path(name).as_posix() != name
                    or info.file_size > 8 << 20 or not stat.S_ISREG(info.external_attr >> 16)):
                raise ValueError("Unsafe ZIP entry.")
        manifest = z.read(NAME + "/SHA256SUMS")
        if len(manifest) > 131072:
            raise ValueError("Oversized checksum manifest.")
        listed = set()
        for row in manifest.decode("ascii").splitlines():
            expected, rel = row.split("  ", 1)
            name = NAME + "/" + rel
            if name in listed or expected != hashlib.sha256(z.read(name)).hexdigest():
                raise ValueError("ZIP member checksum mismatch.")
            listed.add(name)
        if listed != set(names) - {NAME + "/SHA256SUMS"}:
            raise ValueError("Incomplete checksum manifest.")
    return checksum


def _escape_ere(text: str) -> str:
    return re.sub(r"([.^$*+?{}\[\]|()\\])", r"\\\1", text)


def deploy_app(target, *, replace=False):
    target.parent.mkdir(parents=True, exist_ok=True)
    if os.path.lexists(target):
        if target.is_symlink():
            raise ValueError("Refusing to replace a symlinked Manager app.")
        if not replace:
            raise ValueError("The versioned Manager already exists. Use --skip-app to leave it in place.")
        running = subprocess.run(["/usr/bin/pgrep", "-f", _escape_ere(str(target / BINARY))],
                                 capture_output=True, text=True, timeout=5)
        if running.returncode == 0 and running.stdout.strip():
            raise ValueError("Quit the running Gemini Bridge Manager before replacing it.")
    with tempfile.TemporaryDirectory(dir=target.parent, prefix=".gb130-stage-") as tmp:
        stage = Path(tmp) / APP.name
        backup = Path(tmp) / "previous.app"
        run("/usr/bin/ditto", APP, stage)
        verify_app(stage)
        if app_manifest(stage) != app_manifest(APP):
            raise ValueError("Staged app mismatch.")
        moved_old = False
        if replace and os.path.lexists(target):
            target.rename(backup)
            moved_old = True
        try:
            stage.rename(target)
            verify_app(target)
        except BaseException:
            if moved_old and backup.exists() and not os.path.lexists(target):
                backup.rename(target)
            raise
    lsreg = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"
    if os.path.exists(lsreg):
        subprocess.run([lsreg, "-f", str(target)], capture_output=True, timeout=15)


def workspace(value):
    name, sep, raw = value.partition("=")
    if not sep or not raw or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", name):
        raise argparse.ArgumentTypeError("Use NAME=PATH with an ASCII identifier.")
    return name, Path(raw).expanduser().resolve()


def preview_v090(workspaces, old, prefix, entries):
    projects, default = workspaces.legacy_projects(old)
    if default is not None and default not in projects:
        raise ValueError("Unknown default workspace")
    for name, item in projects.items():
        access = ("workspace" if item.get("editable") is True else "read_only")
        path = Path(item["root"])
        if not path.is_absolute():
            raise ValueError("Legacy workspace must have an absolute root.")
        row = workspaces._entry(prefix / "state", entries, name, path, access, item.get("label", ""))
        previous = item.get("root_identity")
        if previous and not workspaces.storage.same_workspace_identity(
                previous, path, allow_list=True, allow_legacy_dev=True):
            raise ValueError("Legacy root identity changed for " + name)
        entries[name] = row
    return default


def make_plan(args):
    sys.path.insert(0, str(BASE / "src/backend"))
    from gemini_bridge import local_workspaces as workspaces
    prefix = args.prefix.expanduser()
    if (not prefix.is_absolute() or os.path.lexists(prefix) or ":" in str(prefix)
            or any(ord(c) < 32 for c in str(prefix))):
        raise ValueError("Choose a fresh absolute --prefix.")
    prefix = prefix.resolve()
    for folder in [prefix, *prefix.parents]:
        if ((folder / ".local-rc").exists() or folder.name.casefold().startswith(
                ("gemini-bridge-local-v0.", "gemini-bridge-local-v1.0.", "gemini-bridge-local-v1.1.",
                 "gemini-bridge-local-v1.2."))):
            raise ValueError("Existing installations must remain separate.")
    if not shutil.which("uv", path=os.environ.get("PATH", "") + os.pathsep + str(Path.home() / ".local/bin")):
        raise ValueError("Install uv and Python 3.12 first.")
    apps_dir = args.apps_dir.expanduser().resolve()
    target = apps_dir / (APP.name if args.replace_app else INSTALLED_APP)
    if not args.skip_app and os.path.lexists(target):
        if target.is_symlink():
            raise ValueError("Refusing to replace a symlinked Manager app.")
        if not args.replace_app:
            raise ValueError("Versioned Manager already exists. Use --skip-app.")
        running = subprocess.run(["/usr/bin/pgrep", "-f", _escape_ere(str(target / BINARY))],
                                 capture_output=True, text=True, timeout=5)
        if running.returncode == 0 and running.stdout.strip():
            raise ValueError("Quit the running Gemini Bridge Manager before replacing it.")
    warnings = []
    if not args.skip_app and not args.replace_app and os.path.lexists(apps_dir / APP.name):
        warnings.append(f"Existing {apps_dir / APP.name} remains installed; pass --replace-app to replace it.")
    if os.path.lexists(Path.home() / "Library/LaunchAgents/com.geminibridge.local.v120.daemon.plist"):
        warnings.append("v1.2.0 LaunchAgent is still installed side-by-side.")
    if os.path.lexists(Path.home() / "Library/LaunchAgents/com.geminibridge.local.v110.daemon.plist"):
        warnings.append("v1.1.0 LaunchAgent is still installed side-by-side.")
    v120_net = (args.import_from_v120.expanduser().resolve() / "state/network-env.json"
                if args.import_from_v120 else None)
    if v120_net and v120_net.is_file() and v120_net.stat().st_size > 2:
        try:
            if json.loads(v120_net.read_text()):
                warnings.append("v1.2.0 has configured network-env.json; reconfigure proxy in v1.3.0 if needed.")
        except (OSError, ValueError):
            warnings.append("v1.2.0 has network-env.json; verify proxy settings in v1.3.0.")
    v110_net = (args.import_from_v110.expanduser().resolve() / "state/network-env.json"
                if args.import_from_v110 else None)
    if v110_net and v110_net.is_file() and v110_net.stat().st_size > 2:
        try:
            net_doc = json.loads(v110_net.read_text())
            if net_doc:
                warnings.append("v1.1.0 has configured network-env.json; reconfigure proxy in v1.3.0 if needed.")
        except (OSError, ValueError):
            warnings.append("v1.1.0 has network-env.json; verify proxy settings in v1.3.0.")
    if not re.fullmatch(re.escape(LABEL) + r"(?:\.test\.[a-f0-9]{12,32})?", args.daemon_label):
        raise ValueError("Invalid launch label")
    if args.daemon and os.path.lexists(Path.home() / "Library/LaunchAgents" / (args.daemon_label + ".plist")):
        raise ValueError("A v1.3.0 LaunchAgent already exists. Check its owner before proceeding.")
    entries, default = {}, None
    mig = args.import_from_v120 or args.import_from_v110 or args.import_from_v100 or args.import_from_v090
    if mig:
        old = mig.expanduser().resolve(strict=True)
        if prefix.is_relative_to(old) or (not args.skip_app and target.is_relative_to(old)):
            raise ValueError("Refusing to write into a previous installation.")
        if args.import_from_v120:
            _, default = workspaces.plan_v120(prefix / "state", entries, old)
        elif args.import_from_v110:
            _, default = workspaces.plan_v110(prefix / "state", entries, old)
        elif args.import_from_v100:
            _, default = workspaces.plan_v100(prefix / "state", entries, old)
        else:
            default = preview_v090(workspaces, old, prefix, entries)
    for name, root in args.workspace:
        entries[name] = workspaces._entry(prefix / "state", entries, name, root, "workspace")
        if len(entries) == 1:
            default = name
    if not args.skip_app:
        verify_app(APP, checksum=True)
    return dict(version=VERSION, dry_run=args.dry_run, offline=True, prefix=str(prefix),
                zip_sha256=verified_zip(), manager=None if args.skip_app else str(target),
                replace_app=bool(args.replace_app),
                warnings=warnings,
                import_from_v120=str(args.import_from_v120) if args.import_from_v120 else None,
                import_from_v110=str(args.import_from_v110) if args.import_from_v110 else None,
                import_from_v100=str(args.import_from_v100) if args.import_from_v100 else None,
                import_from_v090=str(args.import_from_v090) if args.import_from_v090 else None,
                workspaces=[{k: row[k] for k in ("name", "root", "access")} for row in entries.values()],
                default=default, daemon=args.daemon, dcc_3d=args.enable_dcc_3d,
                gemini=str(prefix / "gemini"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", type=Path, default=DEFAULT_PREFIX)
    parser.add_argument("--apps-dir", type=Path, default=Path.home() / "Applications")
    parser.add_argument("--dry-run", action="store_true")
    migrations = parser.add_mutually_exclusive_group()
    migrations.add_argument("--import-from-v120", metavar="PREFIX", type=Path, nargs="?", const=V120_PREFIX)
    migrations.add_argument("--import-from-v110", metavar="PREFIX", type=Path, nargs="?", const=V110_PREFIX)
    migrations.add_argument("--import-from-v100", metavar="PREFIX", type=Path, nargs="?", const=V100_PREFIX)
    migrations.add_argument("--import-from-v090", metavar="PREFIX", type=Path, nargs="?", const=OLD_PREFIX)
    parser.add_argument("--workspace", action="append", type=workspace, default=[], metavar="NAME=PATH",
                        help="Register this trusted workspace for read, write and sandboxed execution")
    parser.add_argument("--enable-dcc-3d", action="store_true")
    parser.add_argument("--skip-app", action="store_true")
    parser.add_argument("--replace-app", action="store_true",
                        help="Atomically replace ~/Applications/Gemini Bridge Manager.app instead of installing versioned copy")
    parser.add_argument("--daemon-label", default=LABEL, help=argparse.SUPPRESS)
    parser.add_argument("--daemon", action="store_true", help="Install and start the new v1.3.0 Aqua LaunchAgent")
    args = parser.parse_args()
    os.umask(0o077)
    plan = make_plan(args)
    if args.dry_run:
        print(json.dumps(plan, ensure_ascii=False, indent=2))
        return
    prefix = Path(plan["prefix"])
    bridge = prefix / "bridge"
    with tempfile.TemporaryDirectory(prefix="gb130-install-") as tmp:
        if verified_zip() != plan["zip_sha256"]:
            raise ValueError("Release ZIP changed before extraction.")
        with zipfile.ZipFile(ZIP) as archive:
            archive.extractall(tmp)
        run(sys.executable, "-IB", Path(tmp) / NAME / "scripts/install-local.py", "--offline", "--prefix", prefix)
    if args.import_from_v120:
        run(bridge, "import-v120", args.import_from_v120, "--json")
    if args.import_from_v110:
        run(bridge, "import-v110", args.import_from_v110, "--json")
    if args.import_from_v100:
        run(bridge, "import-v100", args.import_from_v100, "--json")
    if args.import_from_v090:
        run(bridge, "import-v090", args.import_from_v090, "--json")
    for name, root in args.workspace:
        run(bridge, "workspace", "add", root, "--name", name, "--access", "workspace", "--json")
    if args.enable_dcc_3d:
        run(bridge, "module", "enable", "dcc_3d", "--json")
    if not args.skip_app:
        deploy_app(Path(plan["manager"]), replace=args.replace_app)
    run(bridge, "enable")
    if args.daemon:
        run(bridge, "daemon", "install", "--label", args.daemon_label, "--json")
        status = json.loads(run(bridge, "daemon", "start", "--label", args.daemon_label, "--json"))
        if not (status["alive"] and status["aqua_session"]):
            raise RuntimeError("Aqua daemon not ready.")
    print(json.dumps(dict(plan, doctor=json.loads(run(bridge, "doctor", "--json")),
                          client_config=json.loads(run(bridge, "client-config", "--json"))),
                     ensure_ascii=False, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, RuntimeError, OSError, zipfile.BadZipFile, subprocess.SubprocessError) as exc:
        sys.exit(f"Offline setup failed: {exc}")
