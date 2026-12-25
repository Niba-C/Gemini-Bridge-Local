#!/usr/bin/env python3
"""Prepare isolated live macOS side-by-side install for Gemini Bridge Local v0.8.1 + Manager App.

Does NOT modify v0.8.0 / v0.7.0 installs or any files inside registered user repositories.
"""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

BASE_DIR = Path(__file__).resolve().parent.parent
HOME = Path.home()
SRC_DIR = BASE_DIR / "src"
DIST_DIR = BASE_DIR / "dist"
ZIP_PATH = DIST_DIR / "gemini-bridge-local-v0.8.1-macos.zip"
SHA_PATH = DIST_DIR / "gemini-bridge-local-v0.8.1-macos.zip.sha256"
APP_SRC = DIST_DIR / "Gemini Bridge Manager.app"
UV_CACHE = BASE_DIR / "vendor" / "uv-offline-cache"

DEFAULT_PYTHON_BIN = HOME / ".local/bin/python3.12"
PYTHON_BIN = DEFAULT_PYTHON_BIN if DEFAULT_PYTHON_BIN.exists() else Path(sys.executable)
DEFAULT_INSTALL_PREFIX = HOME / ".local/share/gemini-bridge-local-v0.8.1"
DEFAULT_APPS_DIR = HOME / "Applications"


def run(cmd: list[str], *, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, env=env, text=True, capture_output=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def verify_zip() -> str:
    expected = SHA_PATH.read_text(encoding="utf-8").strip().split()[0]
    actual = hashlib.sha256(ZIP_PATH.read_bytes()).hexdigest()
    if actual != expected:
        raise RuntimeError(f"ZIP SHA-256 mismatch: {actual} != {expected}")
    return actual


def parse_project_arg(raw: str) -> tuple[str, Path]:
    if "=" not in raw:
        raise argparse.ArgumentTypeError(f"Expected NAME=PATH, got: {raw!r}")
    name, path_str = raw.split("=", 1)
    name = name.strip()
    path = Path(path_str).expanduser()
    if not name:
        raise argparse.ArgumentTypeError(f"Project name cannot be empty in: {raw!r}")
    return name, path


def build_install_env() -> dict[str, str]:
    env = {
        **os.environ,
        "UV_PYTHON": str(PYTHON_BIN),
    }
    if UV_CACHE.is_dir():
        env["UV_CACHE_DIR"] = str(UV_CACHE)
    return env


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Install Gemini Bridge Local v0.8.1 side-by-side and optionally register projects and install the Manager App."
    )
    parser.add_argument(
        "--prefix",
        type=Path,
        default=DEFAULT_INSTALL_PREFIX,
        help=f"Target installation prefix (default: {DEFAULT_INSTALL_PREFIX})",
    )
    parser.add_argument(
        "--apps-dir",
        type=Path,
        default=DEFAULT_APPS_DIR,
        help=f"Target directory for Gemini Bridge Manager.app (default: {DEFAULT_APPS_DIR})",
    )
    parser.add_argument(
        "--project",
        action="append",
        type=parse_project_arg,
        default=[],
        metavar="NAME=PATH",
        help="Optional project to register with --edit --scan-tasks (repeatable).",
    )
    parser.add_argument(
        "--default-project",
        default=None,
        metavar="NAME",
        help="Mark the matching registered project as default.",
    )
    parser.add_argument(
        "--skip-app",
        action="store_true",
        help="Skip copying Gemini Bridge Manager.app into --apps-dir.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    install_prefix = args.prefix.expanduser()
    apps_dir = args.apps_dir.expanduser()
    app_dst = apps_dir / "Gemini Bridge Manager.app"
    install_env = build_install_env()

    if not install_prefix.exists():
        if ZIP_PATH.is_file() and SHA_PATH.is_file():
            digest = verify_zip()
            print(f"ZIP verified: {digest}")
            with tempfile.TemporaryDirectory(prefix="gbl-081-pkg-") as td:
                extract_dir = Path(td)
                with zipfile.ZipFile(ZIP_PATH) as zf:
                    zf.extractall(extract_dir)
                pkg_root = extract_dir / "gemini-bridge-local-v0.8.1"
                run(
                    ["python3", "-IB", str(pkg_root / "scripts/install-local.py"), "--prefix", str(install_prefix)],
                    env=install_env,
                )
        elif (SRC_DIR / "scripts/install-local.py").is_file():
            print("Release ZIP not found; installing directly from source tree.")
            run(
                ["python3", "-IB", str(SRC_DIR / "scripts/install-local.py"), "--prefix", str(install_prefix)],
                env=install_env,
            )
        else:
            raise RuntimeError(f"Neither release ZIP ({ZIP_PATH}) nor source installer ({SRC_DIR / 'scripts/install-local.py'}) was found.")
        print(f"Installed v0.8.1 to {install_prefix}")
    else:
        print(f"Already installed at {install_prefix}; skipping reinstall.")

    bridge = install_prefix / "bridge"
    if args.project:
        existing_out = run([str(bridge), "projects"]).stdout
        registered_any = False
        for name, path in args.project:
            if not path.is_dir():
                print(f"Skipping missing repo: {path}")
                continue
            if f'"{name}"' in existing_out:
                print(f"Project already registered: {name}")
                registered_any = True
                continue
            cmd = [str(bridge), "add", str(path), "--name", name, "--edit", "--scan-tasks"]
            if args.default_project and name == args.default_project:
                cmd.append("--default")
            res = run(cmd)
            print(f"Registered {name}:\n{res.stdout.strip()}")
            registered_any = True

        if registered_any:
            run([str(bridge), "enable"])
            print("Bridge v0.8.1 enabled.")

    if args.skip_app:
        print("Skipping Manager App installation (--skip-app).")
        return

    if not APP_SRC.is_dir():
        print(
            f"Built Manager App not found at {APP_SRC}.\n"
            f"To build it on Apple Silicon macOS, run:\n"
            f'  /bin/bash "{BASE_DIR / "manager-app/Scripts/build-mac.sh"}" "{app_dst}"'
        )
        return

    if app_dst.exists():
        run(["rm", "-rf", str(app_dst)])
    apps_dir.mkdir(parents=True, exist_ok=True)
    run(["ditto", str(APP_SRC), str(app_dst)])
    run(["/usr/bin/codesign", "--verify", "--strict", str(app_dst)])
    lsreg = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"
    run([lsreg, "-f", str(app_dst)])
    run(["touch", str(app_dst)])
    print(f"Installed Manager App to {app_dst}")


if __name__ == "__main__":
    main()
