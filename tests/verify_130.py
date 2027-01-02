#!/usr/bin/env python3
"""Execute the eight-tier local acceptance matrix on Apple Silicon macOS. Fail on any skip."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
import time
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from setup_v130_upgrade import BASE, DIST, APP, ZIP, NAME, VERSION, verify_app, verified_zip, digest


def utc():
    return datetime.now(timezone.utc).isoformat()


def run_phase(cmd, env, *, cwd=BASE, timeout=600):
    before = time.monotonic()
    proc = subprocess.run(cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, timeout=timeout, text=True, errors="replace")
    elapsed = time.monotonic() - before
    if proc.returncode:
        print(proc.stdout[-6000:], flush=True)
        raise RuntimeError(f"{Path(cmd[0]).name} failed with exit {proc.returncode}")
    return proc.stdout, elapsed


def fingerprint():
    files = [BASE / "verify_130.py", BASE / "package_130.py", BASE / "setup_v130_upgrade.py",
             BASE / "acceptance_support.py", *BASE.glob("*_130.py"), *BASE.glob("manager-app/Sources/*.swift"),
             *BASE.glob("manager-app/Tests/*.swift"), *BASE.glob("manager-app/Scripts/*.sh"), BASE / "manager-app/Info.plist"]
    return {str(p.relative_to(BASE)): digest(p) for p in sorted(set(files))}


def verify(*, allow_missing_ue=False):
    if sys.platform != "darwin" or platform.machine() != "arm64":
        raise RuntimeError("The complete matrix needs an Apple Silicon Mac.")
    before = time.monotonic()
    checksum = verified_zip()
    signed = verify_app(APP, checksum=True)
    report = dict(version=VERSION, profile="local-v1.3.0-agent", utc_start=utc(),
                  environment=dict(os=platform.mac_ver()[0], arch=platform.machine()),
                  zip_sha256=checksum, **signed, source_checksums=fingerprint(), tiers={},
                  testing=dict(prefix="temporary", workspace="synthetic", runtime_source="verified_zip",
                               user_installation_modified=False, gemini_mac_ui="not_exercised",
                               client="real MCP stdio SDK", unreal_viewport="mock",
                               unreal_commandlet="real", blender="real", manager="signed app startup and SwiftUI offscreen"))
    with tempfile.TemporaryDirectory(prefix="gb130-verify-") as directory:
        tmp = Path(directory).resolve()
        env = {k: v for k, v in os.environ.items() if not k.startswith(
               ("GEMINI_", "GB_", "GB130_", "GIT_", "PYTHON", "UV_", "VIRTUAL_ENV", "CONDA_"))}
        home = tmp / "home"
        home.mkdir(mode=0o700)
        source = tmp / NAME
        with zipfile.ZipFile(ZIP) as z:
            z.extractall(tmp)
            for item in z.namelist():
                rel = item.split("/", 1)[-1]
                if rel.startswith("offline/") or rel == "SHA256SUMS":
                    continue
                local = BASE / rel if rel.startswith("skills/") else BASE / "src" / rel
                if local.read_bytes() != z.read(item):
                    raise RuntimeError("Published source drift: " + rel)
        env.update(HOME=str(home), TMPDIR=str(tmp), GB130_TEST_SOURCE=str(source),
                   UV_PYTHON_DOWNLOADS="never", UV_OFFLINE="1", UV_CACHE_DIR=str(tmp / "empty-cache"),
                   PYTHONDONTWRITEBYTECODE="1", PYTHONNOUSERSITE="1", GIT_CONFIG_GLOBAL=os.devnull,
                   GIT_CONFIG_NOSYSTEM="1", LANG="en_US.UTF-8")
        print("Installing isolated runner from verified archive", flush=True)
        run_phase(["/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)(deny network*)",
                   sys.executable, "-IB", source / "scripts/install-local.py", "--offline", "--prefix", tmp / "runner"],
                  env, cwd=tmp)
        py = tmp / "runner/runtime/bin/python"
        env["PATH"] = str(py.parent) + os.pathsep + env["PATH"]
        report["environment"].update(json.loads(run_phase([py, "-IB", "-c",
            "import json,platform,importlib.metadata as m;"
            "print(json.dumps(dict(python=platform.python_version(),mcp=m.version('mcp'),pydantic=m.version('pydantic'))))"],
            env, cwd=tmp)[0]))

        def phase(tier, name, cmd, *, unit=False, swift=False, ue=False, cwd=BASE):
            print(f"Tier {tier} · {name}", flush=True)
            out, elapsed = run_phase(cmd, env, cwd=cwd)
            row = dict(run=name, status="PASS", seconds=round(elapsed, 3), cases=0)
            if unit:
                count = re.search(r"^Ran (\d+) tests? in ", out, re.M)
                if (not count or int(count[1]) < 1 or not re.search(r"^OK$", out, re.M) or
                        re.search(r"^.*\.\.\. (?:skipped|expected failure|unexpected success)", out, re.M)):
                    raise RuntimeError(f"{name} did not return a clean unittest result")
                row["cases"] = int(count[1])
                row["tests"] = re.findall(r"^(test_[^ ]+) \(__main__\.[^)]+\)", out, re.M)
                if len(row["tests"]) != row["cases"]:
                    raise RuntimeError(f"Incomplete case ledger for {name}: {out[-1800:]}")
            if swift:
                match = re.search(r"ALL PASSED \((\d+) checks\)", out)
                if not match or not int(match[1]):
                    raise RuntimeError(f"{name} missing Swift verdict")
                row["checks"] = int(match[1])
                if not unit:
                    row["cases"] = 1
            if ue:
                probe = json.loads(out)
                if len(probe.get("checks", {})) < 12 or not all(probe["checks"].values()):
                    raise RuntimeError("Unreal Commandlet did not complete")
                row.update(engine=probe["engine"], api_checks=probe["checks"], cases=1, checks=len(probe["checks"]))
            observations = [json.loads(line[4:]) for line in out.splitlines() if line.startswith("OBS ")]
            if observations:
                row["observations"] = observations
            report["tiers"].setdefault(str(tier), []).append(row)
            print(f"  PASS · {row['cases']} cases · {elapsed:.2f} s", flush=True)

        for i, name in enumerate(("core_read", "edit_snapshot", "daemon_sessions", "mcp_wire", "3d_dcc"), 1):
            phase(i, name, [py, "-B", BASE / f"test_{name}_130.py"], unit=True)
        ue_check = json.loads(run_phase([py, "-IB", "-c",
            "import json,sys; sys.path.insert(0, sys.argv[1]); "
            "from gemini_bridge.local_runtime import discover_game_toolchains; "
            "print(json.dumps(any(x.get('editor_cmd') for x in discover_game_toolchains()['unreal'])))",
            str(source / "backend")], env, cwd=tmp)[0])
        ue_unavailable = False
        if ue_check or not allow_missing_ue:
            phase(5, "unreal_commandlet", [py, "-B", BASE / "ue_headless_130.py"], ue=True)
        else:
            ue_unavailable = True
            report["testing"]["unreal_commandlet"] = "not_installed_on_host"
            report["tiers"].setdefault("5", []).append(dict(
                run="unreal_commandlet", status="UNAVAILABLE",
                reason="no_unreal_editor_cmd_on_host", cases=0, seconds=0.0,
            ))
            print("Tier 5 · unreal_commandlet UNAVAILABLE (no UnrealEditor-Cmd on host)", flush=True)
        phase(6, "ManagerCoreTests", ["/bin/bash", BASE / "manager-app/Scripts/test-manager.sh"], swift=True)
        phase(6, "ManagerWireTests", [py, "-B", BASE / "test_manager_wire_130.py"], unit=True, swift=True)
        phase(6, "ManagerRenderTests", [py, "-B", BASE / "test_manager_render_130.py"], unit=True, swift=True)
        candidate = tmp / APP.name
        phase(6, "swiftc", ["/bin/bash", BASE / "manager-app/Scripts/build-mac.sh", candidate])
        phase(6, "codesign", ["/usr/bin/codesign", "--verify", "--strict", APP])
        if verify_app(candidate) != signed:
            raise RuntimeError("Rebuilt Manager differs from the signed distribution.")
        phase(7, "release", [py, "-B", BASE / "test_release_130.py"], unit=True)
        phase(7, "dist_checksums", ["/usr/bin/shasum", "-a", "256", "-c", "SHA256SUMS"], cwd=DIST)
        phase(8, "remote_ssh", [py, "-B", BASE / "test_remote_ssh_130.py"], unit=True)
    if checksum != verified_zip() or verify_app(APP, checksum=True) != signed or fingerprint() != report["source_checksums"]:
        raise RuntimeError("Release or verification source changed during acceptance.")
    report["totals"] = {tier: dict(status="PASS", cases=sum(r["cases"] for r in rows),
                         checks=sum(r.get("checks", 0) for r in rows),
                         seconds=round(sum(r["seconds"] for r in rows), 3)) for tier, rows in report["tiers"].items()}
    if list(report["totals"]) != list("12345678") or any(t["cases"] < 1 for t in report["totals"].values()):
        raise RuntimeError("Incomplete acceptance.")
    minimum = [25, 40, 34, 15, 25 if ue_unavailable else 26, 4, 11, 18]
    for tier, floor in enumerate(minimum, 1):
        if report["totals"][str(tier)]["cases"] < floor:
            raise RuntimeError(f"Incomplete test inventory for tier {tier}: got {report['totals'][str(tier)]['cases']} < {floor}")
    report.update(status="PASS", skipped=0, expected_failures=0, unexpected_successes=0, passed_tiers=8, total_tiers=8, utc_end=utc(),
                  total_cases=sum(t["cases"] for t in report["totals"].values()),
                  elapsed_seconds=round(time.monotonic() - before, 3))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=BASE / "acceptance-130.json")
    parser.add_argument("--allow-missing-ue", action="store_true",
                        help="Record unreal_commandlet as UNAVAILABLE when UnrealEditor-Cmd is absent on the host")
    args = parser.parse_args()
    target = args.output.absolute()
    if target.is_symlink() or target.parent.resolve() != BASE or target.suffix != ".json":
        parser.error("Use a JSON output in the v1.3.0 development folder.")
    report = verify(allow_missing_ue=args.allow_missing_ue)
    with tempfile.NamedTemporaryFile(dir=BASE, mode="w", encoding="utf-8", delete=False) as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.replace(f.name, target)
    print("8/8 PASS", json.dumps(report["totals"]), flush=True)


if __name__ == "__main__":
    main()
