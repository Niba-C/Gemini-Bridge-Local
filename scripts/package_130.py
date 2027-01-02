#!/usr/bin/env python3
"""Build a local deterministic offline distribution and verify its ad hoc signed Manager."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from setup_v130_upgrade import APP, BASE, DIST, ZIP, app_manifest, digest, verified_zip, verify_app


def build(dist, app_source=None):
    dist.mkdir(mode=0o755, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dist, prefix=".build-") as temp:
        stage = Path(temp)
        app = stage / APP.name
        if app_source is not None:
            verify_app(app_source)
            subprocess.run(["/usr/bin/ditto", app_source, app], check=True)
        else:
            subprocess.run(["/bin/bash", BASE / "manager-app/Scripts/build-mac.sh", app], check=True)
        result = verify_app(app)
        archive = stage / ZIP.name
        subprocess.run([sys.executable, "-IB", BASE / "src/scripts/package-local.py", archive], check=True)
        archive.with_suffix(".zip.sha256").write_text(f"{digest(archive)}  {archive.name}\n")
        app.with_suffix(".app.sha256").write_text(app_manifest(app))
        sums = [archive, archive.with_suffix(".zip.sha256"), app.with_suffix(".app.sha256")]
        (stage / "SHA256SUMS").write_text("".join(f"{digest(p)}  {p.name}\n" for p in sums) + app_manifest(app))
        verified_zip(archive)
        verify_app(app, checksum=True)
        previous = dist / APP.name
        if os.path.lexists(previous):
            verify_app(previous)
            previous.rename(stage / "previous.app")
        try:
            os.replace(app, previous)
        except BaseException:
            if (stage / "previous.app").exists():
                (stage / "previous.app").rename(previous)
            raise
        for p in [*sums, stage / "SHA256SUMS"]:
            os.replace(p, dist / p.name)
        subprocess.run(["/usr/bin/shasum", "-a", "256", "-c", "SHA256SUMS"], cwd=dist, check=True)
    print("ZIP", verified_zip(dist / ZIP.name), flush=True)
    print("Manager", result, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dist", type=Path, default=DIST)
    parser.add_argument("--app-source", type=Path, help="Reuse an already built and signed v1.3.0 Manager")
    options = parser.parse_args()
    build(options.dist.expanduser().resolve(), options.app_source)
