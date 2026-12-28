"""Daemon-only headless Blender launcher. A child process owns each import and render."""
import json
from pathlib import Path
import subprocess
import tempfile
import time

from . import local_runtime as runtime, local_image_tools as images
from .dcc_helpers import helper_path
from .local_sessions import stop_group
from .local_workspaces import resolve_workspace_path as resolve

FORMATS = {".fbx", ".gltf", ".glb", ".obj", ".usd", ".usda", ".usdc", ".usdz", ".blend"}


def blender():
    apps = runtime.discover_game_toolchains()["blender"]
    if not apps:
        raise RuntimeError("blender_not_found")
    return apps[0]["path"]


def run(op, stop, workspace, asset_path, ref_asset_path, timeout_seconds, **options):
    from . import local_rc as rc
    render = op == "render_3d_preview"
    selected = resolve(rc.STATE, asset_path, workspace=workspace, need_write=render, kind="file")
    root = selected.root
    workspace = selected.workspace
    script = "blender_render_preview.py" if render else "blender_inspect_3d.py"
    args = [blender(), "--background", "--factory-startup", "--disable-autoexec",
            "--python-exit-code", "1", "--python", str(helper_path(script)), "--"]
    for flag, rel in [("--input", asset_path), ("--ref", ref_asset_path)]:
        if rel is not None:
            path = resolve(rc.STATE, rel, workspace=workspace, kind="file").path
            if path.suffix.lower() not in FORMATS:
                raise ValueError("unsupported_asset_format")
            args += [flag, str(path)]
    env = runtime.build_agent_env()
    deadline = time.monotonic() + timeout_seconds
    with tempfile.TemporaryDirectory(prefix="gb-blender-") as folder:
        dest = Path(folder)
        output = dest / "result.json"
        env.update(TMPDIR=folder, BLENDER_USER_CONFIG=folder, BLENDER_USER_SCRIPTS=folder, BLENDER_USER_DATAFILES=folder)
        if render:
            args += ["--views", ",".join(options["views"]), "--shading", options["shading"],
                     "--resolution", str(options["resolution"]), "--output-dir", folder, "--manifest", str(output)]
            if options["output_path"] is not None:
                resolve(rc.STATE, options["output_path"], workspace=workspace, need_write=True, allow_missing=True, kind="file")
        else:
            args += ["--output", str(output)]
        for attempt in range(2 if render else 1):
            with (dest / "blender.log").open("wb") as log:
                proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                        env=env, cwd=dest, start_new_session=True)
                while proc.poll() is None:
                    if stop.wait(.1) or time.monotonic() > deadline:
                        stop_group(proc.pid, proc)
                        raise TimeoutError("blender_timeout_or_stopping")
            if proc.returncode == 0 and output.is_file():
                break
            # A missing GPU context can abort the whole process before Python can catch it.
            args.append("--cpu-fallback")
        else:
            log = (dest / "blender.log").read_text(errors="replace")
            reason = next((line for line in reversed(log.splitlines()) if "Error:" in line), "")
            raise RuntimeError("blender_failed: " + reason.replace(str(root), "<project>").replace(folder, "<temp>")[:250])
        info = json.loads(output.read_bytes())
        if not render:
            info["asset"]["path"] = asset_path
            if info["comparison"]:
                info["comparison"]["ref_path"] = ref_asset_path
            return info
        frames = [(dest / entry["file"], entry["view"]) for entry in info["frames"]]
        data, sheet = images.compose_contact_sheet(frames, tile_size=options["resolution"])
        info.update(sheet, engine_used=info["render_engine"], retried_cpu=bool(attempt))
        return images.export(selected, options["output_path"], data, info)
