"""Headless Blender mesh cleanup and export script. Always run with --factory-startup --disable-autoexec."""
from __future__ import annotations

import argparse
from pathlib import Path
import sys

import bpy


def parse_args() -> argparse.Namespace:
    argv = sys.argv
    if "--" not in argv:
        raise SystemExit("missing '--' argument separator")
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--decimate-ratio", type=float, default=1.0)
    return parser.parse_args(argv[argv.index("--") + 1 :])


def main() -> None:
    args = parse_args()
    in_path = Path(args.input).resolve(strict=True)
    out_path = Path(args.output).resolve(strict=False)
    bpy.ops.wm.read_factory_settings(use_empty=True)
    ext = in_path.suffix.lower()
    if ext == ".fbx":
        bpy.ops.import_scene.fbx(filepath=str(in_path))
    elif ext in (".glb", ".gltf"):
        bpy.ops.import_scene.gltf(filepath=str(in_path))
    elif ext == ".obj":
        bpy.ops.wm.obj_import(filepath=str(in_path))
    elif ext == ".blend":
        bpy.ops.wm.open_mainfile(filepath=str(in_path), load_ui=False, use_scripts=False)
    else:
        raise SystemExit(f"unsupported input extension: {ext}")

    meshes = [obj for obj in bpy.context.scene.objects if obj.type == "MESH"]
    for obj in meshes:
        bpy.ops.object.select_all(action="DESELECT")
        obj.select_set(True)
        bpy.context.view_layer.objects.active = obj
        bpy.ops.object.transform_apply(location=False, rotation=True, scale=True)
        if 0.05 <= args.decimate_ratio < 0.999:
            mod = obj.modifiers.new(name="GB_Decimate", type="DECIMATE")
            mod.ratio = args.decimate_ratio
            bpy.ops.object.modifier_apply(modifier=mod.name)

    out_ext = out_path.suffix.lower()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if out_ext == ".glb":
        bpy.ops.export_scene.gltf(filepath=str(out_path), export_format="GLB")
    elif out_ext == ".fbx":
        bpy.ops.export_scene.fbx(filepath=str(out_path), use_selection=False)
    else:
        raise SystemExit(f"unsupported output extension: {out_ext}")
    print(f"EXPORTED:{out_path.name}:meshes={len(meshes)}")


if __name__ == "__main__":
    main()
