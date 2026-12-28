"""Blender GUI timer or explicit headless event pump."""
import math
import os
from pathlib import Path
import signal
import sys
import time
import bpy
from mathutils import Vector

if "Live" not in globals():
    exec(compile(Path(__file__).with_name("live_runtime.py").read_bytes(), "live_runtime.py", "exec"))


def camera_state(cam):
    return (dict(name=cam.name, location=list(cam.location),
                 rotation=[math.degrees(a) for a in cam.rotation_euler], lens=cam.data.lens,
                 fov=math.degrees(cam.data.angle)) if cam else None)


def pose(p):
    scene = bpy.context.scene
    cam = bpy.data.objects.get(p.get("camera", "")) or scene.camera
    if cam is None:
        data = bpy.data.cameras.new("Bridge Camera")
        cam = bpy.data.objects.new(data.name, data)
        scene.collection.objects.link(cam)
    if cam.type != "CAMERA":
        raise ValueError("camera object required")
    scene.camera = cam
    if "location" in p:
        cam.location = p["location"]
    if "rotation" in p:
        cam.rotation_euler = [math.radians(v) for v in p["rotation"]]
    if "look_at" in p:
        cam.rotation_euler = (Vector(p["look_at"])-cam.location).to_track_quat("-Z", "Y").to_euler()
    if "lens" in p:
        cam.data.lens = float(p["lens"])
    if "fov" in p:
        cam.data.angle = math.radians(p["fov"])
    bpy.context.view_layer.update()
    for area in getattr(bpy.context.screen, "areas", ()):
        if area.type == "VIEW_3D":
            area.spaces.active.region_3d.view_perspective = "CAMERA"
            area.tag_redraw()
    return camera_state(cam)


def capture(p, root):
    scene = bpy.context.scene
    render = scene.render
    originals = (render.filepath, render.resolution_x, render.resolution_y, render.resolution_percentage,
                 render.image_settings.file_format, render.engine)
    frames = []
    try:
        for view, out, width, height in targets(p, root):
            pose(view)
            render.filepath = str(out)
            render.resolution_x, render.resolution_y, render.resolution_percentage = width, height, 100
            render.image_settings.file_format = "PNG"
            if bpy.app.background:
                render.engine = "CYCLES"
                old_settings = scene.cycles.device, scene.cycles.samples, scene.cycles.use_denoising
                scene.cycles.device, scene.cycles.samples, scene.cycles.use_denoising = "CPU", 8, False
            try:
                bpy.ops.render.render(write_still=True)
            finally:
                if bpy.app.background:
                    scene.cycles.device, scene.cycles.samples, scene.cycles.use_denoising = old_settings
            frames.append(dict(path=str(out), width=width, height=height))
    finally:
        (render.filepath, render.resolution_x, render.resolution_y, render.resolution_percentage,
         render.image_settings.file_format, render.engine) = originals
    return {"frames": frames}


def reimport(p):
    path = Path(p.get("source_path") or p["asset_path"])
    ext = path.suffix.lower()
    if ext == ".blend":
        lib = next((lib for lib in bpy.data.libraries if Path(bpy.path.abspath(lib.filepath)).resolve() == path), None)
        if lib:
            lib.reload()
            return {"reloaded": lib.name}
        with bpy.data.libraries.load(str(path), link=True) as (src, dst):
            dst.objects = src.objects
        for ob in dst.objects:
            if ob:
                bpy.context.collection.objects.link(ob)
        return {"objects": [ob.name for ob in dst.objects if ob]}
    if ext == ".fbx":
        previous = [o for o in bpy.data.objects if o.get("_bridge_fbx") == str(path)]
        before = set(bpy.data.objects)
        try:
            bpy.ops.import_scene.fbx(filepath=str(path))
        except (AttributeError, TypeError):
            bpy.ops.wm.fbx_import(filepath=str(path))
        new = set(bpy.data.objects) - before
        if new:
            for ob in previous:
                bpy.data.objects.remove(ob, do_unlink=True)
            for ob in new:
                ob["_bridge_fbx"] = str(path)
        return {"objects": [ob.name for ob in new]}
    image = bpy.data.images.load(str(path), check_existing=True)
    image.reload()
    return {"image": image.name, "size": list(image.size)}


def handle(action, p, root):
    scene = bpy.context.scene
    if action == "ping":
        return dict(engine_version=bpy.app.version_string, scene=scene.name)
    if action == "get_state":
        return dict(active_object=getattr(bpy.context.active_object,"name",None),
                    frame_current=scene.frame_current,render_engine=scene.render.engine,
                    scene=scene.name, mode=bpy.context.mode, object_count=len(scene.objects),
                    selected=[o.name for o in bpy.context.selected_objects], camera=camera_state(scene.camera))
    if action == "set_viewport_camera":
        return pose(p)
    if action == "capture_viewport":
        return capture(p, root)
    if action == "reimport_asset":
        return reimport(p)
    if action == "inspect_asset":
        ob = bpy.data.objects.get(p.get("object_name") or p.get("name") or p.get("asset_path", ""))
        if not ob:
            raise ValueError("object_not_found")
        armature = ob if ob.type == "ARMATURE" else ob.find_armature()
        corners = [ob.matrix_world @ Vector(v) for v in ob.bound_box]
        return dict(name=ob.name, type=ob.type, vertices=len(getattr(ob.data, "vertices", [])),
                    polygons=len(getattr(ob.data, "polygons", [])), edges=len(getattr(ob.data, "edges", [])),
                    bbox={"min": [min(c[i] for c in corners) for i in range(3)],
                          "max": [max(c[i] for c in corners) for i in range(3)]},
                    materials=[s.name for s in ob.material_slots], modifiers=[m.type for m in ob.modifiers],
                    bone_count=len(armature.data.bones) if armature else 0)
    if action == "console_command":
        command = p.get("command", p.get("cmd"))
        if command == "render_info":
            return dict(engine=scene.render.engine, width=scene.render.resolution_x, height=scene.render.resolution_y)
        if command == "purge_orphans":
            return {"removed": bpy.data.orphans_purge(do_recursive=True)}
    raise ValueError("unsupported_action")


def _drain_queue():
    live.drain()
    return .05 if not live.stop.is_set() else None


def shutdown():
    if bpy.app.timers.is_registered(_drain_queue):
        bpy.app.timers.unregister(_drain_queue)
    live.close()


def start():
    global live
    old = getattr(bpy, "_gemini_bridge_close", None)
    if old:
        old()
    path = Path(__file__).resolve()
    root = Path(os.environ.get("GEMINI_BRIDGE_PROJECT_ROOT") or
                (path.parent.parent if path.parent.name == ".gemini-bridge" else
                 Path(bpy.data.filepath).parent if bpy.data.filepath else Path.cwd()))
    live = Live("blender", bpy.app.version_string, root, bpy, handle)
    bpy._gemini_bridge_close = shutdown
    bpy.app.timers.register(_drain_queue, first_interval=.05, persistent=True)
    if "--bridge-background-loop" in sys.argv:
        signal.signal(signal.SIGTERM, lambda *_: live.stop_requested.set())
        try:
            while not live.stop_requested.wait(.03):
                _drain_queue()
        finally:
            shutdown()


if __name__ == "__main__":
    start()
