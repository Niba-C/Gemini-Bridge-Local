"""UE5 Slate post-tick companion. Load via init_unreal.py or -ExecutePythonScript."""
import os
from pathlib import Path
import re
import time
import unreal

if "Live" not in globals():
    exec(compile(Path(__file__).with_name("live_runtime.py").read_bytes(), "live_runtime.py", "exec"))


def subsystem(name):
    cls = getattr(unreal, name, None)
    if cls is not None and hasattr(unreal, "get_editor_subsystem"):
        return unreal.get_editor_subsystem(cls)
    return None


def editor():
    return subsystem("UnrealEditorSubsystem") or unreal.EditorLevelLibrary


def vector(value, rotation=False):
    attrs = ("pitch", "yaw", "roll") if rotation else ("x", "y", "z")
    return [getattr(value, k) for k in attrs] if hasattr(value, attrs[0]) else list(value)


def pose(p):
    tool = editor()
    location, rotation = p["location"], p["rotation"]
    xyz = vector(location) if not isinstance(location, dict) else [location[k] for k in ("x","y","z")]
    angles = vector(rotation, True) if not isinstance(rotation, dict) else [rotation[k] for k in ("pitch","yaw","roll")]
    pitch, yaw, roll = angles
    tool.set_level_viewport_camera_info(unreal.Vector(*xyz), unreal.Rotator(roll=roll, pitch=pitch, yaw=yaw))
    if "fov" in p:
        level = subsystem("LevelEditorSubsystem")
        if level and hasattr(level, "set_level_viewport_fov"):
            level.set_level_viewport_fov(float(p["fov"]), level.get_active_viewport_config_key())
        else:
            unreal.SystemLibrary.execute_console_command(tool.get_editor_world(), "FOV " + str(float(p["fov"])))
    return dict(location=xyz, rotation=angles, fov=p.get("fov"))


def capture(p, root):
    # Keep ticking while UE's asynchronous screenshot task renders. Wait for a
    # fresh file as well as task completion before moving to the next camera.
    frames = []
    for view, out, width, height in targets(p, root):
        if "location" in view:
            pose(view)
            yield
        previous = out.stat().st_mtime_ns if out.exists() else None
        task = unreal.AutomationLibrary.take_high_res_screenshot(width, height, str(out))
        if hasattr(task, "is_valid_task") and not task.is_valid_task():
            raise RuntimeError("editor_viewport_unavailable")
        while hasattr(task, "is_task_done") and not task.is_task_done():
            yield
        while True:
            # UE may truncate and rewrite the same file after the task reports
            # completion. Read header and IEND from one stable file generation.
            try:
                with out.open("rb") as f:
                    st = os.fstat(f.fileno())
                    if st.st_mtime_ns != previous and st.st_size >= 36:
                        header = f.read(24)
                        f.seek(st.st_size-12)
                        trailer = f.read(12)
                        final = out.stat()
                        if (len(header)==24 and (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns)==
                                (final.st_dev,final.st_ino,final.st_size,final.st_mtime_ns)
                                and trailer == b"\x00\x00\x00\x00IEND\xaeB\x60\x82"):
                            if header[:8] != b"\x89PNG\r\n\x1a\n" or header[12:16] != b"IHDR":
                                raise RuntimeError("invalid_screenshot")
                            break
            except FileNotFoundError:
                pass
            yield
        frames.append(dict(path=str(out), width=int.from_bytes(header[16:20],"big"),
                           height=int.from_bytes(header[20:24],"big")))
    return {"frames": frames}


def property_of(obj, *names):
    for name in names:
        try:
            value = getattr(obj, name, None)
            if value is None and hasattr(obj, "get_editor_property"):
                value = obj.get_editor_property(name)
            if value is not None:
                return value
        except Exception:
            continue
    return None


def inspect_asset(path):
    asset = unreal.EditorAssetLibrary.load_asset(path)
    if not asset:
        raise ValueError("asset_not_found")
    slots = property_of(asset, "static_materials", "materials") or []
    skeleton = property_of(asset, "skeleton")
    box = asset.get_bounding_box() if hasattr(asset, "get_bounding_box") else None
    bounds = asset.get_bounds() if box is None and hasattr(asset, "get_bounds") else None
    bbox = None
    if box:
        bbox = dict(min=vector(box.min), max=vector(box.max))
    elif bounds:
        bbox = dict(origin=vector(bounds.origin), extent=vector(bounds.box_extent))
    lods = asset.get_num_lods() if hasattr(asset,"get_num_lods") else None
    if lods is None:
        mesh = subsystem("StaticMeshEditorSubsystem" if asset.get_class().get_name()=="StaticMesh" else "SkeletalMeshEditorSubsystem")
        if mesh and hasattr(mesh,"get_lod_count") and asset.get_class().get_name() in ("StaticMesh","SkeletalMesh"):
            lods = mesh.get_lod_count(asset)
    deps = []
    if hasattr(unreal, "AssetRegistryHelpers"):
        registry = unreal.AssetRegistryHelpers.get_asset_registry()
        options = unreal.AssetRegistryDependencyOptions(include_soft_package_references=True,
                                                      include_hard_package_references=True)
        deps = [str(d) for d in registry.get_dependencies(path.split(".")[0], options) or []]
    return dict(name=asset.get_name(), type=asset.get_class().get_name(), bbox=bbox,
                material_slots=[str(property_of(s, "material_slot_name") or s) for s in slots],
                skeleton=skeleton.get_path_name() if skeleton else None, lod_count=lods, dependencies=deps)


def reimport(p):
    path = p["asset_path"]
    if not re.fullmatch(r"/Game/[\w/.-]+", path) or ".." in path:
        raise ValueError("expected /Game/ asset path")
    source = p.get("source_path") or p.get("filename")
    if not source:
        if hasattr(unreal.EditorAssetLibrary, "reimport_asset"):
            return {"reimported": bool(unreal.EditorAssetLibrary.reimport_asset(path))}
        asset = unreal.EditorAssetLibrary.load_asset(path)
        data = property_of(asset, "asset_import_data")
        if not data:
            raise ValueError("source_path_required")
        source = data.get_first_filename()
    task = unreal.AssetImportTask()
    task.filename = source
    task.destination_path, name = path.rsplit("/", 1)
    task.destination_name = name.split(".")[0]
    task.automated = task.replace_existing = True
    task.save = bool(p.get("save", False))
    unreal.AssetToolsHelpers.get_asset_tools().import_asset_tasks([task])
    imported = list(task.imported_object_paths)
    return {"reimported": bool(imported), "imported": imported}


def handle(action, p, root):
    level = editor()
    world = level.get_editor_world()
    if action == "ping":
        probe = getattr(unreal, "is_compiling_shaders", None) or getattr(unreal.SystemLibrary, "is_compiling_shaders", None)
        return dict(engine_version=unreal.SystemLibrary.get_engine_version(), level=world.get_name(),
                    is_compiling_shaders=bool(probe()) if probe else None)
    if action == "get_state":
        actors = subsystem("EditorActorSubsystem") or unreal.EditorLevelLibrary
        cam = level.get_level_viewport_camera_info()
        selected=[a.get_actor_label() for a in actors.get_selected_level_actors()]
        return dict(level=world.get_name(), selected=selected, selected_count=len(selected),
                    camera=dict(location=vector(cam[0]), rotation=vector(cam[1], True)) if cam else None,
                    pie=bool(level.get_game_world()) if hasattr(level,"get_game_world") else None)
    if action == "set_viewport_camera":
        return pose(p)
    if action == "capture_viewport":
        return capture(p,root)
    if action == "inspect_asset":
        return inspect_asset(p["asset_path"])
    if action == "reimport_asset":
        return reimport(p)
    if action == "console_command":
        cmd = p.get("command") or p["cmd"]
        if "\n" in cmd or "\r" in cmd or "|" in cmd or re.search(r"(?i)\b(py|python|pythonscript|exec)\b", cmd):
            raise ValueError("use dcc_live_exec for scripts")
        unreal.SystemLibrary.execute_console_command(world, cmd)
        return {"executed": True}
    raise ValueError("unsupported_action")


def _drain_queue(delta_time):
    live.drain()


def shutdown():
    global tick, shutdown_handle
    if tick is not None:
        unreal.unregister_slate_post_tick_callback(tick)
        tick = None
    if shutdown_handle is not None:
        unreal.unregister_python_shutdown_callback(shutdown_handle)
        shutdown_handle = None
    live.close()


def start():
    global live, tick, shutdown_handle
    existing = getattr(unreal, "_gemini_bridge_close", None)
    if existing:
        existing()
    root = os.environ.get("GEMINI_BRIDGE_PROJECT_ROOT")
    if not root:
        root = unreal.Paths.convert_relative_path_to_full(unreal.Paths.project_dir())
    live = Live("unreal", unreal.SystemLibrary.get_engine_version(), root, unreal, handle)
    tick = shutdown_handle = None
    try:
        tick = unreal.register_slate_post_tick_callback(_drain_queue)
        if hasattr(unreal, "register_python_shutdown_callback"):
            shutdown_handle = unreal.register_python_shutdown_callback(shutdown)
        # The command-line editor otherwise exits one tick after script return.
        command_line = getattr(unreal.SystemLibrary, "get_command_line", lambda: "")()
        if (re.search(r"(?i)-ExecutePythonScript=[^\n]*?ue_live_companion\.py", command_line)
                and hasattr(unreal, "EditorPythonScripting")):
            unreal.EditorPythonScripting.set_keep_python_script_alive(True)
        unreal._gemini_bridge_close = shutdown
    except BaseException:
        live.close()
        raise


if __name__ == "__main__":
    # init_unreal.py can also be imported during unattended builds.
    if not getattr(unreal, "is_running_commandlet", lambda: False)():
        start()
