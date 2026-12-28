"""Run inside factory-startup Blender. All assets are generated in a temporary project."""
import bpy
from pathlib import Path
import sys

root = Path(sys.argv[-1])
for kind in ("rigged_block", "overlap", "sculpted_same_topo", "sculpted_diff_topo", "overscaled"):
    bpy.ops.wm.read_factory_settings(use_empty=True)
    bpy.ops.object.armature_add(enter_editmode=True, location=(0,0,0))
    arm = bpy.context.object
    bones = arm.data.edit_bones
    bones[0].name = "root"
    bones[0].tail = (0,0,.6)
    for name, x in [("spine",0), ("arm_l",.3), ("arm_r",-.3)]:
        b = bones.new(name)
        b.head = (0,0,1.3 if x else .6)
        b.tail = (x,0,1.3 if x else 1.6)
        b.parent = bones["spine"] if x else bones["root"]
    bpy.ops.object.mode_set(mode="OBJECT")
    bpy.ops.mesh.primitive_cube_add(size=1, location=(0,0,.85))
    ob = bpy.context.object
    ob.scale = (.6, .4, 1.7)
    bpy.ops.object.transform_apply(location=False, rotation=False, scale=True)
    if kind in ("overlap", "sculpted_diff_topo"):
        bpy.ops.object.mode_set(mode="EDIT")
        bpy.ops.mesh.subdivide(number_cuts=1)
        bpy.ops.object.mode_set(mode="OBJECT")
    if kind == "sculpted_same_topo":
        ob.data.vertices[1].co.x += .012
    if kind == "overlap":
        ob.scale = (.85, 1.2, .75)
        bpy.ops.object.transform_apply(location=False, rotation=False, scale=True)
    ob.data.materials.append(None if kind == "overlap" else bpy.data.materials.new("Surface"))
    mod = ob.modifiers.new("Rig", "ARMATURE")
    mod.object = arm
    for i, name in enumerate(("root","spine","arm_l","arm_r")):
        group = ob.vertex_groups.new(name=name)
        group.add([v.index for v in ob.data.vertices if v.index%4 == i and
                   (kind != "overlap" or v.index >= 12)], 1, "REPLACE")
    bpy.ops.export_scene.fbx(filepath=str(root / (kind + ".fbx")), add_leaf_bones=False,
                             bake_anim=False, global_scale=100 if kind=="overscaled" else 1)
    if kind == "rigged_block":
        bpy.ops.wm.save_as_mainfile(filepath=str(root / "sample.blend"))
        bpy.ops.wm.obj_export(filepath=str(root / "sample.obj"))
        bpy.ops.export_scene.gltf(filepath=str(root/"sample.glb"), export_format="GLB")
        bpy.ops.export_scene.gltf(filepath=str(root/"sample.gltf"), export_format="GLTF_SEPARATE")
        for ext in ("usd", "usda", "usdc", "usdz"):
            bpy.ops.wm.usd_export(filepath=str(root/("sample."+ext)))
