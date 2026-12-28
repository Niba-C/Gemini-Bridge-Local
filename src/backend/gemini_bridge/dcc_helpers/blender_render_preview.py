"""Isolated preview scene, orthographic framing and measured renderer fallback."""
import argparse
import json
from pathlib import Path
import sys

import bpy
from mathutils import Vector

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from blender_inspect_3d import load, bounds

VIEWS = dict(front=(0,-1,0), back=(0,1,0), left=(-1,0,0), right=(1,0,0),
             iso=(1,-1,.68), top=(0,0,1), closeup_top=(0,-1,0))


def material(name, rgba):
    mat = bpy.data.materials.new(name)
    mat.diffuse_color = rgba
    if not mat.node_tree:
        mat.use_nodes = True
    shader = mat.node_tree.nodes.get("Principled BSDF")
    shader.inputs["Base Color"].default_value = rgba
    shader.inputs["Roughness"].default_value = .62
    shader.inputs["Alpha"].default_value = rgba[3]
    if rgba[-1] < 1:
        if hasattr(mat, "surface_render_method"):
            mat.surface_render_method = "DITHERED"
        elif hasattr(mat, "blend_method"):
            mat.blend_method = "BLEND"
    return mat


def prepare(objects, shading, mat):
    points = []
    for ob in objects:
        if ob.type != "MESH":
            ob.hide_render = True
            continue
        ob.hide_render = False
        points.extend(ob.matrix_world @ Vector(p) for p in ob.bound_box)
        if shading != "material" or not ob.material_slots:
            ob.data.materials.clear()
            ob.data.materials.append(mat)
        else:
            for slot in ob.material_slots:
                if not slot.material:
                    slot.material = mat
        if shading == "wireframe":
            wire = ob.modifiers.new("Preview Wireframe", "WIREFRAME")
            wire.thickness = max(1e-6, max(ob.dimensions) * .003)
    return points


def aim(obj, center):
    obj.rotation_euler = (center - obj.location).to_track_quat("-Z", "Y").to_euler()


def frame(camera, points, view, center, extent):
    target = center.copy()
    if view == "closeup_top":
        target.z += extent.z*.325
    radius = max(extent.length, 1e-4)
    camera.location = target + Vector(VIEWS[view]).normalized()*radius*2
    aim(camera, target)
    inv = camera.rotation_euler.to_matrix().transposed()
    projection = [inv @ (p-target) for p in points]
    size = 2*max(max(abs(v.x), abs(v.y)) for v in projection)
    if view == "closeup_top":
        size = max(extent.z*.35, .01*radius)
    camera.data.ortho_scale = max(size/.76, 1e-5)
    camera.data.clip_start = max(radius*.0001, 1e-6)
    camera.data.clip_end = max(radius*10, 1.0)


def variance(file):
    image = bpy.data.images.load(str(file), check_existing=False)
    try:
        width, height = image.size
        pixels = image.pixels[:]
        samples = [sum(pixels[i:i+3])/3*pixels[i+3] for i in range(0,len(pixels),4*max(1,width//100))]
        mean = sum(samples)/len(samples)
        return sum((v-mean)**2 for v in samples)/len(samples)
    finally:
        bpy.data.images.remove(image)


def main():
    ap = argparse.ArgumentParser()
    for key in ("input", "ref", "views", "shading", "output-dir", "manifest"):
        ap.add_argument("--"+key, required=key!="ref")
    ap.add_argument("--resolution", type=int, default=512)
    ap.add_argument("--cpu-fallback", action="store_true")
    args = ap.parse_args(sys.argv[sys.argv.index("--")+1:])
    bpy.ops.wm.read_factory_settings(use_empty=True)
    scene = bpy.context.scene
    objects = load(args.input)
    pts = prepare(objects, args.shading, material("Neutral", (.52,.56,.64,1)))
    if args.ref:
        pts += prepare(load(args.ref), "solid", material("Reference", (.14,.65,.71,.45)))
    box = bounds(pts)
    center, extent = Vector(box["center"]), Vector(box["size"])
    scale = max(extent.length, .001)
    bpy.ops.object.camera_add()
    cam = scene.camera = bpy.context.object
    cam.data.type = "ORTHO"
    scene.world = bpy.data.worlds.new("Studio")
    scene.world.color = (.045, .052, .065)
    for direction, energy in [((1,-2,2),110), ((-2,-1,.8),65), ((1,2,1.5),140)]:
        bpy.ops.object.light_add(type="AREA", location=center+Vector(direction)*scale)
        light = bpy.context.object
        light.data.energy = energy*scale**2
        light.data.shape = "DISK"
        light.data.size = 1.8*scale
        aim(light, center)
    scene.render.resolution_percentage = 100
    scene.render.resolution_x = scene.render.resolution_y = args.resolution
    scene.render.image_settings.file_format = "PNG"
    scene.render.image_settings.color_mode = "RGB"
    scene.render.film_transparent = False
    scene.render.use_compositing = False
    engines = ["BLENDER_EEVEE_NEXT", "BLENDER_EEVEE", "CYCLES", "BLENDER_WORKBENCH"]
    if args.cpu_fallback:
        engines = engines[2:]
    errors = []
    for engine in engines:
        try:
            scene.render.engine = engine
            if engine == "CYCLES":
                scene.cycles.device = "CPU"
                scene.cycles.samples = 16
                scene.cycles.use_denoising = False
            elif engine.startswith("BLENDER_EEVEE") and hasattr(scene, "eevee") and hasattr(scene.eevee, "taa_render_samples"):
                scene.eevee.taa_render_samples = 16
            elif engine == "BLENDER_WORKBENCH":
                scene.display.shading.color_type = "MATERIAL"
                scene.display.shading.light = "STUDIO"
            frames = []
            for i, view in enumerate(args.views.split(",")):
                frame(cam, pts, view, center, extent)
                out = Path(args.output_dir) / f"{i}.png"
                out.unlink(missing_ok=True)
                scene.render.filepath = str(out)
                bpy.ops.render.render(write_still=True)
                var = variance(out)
                if var < 1e-7:
                    raise ValueError("blank_preview")
                frames.append(dict(view=view, file=out.name, variance=var))
            Path(args.manifest).write_text(json.dumps(dict(render_engine=engine, frames=frames, fallback=errors,
                blender_version=bpy.app.version_string, shading=args.shading, reference=bool(args.ref))))
            return
        except Exception as exc:
            errors.append(engine + ":" + type(exc).__name__)
    raise RuntimeError("No usable render engine " + str(errors))


if __name__ == "__main__":
    main()
