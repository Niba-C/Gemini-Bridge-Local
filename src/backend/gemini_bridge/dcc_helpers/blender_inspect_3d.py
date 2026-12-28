"""Blender helper. Geometry, topology and nearest-surface tests in world coordinates."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

import bpy
import bmesh
from mathutils.bvhtree import BVHTree


def load(path):
    path = Path(path)
    before = set(bpy.data.objects)
    ext = path.suffix.lower()
    if ext == ".blend":
        with bpy.data.libraries.load(str(path), link=False) as (src, dest):
            dest.objects = src.objects
        for obj in dest.objects:
            if obj is not None:
                bpy.context.collection.objects.link(obj)
    else:
        if ext == ".fbx":
            try:
                bpy.ops.import_scene.fbx(filepath=str(path), use_anim=False)
            except (AttributeError, TypeError, RuntimeError):
                bpy.ops.wm.fbx_import(filepath=str(path))
        elif ext in (".gltf", ".glb"):
            # Blender can add a decorative bone-shape mesh that was never in the asset.
            try:
                bpy.ops.import_scene.gltf(filepath=str(path), disable_bone_shape=True)
            except TypeError:
                bpy.ops.import_scene.gltf(filepath=str(path))
        elif ext == ".obj":
            try:
                bpy.ops.wm.obj_import(filepath=str(path))
            except (AttributeError, TypeError):
                bpy.ops.import_scene.obj(filepath=str(path))
        elif ext in (".usd", ".usda", ".usdc", ".usdz"):
            bpy.ops.wm.usd_import(filepath=str(path))
        else:
            raise ValueError("unsupported_asset")
    bpy.context.view_layer.update()
    objects = sorted(set(bpy.context.scene.objects) - before, key=lambda o: o.name)
    if not any(o.type == "MESH" and len(o.data.vertices) for o in objects):
        raise ValueError("asset_has_no_mesh")
    return objects


def bounds(points):
    lo = [min(v[k] for v in points) for k in range(3)]
    hi = [max(v[k] for v in points) for k in range(3)]
    return {"min": lo, "max": hi, "size": [b-a for a,b in zip(lo,hi)],
            "center": [(a+b)*.5 for a,b in zip(lo,hi)]}


def inspect(objects, path):
    vertices, faces, meshes, arms, materials, images = [], [], [], [], set(), {}
    digest = hashlib.sha256()
    for obj in objects:
        if obj.type == "ARMATURE":
            bones = obj.data.bones
            arms.append(dict(name=obj.name, bone_count=len(bones), scale=list(obj.scale),
                             root_bones=[b.name for b in bones if not b.parent]))
        if obj.type != "MESH":
            continue
        mesh = obj.data
        matrix = obj.matrix_world
        points = [matrix @ v.co for v in mesh.vertices]
        slots = [s.material.name if s.material else None for s in obj.material_slots]
        # FBX discards unbound material slots on export. Count face indices
        # with no connected material as well as explicit empty slots.
        unbound = {p.material_index for p in mesh.polygons if p.material_index >= len(slots)}
        materials.update(name for name in slots if name)
        for slot in obj.material_slots:
            mat = slot.material
            if mat and mat.node_tree:
                for node in mat.node_tree.nodes:
                    img = getattr(node, "image", None)
                    if img:
                        filename = bpy.path.abspath(img.filepath, library=img.library)
                        images[img.name] = dict(name=img.name, filepath=img.filepath,
                            exists=bool(img.packed_file or Path(filename).is_file()))
        offset = len(vertices)
        vertices.extend(points)
        digest.update(f"mesh:{len(points)}/{len(mesh.edges)}/{len(mesh.uv_layers)};".encode())
        for poly in mesh.polygons:
            indices = tuple(i + offset for i in poly.vertices)
            faces.append(indices)
            digest.update(str(indices).encode())
        deform = {b.name for mod in obj.modifiers if mod.type == "ARMATURE" and mod.object
                  for b in mod.object.data.bones if b.use_deform}
        groups = {g.index for g in obj.vertex_groups if not deform or g.name in deform}
        counts = [sum(1 for g in v.groups if g.group in groups and g.weight > 1e-6) for v in mesh.vertices]
        uv_total = uv_out = 0
        for layer in mesh.uv_layers:
            for loop in layer.data:
                uv_total += 1
                uv_out += int(any(value < -1e-6 or value > 1.000001 for value in loop.uv))
        bm = bmesh.new()
        try:
            bm.from_mesh(mesh)
            bm.transform(matrix)
            metrics = dict(non_manifold_edges=sum(not e.is_manifold for e in bm.edges),
                           boundary_edges=sum(e.is_boundary for e in bm.edges),
                           degenerate_faces=sum(f.calc_area() < 1e-12 for f in bm.faces),
                           loose_vertices=sum(not v.link_edges for v in bm.verts),
                           zero_length_edges=sum(e.calc_length() < 1e-9 for e in bm.edges))
        finally:
            bm.free()
        meshes.append(dict(name=obj.name, vertices=len(points), edges=len(mesh.edges),
            polygons=len(mesh.polygons), triangles=sum(max(0, len(p.vertices)-2) for p in mesh.polygons),
            uv_layers=[layer.name for layer in mesh.uv_layers], uv_out_of_bounds_ratio=uv_out/max(1, uv_total),
            material_slots=slots, empty_material_slots=slots.count(None)+len(unbound), missing_material_indices=sorted(unbound),
            has_negative_scale=matrix.determinant() < 0 or min(obj.scale) < 0, vertex_groups=len(obj.vertex_groups),
            unweighted_vertices=counts.count(0), verts_over_4_influences=sum(c > 4 for c in counts),
            max_influences_per_vertex=max(counts, default=0), bbox=bounds(points) if points else None, **metrics))
    box = bounds(vertices)
    extent = max(box["size"])
    warnings = []
    if extent > 50 and (arms or not any(k in Path(path).stem.lower() for k in ("building", "architecture", "terrain"))):
        warnings.append("possible_centimeter_or_100x_scale")
    if 0 < extent < .05:
        warnings.append("possible_millimeter_or_0.01x_scale")
    report = dict(path=Path(path).name, format=Path(path).suffix.lower()[1:], object_count=len(objects),
                  mesh_count=len(meshes), armature_count=len(arms), bone_count=sum(a["bone_count"] for a in arms),
                  meshes=meshes, armatures=arms, materials=sorted(materials), textures=list(images.values()),
                  world_bbox=box, scale_warnings=warnings, topology_signature=digest.hexdigest(),
                  vertex_count=len(vertices), polygon_count=len(faces),
                  unweighted_vertices=sum(m["unweighted_vertices"] for m in meshes),
                  empty_material_slots=sum(m["empty_material_slots"] for m in meshes))
    return report, vertices, faces


def compare(asset, ref):
    a, vs, fs = asset
    b, rv, rf = ref
    # A single world-space BVH handles multiple objects and non-uniform scaling.
    tree = BVHTree.FromPolygons(rv, rf) if rf else None
    gaps = []
    count = min(len(vs), 2000)
    if tree:
        for i in range(count):
            point = vs[i*len(vs)//count]
            near, normal, _, distance = tree.find_nearest(point)
            if near is not None:
                gaps.append(-distance if (point-near).dot(normal) < -1e-6 else distance)
    ratio = sum(d < 0 for d in gaps)/max(1, len(gaps))
    sample = dict(sample_count=len(gaps), inside_ref_ratio=ratio, mean_signed_distance=sum(gaps)/max(1,len(gaps)),
                  min_signed_distance=min(gaps, default=None), max_distance=max(map(abs,gaps), default=None),
                  warning="possible_interpenetration_or_overlap" if ratio else None)
    box, other = a["world_bbox"], b["world_bbox"]
    return dict(ref_path=b["path"], vertex_count_match=len(vs)==len(rv), polygon_count_match=len(fs)==len(rf),
                uv_layer_match=[len(m["uv_layers"]) for m in a["meshes"]] == [len(m["uv_layers"]) for m in b["meshes"]],
                topology_signature_match=a["topology_signature"] == b["topology_signature"],
                max_vertex_delta=max((v-r).length for v,r in zip(vs,rv)) if len(vs)==len(rv) else None,
                bbox_delta=dict(size_ratio=[a/b if b else None for a,b in zip(box["size"], other["size"])],
                                center_offset=[a-b for a,b in zip(box["center"],other["center"])]),
                surface_gap_sample=sample)


def main():
    parser = argparse.ArgumentParser()
    for key in ("input", "ref", "output"):
        parser.add_argument("--" + key, required=key!="ref")
    args = parser.parse_args(sys.argv[sys.argv.index("--")+1:])
    bpy.ops.wm.read_factory_settings(use_empty=True)
    asset = inspect(load(args.input), args.input)
    comparison = compare(asset, inspect(load(args.ref), args.ref)) if args.ref else None
    Path(args.output).write_text(json.dumps(dict(ok=True, blender_version=bpy.app.version_string,
                                                asset=asset[0], comparison=comparison), allow_nan=False))


if __name__ == "__main__":
    main()
