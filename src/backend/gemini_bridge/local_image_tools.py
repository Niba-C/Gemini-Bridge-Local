"""Bounded macOS image transcoding and a dependency-free RGB contact sheet."""
import base64
import math
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import zlib

from .local_workspaces import resolve_workspace_path as resolve
from .platform_files import read_project_bytes_safe

PNG = b"\x89PNG\r\n\x1a\n"
FORMATS = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".heic", ".heif", ".tiff", ".tif"}
MAX_SOURCE = 128 << 20


def sips(*args):
    p = subprocess.run(["/usr/bin/sips", *args], capture_output=True, timeout=30)
    if p.returncode:
        raise ValueError("image_conversion_failed")
    return p.stdout.decode(errors="replace")


def dimensions(b):
    if b.startswith(PNG):
        return "png", *struct.unpack_from(">II", b, 16)
    if b.startswith(b"GIF"):
        return "gif", *struct.unpack_from("<HH", b, 6)
    if b.startswith(b"BM"):
        w, h = struct.unpack_from("<ii", b, 18)
        return "bmp", w, abs(h)
    if b[8:12] == b"WEBP":
        if b[12:16] == b"VP8X":
            return "webp", 1 + int.from_bytes(b[24:27], "little"), 1 + int.from_bytes(b[27:30], "little")
        if b[12:16] == b"VP8L":
            d = struct.unpack_from("<I", b, 21)[0]
            return "webp", 1 + (d & 16383), 1 + ((d >> 14) & 16383)
        if b[12:16] == b"VP8 ":
            return "webp", *struct.unpack_from("<HH", b, 26)
    if b.startswith(b"\xff\xd8"):
        i = 2
        while i + 9 <= len(b) and b[i] == 255:
            if b[i+1] in (192, 193, 194, 195, 197, 198, 199, 201, 202, 203, 205, 206, 207):
                h, w = struct.unpack_from(">HH", b, i + 5)
                return "jpeg", w, h
            i += 2 + int.from_bytes(b[i+2:i+4], "big")
    raise ValueError("invalid_image")


def image_info(path):
    with path.open("rb") as f:
        try:
            fmt, w, h = dimensions(f.read(128 << 10))
        except (ValueError, struct.error):
            info = sips("-g", "pixelWidth", "-g", "pixelHeight", "-g", "format", path)
            props = dict(re.findall(r"(pixelWidth|pixelHeight|format): (\w+)", info))
            fmt, w, h = props.get("format"), int(props.get("pixelWidth", 0)), int(props.get("pixelHeight", 0))
    if not (w > 0 and h > 0 and w * h <= 150_000_000 and fmt in {"png", "jpeg", "gif", "webp", "bmp", "heic", "heif", "tiff"}):
        raise ValueError("invalid_image_dimensions_or_type")
    return dict(width=w, height=h, format=fmt, bytes=path.stat().st_size)


def resize_image_for_budget(path, *, max_bytes, max_dimension=2048):
    info = image_info(path)
    def result(file):
        meta = image_info(file)
        meta.update(resized=file != path, original_bytes=info["bytes"], returned_bytes=meta["bytes"])
        return file.read_bytes(), "image/" + meta["format"], meta
    longest = max(info["width"], info["height"])
    if info["format"] in ("png", "jpeg") and info["bytes"] <= max_bytes and longest <= max_dimension:
        return result(path)
    with tempfile.TemporaryDirectory() as td:
        dest = Path(td) / "preview.png"
        size = min(longest, max_dimension)
        for target in dict.fromkeys(min(size, n) for n in (max_dimension, 1600, 1280, 1024, 800)):
            sips("-Z", str(target), "-s", "format", "png", path, "--out", dest)
            if dest.stat().st_size <= max_bytes:
                return result(dest)
        dest = dest.with_suffix(".jpg")
        for quality in ("82", "68", "52"):
            sips("-Z", str(min(size, 800)), "-s", "format", "jpeg", "-s", "formatOptions", quality, path, "--out", dest)
            if dest.stat().st_size <= max_bytes:
                return result(dest)
    raise ValueError("image_budget_too_small")


def decode_bmp(data):
    if data[:2] != b"BM" or len(data) < 54:
        raise ValueError("invalid_bmp")
    offset = struct.unpack_from("<I", data, 10)[0]
    w, h, planes, bits, compression = struct.unpack_from("<iiHHI", data, 18)
    step = bits // 8
    stride = (w * step + 3) & ~3
    if (w <= 0 or not h or planes != 1 or bits not in (24, 32) or compression not in (0, 3)
            or offset + stride * abs(h) > len(data)):
        raise ValueError("unsupported_bmp")
    channels = (2, 1, 0)
    if compression == 3:
        masks = struct.unpack_from("<III", data, 54)
        channels = tuple((v.bit_length() // 8) - 1 for v in masks)
        if any(not 0 <= k < step or masks[i] != 255 << (k*8) for i, k in enumerate(channels)):
            raise ValueError("unsupported_bmp_bitfields")
    rows = []
    for i in range(abs(h)):
        pos = offset + (i if h < 0 else h-1-i) * stride
        line = data[pos:pos+w*step]
        row = bytearray(w*3)
        for ch, src in enumerate(channels):
            row[ch::3] = line[src::step]
        rows.append(row)
    return w, rows


def png(w, rows):
    def chunk(kind, payload):
        body = kind + payload
        return struct.pack(">I", len(payload)) + body + struct.pack(">I", zlib.crc32(body))
    return (PNG + chunk(b"IHDR", struct.pack(">IIBBBBB", w, len(rows), 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(b"".join(b"\0" + row for row in rows))) + chunk(b"IEND", b""))


# Five column bitmasks per glyph, least significant bit at top.
FONT = dict(zip("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-. /():?", (
    "7e1111117e 7f49494936 3e41414122 7f4141221c 7f49494941 7f09090901 3e41495172 "
    "7f0808087f 00417f4100 2040413f01 7f08142241 7f40404040 7f020c027f 7f0408107f "
    "3e4141413e 7f09090906 3e4151215e 7f09192946 4649494931 01017f0101 3f4040403f "
    "1f2040201f 7f2018207f 6314081463 0304780403 6151494543 "
    "3e5149453e 00427f4000 4261514946 2141454b31 1814127f10 2745454539 3c4a494930 "
    "0171090503 3649494936 064949291e 4040404040 0808080808 0060600000 0000000000 "
    "2010080402 001c224100 0041221c00 0036360000 0201510906").split()))


def label(rows, x, y, text, width):
    for char in text.upper()[:width // 12]:
        for col, bits in enumerate(bytes.fromhex(FONT.get(char, FONT["?"]))):
            for r in range(7):
                if bits & (1 << r):
                    start = (x + col*2)*3
                    for dy in (0, 1):
                        rows[y + r*2 + dy][start:start+6] = b"\xde\xe4\xee" * 2
        x += 12


def _difference(first,second):
    total = changed = 0
    rows=[]
    for a,b in zip(first,second,strict=True):
        line=bytearray(len(a))
        for i in range(0,len(a),3):
            delta=sum(abs(a[j]-b[j]) for j in (i,i+1,i+2))
            total+=delta
            if delta>36:
                changed+=1
                line[i:i+3]=bytes((min(255,144+delta),max(32,138-delta//5),22))
            else:
                grey=16+sum(a[i:i+3])//12
                line[i:i+3]=bytes([grey])*3
        rows.append(line)
    count=len(first)*len(first[0])//3
    return rows,dict(mean_abs_diff=round(total/(3*count),6),changed_pixel_ratio=changed/count)


def compose_contact_sheet(images, *, cols=0, tile_size=512, max_width=2048, max_bytes=2_000_000,
                          title=None,labels=None,diff_highlight=False):
    n = len(images)
    if not 1 <= n <= 16:
        raise ValueError("expected_1_to_16_images")
    if labels is not None and len(labels)!=n:
        raise ValueError("label_count_mismatch")
    captions=list(labels or [text for _,text in images])
    if diff_highlight:
        if n!=2:
            raise ValueError("diff_requires_two_images")
        n+=1
        captions.append("Difference")
        cols=cols or 3
    cols = min(cols or math.ceil(math.sqrt(n)), n, (max_width-12)//76)
    size = min(tile_size, (max_width-12)//cols - 12, int(math.sqrt(16_000_000 / n)))
    top = 40 if title else 0
    w = (size+12)*cols+12
    h = (size+40)*math.ceil(n/cols)+12+top
    rows = [bytearray((28, 30, 36))*w for _ in range(h)]
    if title:
        label(rows, 12, 14, title, w-24)
    with tempfile.TemporaryDirectory() as td:
        tiles=[]
        meta=dict(labels=captions)
        for i, (path, text) in enumerate(images):
            info = image_info(path)
            dest = Path(td) / f"{i}.bmp"
            opts = ["-Z", str(size)] if diff_highlight or max(info["width"], info["height"]) > size else []
            sips(*opts, "-s", "format", "bmp", path, "--out", dest)
            tw, tile = decode_bmp(dest.read_bytes())
            if tw > size or len(tile) > size:
                raise ValueError("tile_too_large")
            tiles.append((tw,tile))
        if diff_highlight:
            width=max(t[0] for t in tiles)
            height=max(len(t[1]) for t in tiles)
            def centered(tw,tile):
                frame=[bytearray(width*3) for _ in range(height)]
                for j,line in enumerate(tile):
                    x=(width-tw)//2*3
                    frame[(height-len(tile))//2+j][x:x+tw*3]=line
                return frame
            heat,meta["diff_stats"]=_difference(*(centered(*t) for t in tiles))
            tiles.append((width,heat))
        native = None
        if labels and any(c.upper() not in FONT for t in captions for c in t):
            import json
            from . import local_rc as rc, local_pdf_helper as native_helper
            textfile, imagefile, raster = (Path(td)/("captions."+ext) for ext in ("json","png","bmp"))
            textfile.write_text(json.dumps(captions,ensure_ascii=False))
            native_helper._run(native_helper.helper(rc.STATE),"labels",size,textfile,imagefile)
            sips("-s","format","bmp",imagefile,"--out",raster)
            _,native = decode_bmp(raster.read_bytes())
        for i,(tw,tile) in enumerate(tiles):
            text=captions[i]
            x = 12 + (i % cols)*(size+12)
            y = top + 12 + (i // cols)*(size+40)
            offset = (x+(size-tw)//2)*3
            for j, line in enumerate(tile):
                rows[y+(size-len(tile))//2+j][offset:offset+tw*3] = line
            for j in range(28):
                rows[y+size+j][x*3:(x+size)*3] = native[28*i+j] if native else b"\x2d\x33\x40" * size
            if native is None:
                label(rows, x+6, y+size+7, text if labels or diff_highlight else f"{i+1}: {text}", size-12)
        data = png(w, rows)
        if len(data) >= max_bytes:
            src, dest = Path(td)/"all.png", Path(td)/"small.png"
            src.write_bytes(data)
            dim = max(w, h)
            while len(data) >= max_bytes and dim > 64:
                dim = int(dim * min(.85, math.sqrt(max_bytes / len(data)) * .94))
                sips("-Z", str(dim), src, "--out", dest)
                data = dest.read_bytes()
            if len(data) >= max_bytes:
                raise ValueError("sheet_budget_too_small")
            _, w, h = dimensions(data)
    return data, dict(width=w, height=h, bytes=len(data), format="png", count=n, cols=cols,**meta)


def export(selected, output_path, data, meta):
    from . import local_rc as rc, local_snapshots as snapshots, local_modules
    if output_path is not None:
        with snapshots.transaction(rc.STATE):
            local_modules.require_dcc(rc.STATE)
            target = resolve(rc.STATE, output_path, workspace=selected.workspace, kind="file",
                             need_write=True, allow_missing=True)
            if target.generation != selected.generation or target.path.suffix.lower() != ".png":
                raise ValueError("writable_workspace_and_png_required")
            meta.update(snapshots.commit(rc.STATE, "dcc_preview", [snapshots.Change(target, data)]))
            meta["output_path"] = str(target.path)
    return dict(meta, image_base64=base64.b64encode(data).decode(), mime_type="image/png")


def project_sheet(workspace, image_paths, output_path=None, **kwargs):
    from . import local_rc as rc
    paths = [image_paths] if isinstance(image_paths, str) else image_paths
    selected = resolve(rc.STATE, paths[0], workspace=workspace, need_write=True)
    workspace = selected.workspace
    if len(paths) == 1 and selected.path.is_dir():
        paths = sorted(str(p) for p in selected.path.iterdir() if not p.is_symlink() and
                       p.is_file() and p.suffix.lower() in FORMATS)[:16]
    if not 1 <= len(paths) <= 16:
        raise ValueError("expected_1_to_16_images")
    if output_path is not None:
        resolve(rc.STATE, output_path, workspace=workspace, kind="file", need_write=True, allow_missing=True)
    with tempfile.TemporaryDirectory() as td:
        frames = []
        for i, name in enumerate(paths):
            file = resolve(rc.STATE, name, workspace=workspace, kind="file", need_write=True)
            if file.path.suffix.lower() not in FORMATS:
                raise ValueError("unsupported_image_format")
            raw, st = read_project_bytes_safe(file.root, file.rel_path, max_bytes=MAX_SOURCE)
            if st.st_size > MAX_SOURCE:
                raise ValueError("input_image_too_large")
            dest = Path(td) / f"{i}{file.path.suffix}"
            dest.write_bytes(raw)
            frames.append((dest, file.path.name))
        data, meta = compose_contact_sheet(frames, **kwargs)
    return export(selected, output_path, data, meta)
