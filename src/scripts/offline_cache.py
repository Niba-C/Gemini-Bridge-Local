"""Deterministic subset of the existing uv cache, without interpreter paths or environments."""
import base64
import csv
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import re
import stat
import zipfile

CHUNK = 6 << 20
WHEELS = "wheels-v6/pypi"
SIMPLE = "simple-v24/pypi"
ARCHIVE = "archive-v0"
ID = re.compile("[A-Za-z0-9_-]{16}")
PART = re.compile(r"cache-\d{3}\.bin")


def wheel_files(folder):
    """Validate the cached distribution bytes against its included wheel RECORD."""
    records = list(folder.glob("*.dist-info/RECORD"))
    if len(records) != 1 or records[0].is_symlink():
        raise ValueError("Invalid or incomplete offline distribution.")
    files = {}
    for rel, digest, size in csv.reader(records[0].read_text(encoding="utf-8").splitlines()):
        path = folder / rel
        if (not path.is_relative_to(folder) or path.resolve() != path or path.is_symlink()
                or not path.is_file() or path in files):
            raise ValueError("Unsafe offline wheel member.")
        raw = path.read_bytes()
        if digest:
            expected = "sha256=" + base64.urlsafe_b64encode(sha256(raw).digest()).decode().rstrip("=")
            if digest != expected or int(size) != len(raw):
                raise ValueError("Offline wheel RECORD mismatch.")
        elif path != records[0]:
            raise ValueError("Unknown unhashed wheel member.")
        files[path] = raw
    return files


def bundle(cache):
    cache = cache.resolve(strict=True)
    members, links = {}, {}
    for link in sorted((cache/WHEELS).glob("*/*")):
        if not link.is_symlink():
            continue
        target = link.resolve(strict=True)
        if target.parent != cache/ARCHIVE or not ID.fullmatch(target.name):
            raise ValueError("Unexpected cache link.")
        links[link.relative_to(cache).as_posix()] = target.name
        for path, raw in wheel_files(target).items():
            members[path.relative_to(cache).as_posix()] = raw
        for path in (link.parent/(link.name+".http"), link.parent/(link.name+".msgpack"),
                     cache/SIMPLE/(link.parent.name+".rkyv")):
            if not path.exists() and path.suffix == ".msgpack":
                continue
            if path.resolve(strict=True) != path:
                raise ValueError("Unexpected cache metadata link.")
            members[path.relative_to(cache).as_posix()] = path.read_bytes()
    if len(links) != 31:
        raise ValueError("Expected the 31 locked macOS distributions.")
    members["links.json"] = json.dumps(links, sort_keys=True, separators=(",", ":")).encode()
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for name, raw in sorted(members.items()):
            if str(Path.home()).encode() in raw and len(str(Path.home())) > 5:
                raise ValueError("Private home path in cache member: " + name)
            item = zipfile.ZipInfo(name, (2026,12,26,0,0,0))
            item.create_system = 3
            item.external_attr = (stat.S_IFREG | 0o600) << 16
            z.writestr(item, raw, compress_type=zipfile.ZIP_DEFLATED, compresslevel=6)
    data = out.getvalue()
    return {f"offline/cache-{i//CHUNK:03d}.bin": data[i:i+CHUNK] for i in range(0, len(data), CHUNK)}


def unpack(folder, cache):
    """Rebuild internal relative links only after all regular files have been created."""
    parts = sorted(folder.glob("cache-*.bin"))
    if (not 1 <= len(parts) <= 16 or any(p.is_symlink() or p.stat().st_size > CHUNK or
            p.name != f"cache-{i:03d}.bin" for i, p in enumerate(parts))):
        raise ValueError("Missing or invalid offline cache.")
    with zipfile.ZipFile(io.BytesIO(b"".join(p.read_bytes() for p in parts))) as z:
        if len(z.namelist()) > 5000 or sum(i.file_size for i in z.infolist()) > 128 << 20:
            raise ValueError("Oversized cache.")
        seen = set()
        for info in z.infolist():
            name = info.filename
            if name in seen or not stat.S_ISREG(info.external_attr >> 16):
                raise ValueError("Duplicate or invalid offline member.")
            seen.add(name)
            if name == "links.json":
                continue
            rel = Path(name)
            if (".." in rel.parts or rel.as_posix() != name or not name.startswith(
                    (WHEELS+"/", SIMPLE+"/", ARCHIVE+"/"))):
                raise ValueError("Unsafe cache path.")
            dst = cache / rel
            dst.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with dst.open("xb") as output:
                output.write(z.read(info))
        links = json.loads(z.read("links.json"))
        if len(links) != 31:
            raise ValueError("Unexpected wheel count.")
        for name, dest in links.items():
            rel = Path(name)
            if (not name.startswith(WHEELS+"/") or len(rel.parts) != 4 or ".." in rel.parts
                    or rel.as_posix() != name or not ID.fullmatch(dest)):
                raise ValueError("Unsafe cache link.")
            target = cache/ARCHIVE/dest
            wheel_files(target)
            link = cache/rel
            link.symlink_to(os.path.relpath(target, link.parent), target_is_directory=True)
