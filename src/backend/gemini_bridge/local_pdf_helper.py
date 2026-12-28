"""Lazy, private PDFKit executable. Only built on the host, never by the stdio process."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading

from . import local_host_policy as storage, local_image_tools as images
from .local_agent_state import BridgeError, locked, require_private

SOURCE = r'''
import Foundation
import PDFKit
import AppKit

func send(_ body: [String: Any]) -> Never {
    guard let bytes = try? JSONSerialization.data(withJSONObject: body) else { exit(2) }
    FileHandle.standardOutput.write(bytes)
    exit(0)
}
let args = CommandLine.arguments
if args.count == 5 && args[1] == "labels" {
    guard let width = Int(args[2]), (64...2048).contains(width),
          let captions = try? JSONDecoder().decode([String].self, from: Data(contentsOf: URL(fileURLWithPath: args[3]))),
          (1...16).contains(captions.count) else { send(["error":"invalid_label_sheet"]) }
    let height = 28 * captions.count
    guard let bitmap = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: width, pixelsHigh: height,
        bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
        bytesPerRow: width * 4, bitsPerPixel: 32), let context = NSGraphicsContext(bitmapImageRep: bitmap)
        else { send(["error":"label_bitmap_failed"]) }
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = context
    NSColor(deviceRed: 45/255.0, green: 51/255.0, blue: 64/255.0, alpha: 1).setFill()
    NSBezierPath(rect: NSRect(x: 0, y: 0, width: width, height: height)).fill()
    let style = NSMutableParagraphStyle()
    style.lineBreakMode = .byTruncatingTail
    style.alignment = .center
    for (index, text) in captions.enumerated() {
        (text as NSString).draw(in: NSRect(x: 3, y: height - 28 * (index+1) + 4, width: width-6, height: 20),
            withAttributes: [.font: NSFont.systemFont(ofSize: 13, weight: .medium),
                             .foregroundColor: NSColor.white, .paragraphStyle: style])
    }
    NSGraphicsContext.restoreGraphicsState()
    guard let raw = bitmap.representation(using: .png, properties: [:]) else { send(["error":"label_png_failed"]) }
    try raw.write(to: URL(fileURLWithPath: args[4]), options: .atomic)
    send(["ok":true])
}
guard args.count >= 3, let doc = PDFDocument(url: URL(fileURLWithPath: args[2])) else {
    send(["error": "invalid_pdf"])
}
if doc.isEncrypted || doc.isLocked { send(["error": "pdf_encrypted"]) }
let count = doc.pageCount
let attributes = doc.documentAttributes ?? [:]
switch args[1] {
case "info":
    send(["pages": count, "encrypted": doc.isEncrypted,
          "title": String((attributes[PDFDocumentAttribute.titleAttribute] as? String ?? "").prefix(4096)),
          "author": String((attributes[PDFDocumentAttribute.authorAttribute] as? String ?? "").prefix(4096))])
case "text":
    guard args.count == 6, let start = Int(args[3]), let end = Int(args[4]),
          let budget = Int(args[5]), start >= 1, end <= count, start <= end, budget > 0 else {
        send(["error": "invalid_pdf_range"])
    }
    var remaining = budget
    var result: [String] = []
    var clipped = false
    for number in start...end {
        let text = autoreleasepool { doc.page(at: number - 1)?.string ?? "" }
        if number > start { remaining -= 1 }
        if remaining < 0 { clipped = true; break }
        result.append(String(text.prefix(remaining)))
        remaining -= text.count
        if remaining < 0 { clipped = true; break }
    }
    send(["content": result.joined(separator: "\n"), "truncated": clipped,
          "start_page": start, "end_page": start + result.count - 1])
case "render":
    guard args.count == 6, let index = Int(args[3]), let size = Int(args[4]),
          index >= 1, index <= count, size > 0, let page = doc.page(at: index-1) else {
        send(["error": "invalid_pdf_range"])
    }
    let image = page.thumbnail(of: NSSize(width: size, height: size), for: .cropBox)
    guard let raw = image.tiffRepresentation, let bitmap = NSBitmapImageRep(data: raw),
          let png = bitmap.representation(using: .png, properties: [:]) else {
        send(["error": "pdf_render_failed"])
    }
    do {
        try png.write(to: URL(fileURLWithPath: args[5]), options: .atomic)
        send(["page": index, "width": bitmap.pixelsWide, "height": bitmap.pixelsHigh])
    } catch { send(["error": "pdf_render_failed"]) }
default: send(["error": "invalid_pdf_operation"])
}
'''
BUILD_LOCK = threading.Lock()
COMPILER = "/usr/bin/xcrun"


def helper(state):
    digest = hashlib.sha256(SOURCE.encode()).hexdigest()
    target = state / "cache/gb-pdf-helper"
    marker = target.with_suffix(".sha256")
    with BUILD_LOCK, locked(state, "cache/pdf.lock"):
        try:
            require_private(target, mode=0o700)
            require_private(marker)
            if marker.read_text() == digest:
                return target
        except FileNotFoundError:
            pass
        try:
            with tempfile.TemporaryDirectory(prefix="gb-pdf-build-") as temp:
                folder = Path(temp)
                src, binary = folder / "main.swift", folder / "gb-pdf-helper"
                src.write_text(SOURCE)
                subprocess.run([COMPILER, "swiftc", "-module-cache-path", str(folder / "modules"),
                                str(src), "-o", str(binary)], cwd=folder, check=True,
                               capture_output=True, timeout=120)
                # Use a sibling stage file so publication also works on external volumes.
                with tempfile.NamedTemporaryFile(dir=target.parent, prefix=".compile-", delete=False) as f:
                    pending = Path(f.name)
                    f.write(binary.read_bytes())
                try:
                    pending.chmod(0o700)
                    os.replace(pending, target)
                finally:
                    pending.unlink(missing_ok=True)
                storage.atomic(marker, digest.encode())
            return target
        except (subprocess.SubprocessError, OSError):
            raise BridgeError("pdf_helper_unavailable", hint="Install Xcode Command Line Tools.") from None


def _run(executable, *args):
    try:
        proc = subprocess.run([executable, *map(str, args)], capture_output=True, check=True, timeout=45)
        reply = json.loads(proc.stdout)
    except (subprocess.SubprocessError, OSError, ValueError):
        raise BridgeError("pdf_helper_unavailable") from None
    if "error" in reply:
        raise BridgeError(reply["error"])
    return reply


def read_pdf(state, path, *, start=None, end=None, render=None, max_bytes=262144, max_dimension=2048):
    binary = helper(state)
    info = _run(binary, "info", path)
    info.update(kind="pdf")
    if render is not None:
        with tempfile.TemporaryDirectory(prefix="gb-page-") as tmp:
            file = Path(tmp) / "page.png"
            info.update(_run(binary, "render", path, render, max_dimension, file))
            data, mime, meta = images.resize_image_for_budget(file, max_bytes=5 << 20, max_dimension=max_dimension)
            info.update(meta, mime_type=mime, image_base64=base64.b64encode(data).decode())
    elif info["pages"]:
        first = start or 1
        last = end if end is not None else min(info["pages"], first + 4)
        info.update(_run(binary, "text", path, first, last, max_bytes))
        raw = info["content"].encode()
        info.update(content=raw[:max_bytes].decode(errors="ignore"),
                    truncated=info["truncated"] or len(raw) > max_bytes or last < info["pages"])
    return info
