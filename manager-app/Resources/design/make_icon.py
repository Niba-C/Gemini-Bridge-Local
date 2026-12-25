"""Turn the Nano Banana JPG (tile on white background) into a macOS-grid
1024x1024 transparent PNG + .iconset."""
import sys
from pathlib import Path
from PIL import Image, ImageDraw, ImageFilter

src, out_dir = Path(sys.argv[1]), Path(sys.argv[2])
out_dir.mkdir(parents=True, exist_ok=True)
img = Image.open(src).convert("RGB")
W, H = img.size

# Locate the dark tile: rows/cols where enough pixels are clearly non-white.
gray = img.convert("L")
px = gray.load()
def dark_count_row(y): return sum(1 for x in range(W) if px[x, y] < 150)
def dark_count_col(x): return sum(1 for y in range(H) if px[x, y] < 150)
rows = [y for y in range(H) if dark_count_row(y) > W * 0.25]
cols = [x for x in range(W) if dark_count_col(x) > H * 0.25]
top, bottom, left, right = rows[0], rows[-1], cols[0], cols[-1]
print("tile bbox", left, top, right, bottom, "size", right - left, bottom - top)

# Slight inset so no white antialiased edge survives, make it square.
inset = 4
side = min(right - left, bottom - top) - 2 * inset
cx, cy = (left + right) / 2, (top + bottom) / 2
box = (round(cx - side / 2), round(cy - side / 2), round(cx + side / 2), round(cy + side / 2))
tile = img.crop(box)

# Apple macOS icon grid: 824x824 rounded tile inside 1024 canvas.
CANVAS, TILE = 1024, 824
SS = 4  # supersample the mask for smooth corners
tile = tile.resize((TILE, TILE), Image.LANCZOS)
radius = int(TILE * 0.2237)
mask_big = Image.new("L", (TILE * SS, TILE * SS), 0)
ImageDraw.Draw(mask_big).rounded_rectangle(
    (0, 0, TILE * SS - 1, TILE * SS - 1), radius=radius * SS, fill=255)
mask = mask_big.resize((TILE, TILE), Image.LANCZOS)

canvas = Image.new("RGBA", (CANVAS, CANVAS), (0, 0, 0, 0))
off = (CANVAS - TILE) // 2
# Soft drop shadow like system icons.
shadow = Image.new("RGBA", (CANVAS, CANVAS), (0, 0, 0, 0))
sh_mask = Image.new("L", (CANVAS, CANVAS), 0)
sh_mask.paste(mask, (off, off + 10))
shadow.putalpha(sh_mask.point(lambda a: int(a * 0.30)))
shadow = shadow.filter(ImageFilter.GaussianBlur(14))
canvas = Image.alpha_composite(canvas, shadow)
tile_rgba = tile.convert("RGBA")
tile_rgba.putalpha(mask)
canvas.alpha_composite(tile_rgba, (off, off))
master = out_dir / "AppIcon-1024.png"
canvas.save(master)

iconset = out_dir / "AppIcon.iconset"
iconset.mkdir(exist_ok=True)
for base in (16, 32, 128, 256, 512):
    for scale in (1, 2):
        size = base * scale
        name = f"icon_{base}x{base}{'@2x' if scale == 2 else ''}.png"
        canvas.resize((size, size), Image.LANCZOS).save(iconset / name)
print("ok", master)
