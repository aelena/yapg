"""Draw the PWA icons in web/icons/. Needs Pillow: python scripts/make_icons.py web/icons"""
import sys
from pathlib import Path

from PIL import Image, ImageDraw

BG = (15, 17, 21, 255)       # --bg
CARD = (26, 29, 36, 255)     # --card
ACCENT = (108, 140, 255, 255)  # --accent

out = Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
S = 2048  # draw big, downsample for smooth edges


def key(draw: ImageDraw.ImageDraw, cx: float, cy: float, scale: float) -> None:
    """A key centred near (cx, cy); scale 1.0 spans about 70% of the canvas width."""
    u = S * scale
    w = 0.085 * u  # stroke width
    # bow: a ring on the left
    r = 0.17 * u
    bx = cx - 0.20 * u
    draw.ellipse([bx - r, cy - r, bx + r, cy + r], outline=ACCENT, width=int(w))
    # shaft
    x0, x1 = bx + r - w * 0.3, cx + 0.36 * u
    draw.rectangle([x0, cy - w / 2, x1, cy + w / 2], fill=ACCENT)
    # two teeth
    for tx, th in ((x1 - w, 0.14 * u), (x1 - 2.6 * w, 0.10 * u)):
        draw.rectangle([tx, cy, tx + w, cy + th], fill=ACCENT)


def icon(size: int, maskable: bool) -> Image.Image:
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    if maskable:
        d.rectangle([0, 0, S, S], fill=BG)  # full bleed; the OS crops it
        key(d, S * 0.5, S * 0.47, 0.62)     # inside the 80% safe zone
    else:
        pad = S * 0.04
        d.rounded_rectangle([pad, pad, S - pad, S - pad], radius=S * 0.22, fill=BG,
                            outline=CARD, width=int(S * 0.02))
        key(d, S * 0.5, S * 0.47, 0.80)
    return img.resize((size, size), Image.LANCZOS)


icon(192, False).save(out / "icon-192.png", optimize=True)
icon(512, False).save(out / "icon-512.png", optimize=True)
icon(512, True).save(out / "icon-maskable-512.png", optimize=True)
icon(180, True).convert("RGB").save(out / "apple-touch-icon.png", optimize=True)
icon(32, False).save(out / "favicon-32.png", optimize=True)
print("wrote", sorted(p.name for p in out.iterdir()))
