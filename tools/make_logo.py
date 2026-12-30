"""Draw the ReachSight logo (assets/logo.png, assets/reachsight.ico). Needs Pillow; build-time only.

The mark: a lens (an eye shape) seen on a dark tile. One path enters from the left, passes three gates
(the filters, routes and firewalls ReachSight checks) and ends on a lit target in the centre of the lens.
"""
import math
import os

from PIL import Image, ImageDraw, ImageFilter

S = 2048  # draw large, scale down: smooth edges without anti-aliasing support in ImageDraw
BG_TOP, BG_BOT = (16, 24, 32), (9, 13, 18)
TEAL, TEAL_DIM, WHITE = (46, 230, 197), (30, 120, 108), (238, 246, 244)


def lens_points(cx, cy, w, h, n=200):
    top = [(cx - w / 2 + w * i / n, cy - h / 2 * math.sin(math.pi * i / n)) for i in range(n + 1)]
    bot = [(cx + w / 2 - w * i / n, cy + h / 2 * math.sin(math.pi * i / n)) for i in range(n + 1)]
    return top + bot


def draw():
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    bg = Image.new("RGBA", (S, S))
    gd = ImageDraw.Draw(bg)
    for y in range(S):
        t = y / S
        gd.line([(0, y), (S, y)], fill=tuple(int(a + (b - a) * t) for a, b in zip(BG_TOP, BG_BOT)) + (255,))
    mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, S - 1, S - 1], radius=int(S * 0.22), fill=255)
    img.paste(bg, (0, 0), mask)

    d = ImageDraw.Draw(img)
    cx, cy = S * 0.5, S * 0.5
    lw = int(S * 0.045)
    # the lens outline
    ring = Image.new("L", (S, S), 0)
    rd = ImageDraw.Draw(ring)
    rd.polygon(lens_points(cx, cy, S * 0.74 + lw, S * 0.50 + lw), fill=255)
    rd.polygon(lens_points(cx, cy, S * 0.74 - lw * 1.6, S * 0.50 - lw), fill=0)
    img.paste(Image.new("RGBA", (S, S), TEAL + (255,)), (0, 0), ring)
    d = ImageDraw.Draw(img)
    # three gates across the path, getting brighter towards the target
    for k, gx in enumerate((0.29, 0.365, 0.44)):
        x = S * gx - S * 0.05
        col = tuple(int(a + (b - a) * (k / 2)) for a, b in zip(TEAL_DIM, TEAL))
        d.rounded_rectangle([x - lw * 0.45, cy - S * 0.085, x + lw * 0.45, cy + S * 0.085], radius=lw // 2, fill=col)
    # the path: from outside the tile edge to the target
    d.line([(S * 0.06, cy), (cx - S * 0.02, cy)], fill=WHITE, width=int(lw * 0.8))
    # the target: glow, ring, core
    glow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    ImageDraw.Draw(glow).ellipse([cx - S * 0.16, cy - S * 0.16, cx + S * 0.16, cy + S * 0.16], fill=TEAL + (150,))
    glow = glow.filter(ImageFilter.GaussianBlur(S * 0.05))
    glow.putalpha(Image.composite(glow.getchannel("A"), Image.new("L", (S, S), 0), mask))
    img = Image.alpha_composite(img, glow)
    d = ImageDraw.Draw(img)
    r = S * 0.105
    d.ellipse([cx - r, cy - r, cx + r, cy + r], outline=WHITE, width=int(lw * 0.8))
    r2 = S * 0.05
    d.ellipse([cx + S * 0.02 - r2, cy - r2, cx + S * 0.02 + r2, cy + r2], fill=TEAL)
    return img


def main():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out = os.path.join(root, "assets")
    os.makedirs(out, exist_ok=True)
    big = draw()
    big.resize((512, 512), Image.LANCZOS).save(os.path.join(out, "logo.png"))
    big.resize((256, 256), Image.LANCZOS).save(os.path.join(out, "reachsight.ico"),
                                               sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
    print("wrote assets/logo.png and assets/reachsight.ico")


if __name__ == "__main__":
    main()
