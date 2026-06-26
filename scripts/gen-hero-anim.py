#!/usr/bin/env python3
"""Render an ORIGINAL halftone creature catching a fly, as a 24fps frame loop.

Original character + procedural halftone shading (Pillow). Not derived from any
third-party artwork. Output: transparent PNG frames -> animated WebP.
"""
import math
import os
import sys

from PIL import Image, ImageDraw, ImageFilter

# ---- config ----------------------------------------------------------------
W, H = 460, 560          # final frame size
S = 3                    # supersample factor for anti-aliasing
N = 72                   # frames (72 / 24fps = 3.0s loop)
CELL = 8                 # halftone cell size (final px)
INK = (38, 38, 47)       # #26262f
GREEN = (87, 221, 143)   # #57dd8f
GREEN_HI = (151, 240, 188)
WING = (207, 233, 216)
OUT = os.path.join(os.path.dirname(__file__), "frames")
os.makedirs(OUT, exist_ok=True)


def clamp(v, lo=0.0, hi=1.0):
    return max(lo, min(hi, v))


def smoothstep(a, b, x):
    if a == b:
        return 0.0 if x < a else 1.0
    t = clamp((x - a) / (b - a))
    return t * t * (3 - 2 * t)


def lerp(a, b, t):
    return a + (b - a) * t


def ease(t):
    return t * t * (3 - 2 * t)


def qbez(p0, p1, p2, t):
    u = 1 - t
    x = u * u * p0[0] + 2 * u * t * p1[0] + t * t * p2[0]
    y = u * u * p0[1] + 2 * u * t * p1[1] + t * t * p2[1]
    return (x, y)


def draw_creature(p):
    """Render one frame for loop-phase p in [0,1). Returns RGBA at final size."""
    sw, sh = W * S, H * S
    img = Image.new("RGBA", (sw, sh), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    def sc(v):
        return v * S

    # --- animation timeline -------------------------------------------------
    # Body stays static (so the animated WebP can frame-diff); only the fly,
    # tongue, mouth and eyes move. Matches the reference, keeps the file small.
    bob = 0.0
    # mouth open amount (0..1), opens for the catch
    mouth = smoothstep(0.50, 0.58, p) - smoothstep(0.62, 0.70, p)
    # tongue extension 0..1
    tongue = smoothstep(0.52, 0.60, p) - smoothstep(0.62, 0.70, p)
    tongue = clamp(tongue)
    # fly visibility (caught at ~0.61)
    fly_on = not (0.62 <= p <= 0.92)

    # body geometry
    cx, cy = 230.0, 312.0 + bob
    rx, ry = 150.0, 182.0

    # fly anchor (catch point), upper-left of the snout
    anchor = (118.0, 150.0)
    # fly wandering path (periodic): drifts in from off-screen upper-left
    wx = anchor[0] + 26 * math.sin(p * 2 * math.pi * 1.0) + 14 * math.sin(p * 2 * math.pi * 2.3 + 1)
    wy = anchor[1] + 18 * math.cos(p * 2 * math.pi * 1.0) + 10 * math.sin(p * 2 * math.pi * 1.7)
    # settle onto the anchor during the catch window
    settle = smoothstep(0.42, 0.55, p) - smoothstep(0.66, 0.78, p)
    fly = (lerp(wx, anchor[0], settle), lerp(wy, anchor[1], settle))

    mouth_pt = (cx + 6, cy + 18)

    # --- ground shadow ------------------------------------------------------
    sh_img = Image.new("RGBA", (sw, sh), (0, 0, 0, 0))
    sd = ImageDraw.Draw(sh_img)
    sd.ellipse([sc(cx - 96), sc(500 + bob * 0.3), sc(cx + 96), sc(540 + bob * 0.3)],
               fill=(38, 38, 47, 60))
    sh_img = sh_img.filter(ImageFilter.GaussianBlur(sc(5)))
    img.alpha_composite(sh_img)

    # --- legs (behind body) -------------------------------------------------
    step = 0.0
    for side, sx in ((-1, cx - 64), (1, cx + 64)):
        foot = qbez((sx, cy + 150), (sx + side * 6, cy + 188),
                    (sx + side * 30, cy + 196 + step * side * 0.4), 1.0)
        pts = [qbez((sx, cy + 150), (sx + side * 4, cy + 190),
                    (sx + side * 30, cy + 196 + step * side * 0.4), t / 10) for t in range(11)]
        d.line([(sc(x), sc(y)) for x, y in pts], fill=INK + (255,),
               width=int(sc(9)), joint="curve")
        d.ellipse([sc(foot[0] - 5), sc(foot[1] - 5), sc(foot[0] + 5), sc(foot[1] + 5)], fill=INK + (255,))

    # --- body mask + halftone shading --------------------------------------
    mask = Image.new("L", (sw, sh), 0)
    md = ImageDraw.Draw(mask)
    md.ellipse([sc(cx - rx), sc(cy - ry), sc(cx + rx), sc(cy + ry)], fill=255)

    # light base fill of the body
    base = Image.new("RGBA", (sw, sh), (0, 0, 0, 0))
    bd = ImageDraw.Draw(base)
    bd.ellipse([sc(cx - rx), sc(cy - ry), sc(cx + rx), sc(cy + ry)], fill=(231, 231, 227, 255))
    img.alpha_composite(Image.composite(base, Image.new("RGBA", (sw, sh), (0, 0, 0, 0)), mask))

    # halftone dots driven by an analytic shading function
    dots = Image.new("RGBA", (sw, sh), (0, 0, 0, 0))
    dd = ImageDraw.Draw(dots)
    maxr = CELL * 0.62
    y = cy - ry
    while y <= cy + ry:
        x = cx - rx
        while x <= cx + rx:
            nx = (x - cx) / rx
            ny = (y - cy) / ry
            r2 = nx * nx + ny * ny
            if r2 <= 1.02:
                vg = (ny + 1) / 2 * 0.55                       # darker lower
                eg = smoothstep(0.45, 1.0, r2) * 0.55          # darker at rim
                hl = math.exp(-(((nx + 0.42) ** 2 + (ny + 0.5) ** 2) / 0.22)) * 0.7
                dk = clamp(0.12 + vg + eg - hl)
                rr = dk * maxr
                if rr > 0.35:
                    dd.ellipse([sc(x - rr), sc(y - rr), sc(x + rr), sc(y + rr)], fill=INK + (255,))
            x += CELL
        y += CELL
    img.alpha_composite(Image.composite(dots, Image.new("RGBA", (sw, sh), (0, 0, 0, 0)), mask))

    # body outline
    d.ellipse([sc(cx - rx), sc(cy - ry), sc(cx + rx), sc(cy + ry)],
              outline=INK + (255,), width=int(sc(3)))

    # --- antenna ------------------------------------------------------------
    sway = 0.0
    ax, ay = cx + sway * 0.4, cy - ry
    d.line([(sc(ax), sc(ay)), (sc(ax + sway), sc(ay - 46))], fill=INK + (255,), width=int(sc(7)))
    bx, by = ax + sway, ay - 56
    d.ellipse([sc(bx - 13), sc(by - 13), sc(bx + 13), sc(by + 13)], fill=GREEN + (255,),
              outline=INK + (255,), width=int(sc(3)))

    # --- eyes (look toward the fly) ----------------------------------------
    for ex, ey in ((cx - 46, cy - 58), (cx + 40, cy - 58)):
        er = 27
        d.ellipse([sc(ex - er), sc(ey - er), sc(ex + er), sc(ey + er)],
                  fill=(247, 247, 243, 255), outline=INK + (255,), width=int(sc(3)))
        dx, dy = fly[0] - ex, fly[1] - ey
        dl = math.hypot(dx, dy) or 1
        px, py = ex + dx / dl * 11, ey + dy / dl * 11
        pr = 10
        d.ellipse([sc(px - pr), sc(py - pr), sc(px + pr), sc(py + pr)], fill=INK + (255,))
        d.ellipse([sc(px - pr - 1 + 3), sc(py - pr - 1 + 1), sc(px - pr + 6), sc(py - pr + 8)],
                  fill=(247, 247, 243, 255))

    # --- mouth --------------------------------------------------------------
    mh = 4 + mouth * 26
    mw = 9 + mouth * 13
    d.ellipse([sc(mouth_pt[0] - mw), sc(mouth_pt[1] - mh), sc(mouth_pt[0] + mw), sc(mouth_pt[1] + mh)],
              fill=INK + (255,))
    if mouth > 0.25:  # inner mouth tint
        d.ellipse([sc(mouth_pt[0] - mw * 0.5), sc(mouth_pt[1] - mh * 0.4),
                   sc(mouth_pt[0] + mw * 0.5), sc(mouth_pt[1] + mh * 0.55)], fill=(120, 40, 52, 255))

    # --- tongue (flicks out to the fly) ------------------------------------
    if tongue > 0.01:
        ctrl = (lerp(mouth_pt[0], fly[0], 0.45) - 40, lerp(mouth_pt[1], fly[1], 0.45) - 6)
        seg = 26
        last = None
        for i in range(seg + 1):
            t = i / seg * tongue
            x, y = qbez(mouth_pt, ctrl, fly, t)
            w = lerp(9, 5, i / seg)
            if last:
                d.line([(sc(last[0]), sc(last[1])), (sc(x), sc(y))], fill=GREEN + (255,),
                       width=int(sc(w)), joint="curve")
            last = (x, y)
        if last:
            d.ellipse([sc(last[0] - 6), sc(last[1] - 6), sc(last[0] + 6), sc(last[1] + 6)], fill=GREEN + (255,))

    # --- fly ----------------------------------------------------------------
    if fly_on:
        fx, fy = fly
        # wings
        for wsx in (-1, 1):
            wing = Image.new("RGBA", (sw, sh), (0, 0, 0, 0))
            wd = ImageDraw.Draw(wing)
            wd.ellipse([sc(fx + wsx * 10 - 11), sc(fy - 9 - 6), sc(fx + wsx * 10 + 11), sc(fy - 9 + 6)],
                       fill=WING + (200,))
            wing = wing.rotate(0)
            img.alpha_composite(wing)
        # body
        d.ellipse([sc(fx - 8), sc(fy - 10), sc(fx + 8), sc(fy + 10)], fill=INK + (255,))
        d.ellipse([sc(fx - 9), sc(fy - 4), sc(fx + 9), sc(fy + 8)], fill=INK + (255,))
        # eyes
        d.ellipse([sc(fx - 6), sc(fy - 9), sc(fx - 1), sc(fy - 4)], fill=GREEN_HI + (255,))
        d.ellipse([sc(fx + 1), sc(fy - 9), sc(fx + 6), sc(fy - 4)], fill=GREEN_HI + (255,))
        # legs
        for lx in (-1, 1):
            d.line([(sc(fx + lx * 4), sc(fy + 8)), (sc(fx + lx * 9), sc(fy + 16))],
                   fill=INK + (255,), width=int(sc(2)))

    return img.resize((W, H), Image.LANCZOS)


def main():
    args = sys.argv[1:]
    if args and args[0] == "preview":
        for p in (0.0, 0.42, 0.58, 0.70):
            f = draw_creature(p)
            f.save(os.path.join(OUT, f"preview_{int(p*100):03d}.png"))
        print("preview frames written")
        return
    for i in range(N):
        p = i / N
        draw_creature(p).save(os.path.join(OUT, f"f_{i:03d}.png"))
        if i % 12 == 0:
            print(f"  frame {i}/{N}")
    print(f"rendered {N} frames")


if __name__ == "__main__":
    main()
