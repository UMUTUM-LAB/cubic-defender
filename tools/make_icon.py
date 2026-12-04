"""Génère l'icône (cube isométrique) dans les couleurs du thème.
Usage : python3 tools/make_icon.py <fond> <face_haut> <face_gauche> <face_droite>
Couleurs en hexadécimal, ex. 10172b 7aa2ff 4f7cff 2f56d6
"""
import sys
from PIL import Image, ImageDraw

def hx(s): return tuple(int(s[i:i+2], 16) for i in (0, 2, 4)) + (255,)

def cube(sz, bg, top_c, left_c, right_c):
    S = sz * 4
    im = Image.new("RGBA", (S, S), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
    d.rounded_rectangle([0, 0, S - 1, S - 1], radius=S * 0.22, fill=bg)
    cx, cy, a = S / 2, S / 2, S * 0.30
    d.polygon([(cx, cy - a), (cx + a * .87, cy - a / 2), (cx, cy), (cx - a * .87, cy - a / 2)], fill=top_c)
    d.polygon([(cx - a * .87, cy - a / 2), (cx, cy), (cx, cy + a), (cx - a * .87, cy + a / 2)], fill=left_c)
    d.polygon([(cx + a * .87, cy - a / 2), (cx, cy), (cx, cy + a), (cx + a * .87, cy + a / 2)], fill=right_c)
    return im.resize((sz, sz), Image.LANCZOS)

if __name__ == "__main__":
    bg, t, l, r = (hx(c) for c in sys.argv[1:5])
    big = cube(512, bg, t, l, r)
    big.save("crates/cubic-ui/icons/icon.png"); big.save("crates/cubic-ui/ui/logo.png")
    big.save("crates/cubic-ui/icons/icon.ico", sizes=[(s, s) for s in (16, 24, 32, 48, 64, 128, 256)])
