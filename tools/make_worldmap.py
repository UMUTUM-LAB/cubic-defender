#!/usr/bin/env python3
"""Génère crates/nguba-ui/ui/world.js : fond de carte du monde pour la vue « Carte ».

Source : Natural Earth (domaine public), ne_110m_admin_0_countries.geojson pour les
contours et ne_50m_admin_0_countries.geojson pour les points d'étiquette (petits pays).
Projection « Natural Earth I » précalculée : l'interface n'a qu'à dessiner des chemins SVG.

Usage : make_worldmap.py <110m.geojson> <50m.geojson> <sortie.js>
"""
import json, math, sys

SCALE = 165.0

def proj(lon, lat):
    l, p = math.radians(lon), math.radians(max(-62.0, min(84.0, lat)))
    p2 = p * p
    p4 = p2 * p2
    x = l * (0.8707 - 0.131979 * p2 + p4 * (-0.013791 + p4 * (0.003971 * p2 - 0.001529 * p4)))
    y = p * (1.007226 + p2 * (0.015085 + p4 * (-0.044475 + 0.028874 * p2 - 0.005916 * p4)))
    return x, y

X0, _ = proj(-180, 0)
_, Y0 = proj(0, 84)
_, Y1 = proj(0, -62)
W = round(-2 * X0 * SCALE)
H = round((Y0 - Y1) * SCALE)

def xy(lon, lat):
    x, y = proj(lon, lat)
    return (x - X0) * SCALE, (Y0 - y) * SCALE

def ring_path(ring):
    pts, out, last = [xy(*c[:2]) for c in ring], [], None
    for x, y in pts:
        q = (round(x, 1), round(y, 1))
        if q != last:
            out.append(q)
            last = q
    if len(out) < 3:
        return ""
    s = "M%s,%s" % (fmt(out[0][0]), fmt(out[0][1]))
    for i in range(1, len(out)):
        dx, dy = out[i][0] - out[i - 1][0], out[i][1] - out[i - 1][1]
        s += "l%s,%s" % (fmt(dx), fmt(dy))
    return s + "z"

def fmt(v):
    v = round(v, 1)
    s = ("%.1f" % v).rstrip("0").rstrip(".")
    if s.startswith("0."):
        s = s[1:]
    elif s.startswith("-0."):
        s = "-" + s[2:]
    return s if s not in ("", "-") else "0"

# Territoires absents de Natural Earth 50m (rattachés ailleurs) : point approximatif.
EXTRA = {
    "BQ": ("Pays-Bas caribéens", -68.26, 12.18), "BV": ("Île Bouvet", 3.36, -54.42),
    "CC": ("Îles Cocos", 96.83, -12.17), "CX": ("Île Christmas", 105.69, -10.48),
    "GF": ("Guyane", -53.2, 4.0), "GI": ("Gibraltar", -5.35, 36.14),
    "GP": ("Guadeloupe", -61.55, 16.25), "MQ": ("Martinique", -61.02, 14.64),
    "RE": ("La Réunion", 55.53, -21.12), "SJ": ("Svalbard", 16.0, 78.5),
    "TK": ("Tokelau", -171.85, -9.2), "UM": ("Îles mineures éloignées des États-Unis", -160.0, 0.8),
    "YT": ("Mayotte", 45.15, -12.83),
}

def main():
    a, b, dst = sys.argv[1:4]
    shapes, out = {}, {}
    for f in json.load(open(a, encoding="utf-8"))["features"]:
        p = f["properties"]
        iso = p["ISO_A2_EH"]
        if iso in ("-99", "AQ"):
            continue
        g = f["geometry"]
        polys = g["coordinates"] if g["type"] == "MultiPolygon" else [g["coordinates"]]
        d = "".join(ring_path(r) for poly in polys for r in poly)
        shapes[iso] = shapes.get(iso, "") + d
    for f in json.load(open(b, encoding="utf-8"))["features"]:
        p = f["properties"]
        iso = p["ISO_A2_EH"]
        if iso in ("-99", "AQ") or iso in out:
            continue
        x, y = xy(p["LABEL_X"], p["LABEL_Y"])
        out[iso] = {"n": p["NAME_FR"] or p["NAME"], "c": [round(x, 1), round(y, 1)]}
    for iso, (n, lon, lat) in EXTRA.items():
        if iso not in out:
            x, y = xy(lon, lat)
            out[iso] = {"n": n, "c": [round(x, 1), round(y, 1)]}
    for iso, d in shapes.items():
        out.setdefault(iso, {"n": iso, "c": [0, 0]})["d"] = d
    js = ("// Généré par tools/make_worldmap.py. Fond de carte : Natural Earth (domaine public).\n"
          "// Projection Natural Earth I. n = nom, c = point d'étiquette, d = contour SVG.\n"
          "window.WORLD = " + json.dumps({"w": W, "h": H, "countries": out}, ensure_ascii=False,
                                         separators=(",", ":"), sort_keys=True) + ";\n")
    open(dst, "w", encoding="utf-8").write(js)
    print(f"{len(out)} pays, {len(shapes)} contours, {W}x{H}, {len(js)} octets")

main()
