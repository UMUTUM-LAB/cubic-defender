#!/usr/bin/env python3
"""Génère les diagrammes UML de la documentation.

Chaque diagramme existe en deux formes :
- source PlantUML (.puml), à ouvrir dans n'importe quel outil PlantUML ;
- rendu SVG dessiné directement par ce script (aucun outil externe requis).

Le nom du produit vient de docs/produit.json (clé « nom ») : pour renommer le
logiciel, changez-le là puis relancez `python3 docs/outils/construire.py`.

Usage : python3 generer_uml.py [dossier_de_sortie]
"""
import html
import json
import math
import sys
from pathlib import Path

ICI = Path(__file__).resolve().parent
PRODUIT = json.loads((ICI.parent / "produit.json").read_text(encoding="utf-8"))
NOM = PRODUIT["nom"]

ACCENT = "#4f7cff"
ACCENT_PALE = "#eef2ff"
TRAIT = "#334155"
TEXTE = "#0f172a"
GRIS = "#64748b"
FOND_GROUPE = "#f8fafc"
POLICE = "DejaVu Sans, Arial, Helvetica, sans-serif"


def esc(s):
    return html.escape(str(s), quote=True)


def text_w(s, size=12):
    """Largeur approximative d'un texte (police sans empattement)."""
    return len(str(s)) * size * 0.56


class Svg:
    def __init__(self, w, h, titre):
        self.w, self.h, self.titre = w, h, titre
        self.parts = []

    def add(self, s):
        self.parts.append(s)

    def rect(self, x, y, w, h, fill="#fff", stroke=TRAIT, rx=6, dash=None, sw=1.3):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        self.add(f'<rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" rx="{rx}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{d}/>')

    def text(self, x, y, s, size=12, anchor="middle", weight="normal", fill=TEXTE, italic=False):
        st = ' font-style="italic"' if italic else ""
        self.add(f'<text x="{x:.1f}" y="{y:.1f}" font-size="{size}" text-anchor="{anchor}" font-weight="{weight}" fill="{fill}"{st}>{esc(s)}</text>')

    def line(self, x1, y1, x2, y2, stroke=TRAIT, dash=None, arrow=None, sw=1.3):
        d = f' stroke-dasharray="{dash}"' if dash else ""
        m = f' marker-end="url(#{arrow})"' if arrow else ""
        self.add(f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" stroke="{stroke}" stroke-width="{sw}"{d}{m}/>')

    def render(self):
        defs = f"""<defs>
<marker id="plein" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="9" markerHeight="9" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{TRAIT}"/></marker>
<marker id="ouvert" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="9" markerHeight="9" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10" fill="none" stroke="{TRAIT}" stroke-width="1.4"/></marker>
<marker id="herit" viewBox="0 0 12 12" refX="12" refY="6" markerWidth="12" markerHeight="12" orient="auto-start-reverse"><path d="M0,0 L12,6 L0,12 z" fill="#fff" stroke="{TRAIT}" stroke-width="1.2"/></marker>
<marker id="losange" viewBox="0 0 14 10" refX="0" refY="5" markerWidth="14" markerHeight="10" orient="auto-start-reverse"><path d="M0,5 L7,0 L14,5 L7,10 z" fill="{TRAIT}"/></marker>
</defs>"""
        return (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.w}" height="{self.h}" viewBox="0 0 {self.w} {self.h}" font-family="{POLICE}">\n'
            f"<title>{esc(self.titre)}</title>\n{defs}\n"
            f'<rect width="100%" height="100%" fill="#ffffff"/>\n'
            + "\n".join(self.parts)
            + "\n</svg>\n"
        )


def clip(box, tx, ty):
    """Point du bord du rectangle `box` (x, y, w, h) en direction de (tx, ty)."""
    x, y, w, h = box
    cx, cy = x + w / 2, y + h / 2
    dx, dy = tx - cx, ty - cy
    if dx == 0 and dy == 0:
        return cx, cy
    sx = (w / 2) / abs(dx) if dx else math.inf
    sy = (h / 2) / abs(dy) if dy else math.inf
    s = min(sx, sy)
    return cx + dx * s, cy + dy * s


def clip_ellipse(cx, cy, rx, ry, tx, ty):
    a = math.atan2(ty - cy, tx - cx)
    return cx + rx * math.cos(a), cy + ry * math.sin(a)


def edge(svg, b1, b2, label="", dash=None, arrow="ouvert", label_pos=0.5, start=None):
    c1 = (b1[0] + b1[2] / 2, b1[1] + b1[3] / 2)
    c2 = (b2[0] + b2[2] / 2, b2[1] + b2[3] / 2)
    x1, y1 = clip(b1, *c2)
    x2, y2 = clip(b2, *c1)
    m = ""
    if start:
        m = f' marker-start="url(#{start})"'
    d = f' stroke-dasharray="{dash}"' if dash else ""
    a = f' marker-end="url(#{arrow})"' if arrow else ""
    svg.add(f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" stroke="{TRAIT}" stroke-width="1.2"{d}{a}{m}/>')
    if label:
        lx, ly = x1 + (x2 - x1) * label_pos, y1 + (y2 - y1) * label_pos
        if math.hypot(x2 - x1, y2 - y1) < 130:
            if abs(y2 - y1) < abs(x2 - x1):
                svg.text(lx, ly - 6, label, 10, fill=GRIS)
            else:
                svg.text(lx + 6, ly + 3, label, 10, anchor="start", fill=GRIS)
            return
        w = text_w(label, 10.5) + 8
        svg.add(f'<rect x="{lx - w / 2:.1f}" y="{ly - 9:.1f}" width="{w:.1f}" height="15" fill="#ffffff" opacity="0.92"/>')
        svg.text(lx, ly + 2.5, label, 10.5, fill=GRIS)


def titre(svg, s, sous=""):
    svg.text(24, 34, s, 19, anchor="start", weight="bold")
    if sous:
        svg.text(24, 54, sous, 12, anchor="start", fill=GRIS)


# ---------------------------------------------------------------------------
# Diagrammes de séquence (mise en page automatique)
# ---------------------------------------------------------------------------

def sequence(titre_d, sous, participants, steps, note_bas=""):
    """participants : [(id, libellé, type)] type = acteur | composant | donnees | externe
    steps : ("msg", de, vers, texte) | ("ret", de, vers, texte) | ("self", qui, texte)
            | ("note", texte) | ("alt", texte) | ("else", texte) | ("end",)"""
    col = 190
    x0 = 110
    xs = {p[0]: x0 + i * col for i, p in enumerate(participants)}
    W = x0 + (len(participants) - 1) * col + 280
    top = 80
    y = top + 70
    rows = []
    frames = []
    for s in steps:
        k = s[0]
        if k in ("msg", "ret"):
            rows.append((k, s, y)); y += 34
        elif k == "self":
            rows.append((k, s, y)); y += 52
        elif k == "note":
            lines = s[1].split("\n")
            rows.append((k, s, y + 6)); y += 18 * len(lines) + 34
        elif k == "alt":
            frames.append([s[1], y, []]); y += 40
        elif k == "else":
            frames[-1][2].append((s[1], y)); y += 40
        elif k == "end":
            f = frames.pop(); rows.append(("frame", f, y)); y += 14
    H = y + 70 + (22 if note_bas else 0)
    svg = Svg(W, H, titre_d)
    titre(svg, titre_d, sous)
    # lignes de vie
    for pid, lab, typ in participants:
        x = xs[pid]
        svg.line(x, top + 46, x, H - 40, stroke="#94a3b8", dash="5 4", sw=1)
    # cadres alt (dessinés sous les messages)
    for k, s, yy in rows:
        if k == "frame":
            lab, y1, elses = s
            x1 = min(xs.values()) - 80
            x2 = max(xs.values()) + 80
            svg.rect(x1, y1, x2 - x1, yy - y1, fill="none", stroke="#94a3b8", rx=4, sw=1)
            tw = text_w("alt " + lab, 11) + 14
            svg.add(f'<path d="M{x1},{y1} h{tw} v12 l-8,8 h-{tw - 8} z" fill="#e2e8f0" stroke="#94a3b8"/>')
            svg.text(x1 + 6, y1 + 15, "alt " + lab, 11, anchor="start", weight="bold", fill=TEXTE)
            for el, ey in elses:
                svg.line(x1, ey, x2, ey, stroke="#94a3b8", dash="6 4", sw=1)
                svg.text(x1 + 8, ey + 16, "[" + el + "]", 11, anchor="start", fill=GRIS, italic=True)
    for k, s, yy in rows:
        if k in ("msg", "ret"):
            _, a, b, t = s
            xa, xb = xs[a], xs[b]
            svg.line(xa, yy, xb + (-3 if xb > xa else 3), yy, dash="6 4" if k == "ret" else None,
                     arrow="ouvert" if k == "ret" else "plein")
            svg.text((xa + xb) / 2, yy - 6, t, 11, fill=GRIS if k == "ret" else TEXTE)
        elif k == "self":
            _, a, t = s
            xa = xs[a]
            svg.add(f'<path d="M{xa},{yy} h34 v20 h-31" fill="none" stroke="{TRAIT}" stroke-width="1.2" marker-end="url(#plein)"/>')
            svg.text(xa + 42, yy + 14, t, 11, anchor="start")
        elif k == "note":
            lines = s[1].split("\n")
            w = max(text_w(l, 11) for l in lines) + 20
            cx = (min(xs.values()) + max(xs.values())) / 2
            svg.rect(cx - w / 2, yy - 4, w, 18 * len(lines) + 8, fill="#fffbeb", stroke="#f59e0b", rx=3, sw=1)
            for i, l in enumerate(lines):
                svg.text(cx, yy + 10 + i * 18, l, 11)
    # têtes (en haut et en bas)
    for yy in (top, H - 40 - 6):
        for pid, lab, typ in participants:
            x = xs[pid]
            if typ == "acteur" and yy == top:
                svg.add(f'<circle cx="{x}" cy="{yy + 6}" r="7" fill="#fff" stroke="{TRAIT}" stroke-width="1.3"/>')
                svg.line(x, yy + 13, x, yy + 28); svg.line(x - 10, yy + 18, x + 10, yy + 18)
                svg.line(x, yy + 28, x - 8, yy + 38); svg.line(x, yy + 28, x + 8, yy + 38)
                svg.text(x, yy + 52, lab, 11.5, weight="bold")
                continue
            if typ == "acteur":
                continue
            lines = lab.split("\n")
            w = max(max(text_w(l, 11.5) for l in lines) + 18, 110)
            hh = 22 + 14 * (len(lines) - 1) if yy != top else 34 + 14 * (len(lines) - 1)
            fill = {"composant": ACCENT_PALE, "donnees": "#ecfdf5", "externe": "#fef2f2"}.get(typ, "#fff")
            stroke = {"composant": ACCENT, "donnees": "#10b981", "externe": "#ef4444"}.get(typ, TRAIT)
            by = yy + (46 - hh) if yy == top else yy
            svg.rect(x - w / 2, by, w, hh, fill=fill, stroke=stroke)
            for i, l in enumerate(lines):
                svg.text(x, by + 15 + i * 14 + (5 if yy == top else 0), l, 11.5, weight="bold")
    if note_bas:
        svg.text(24, H - 12, note_bas, 10.5, anchor="start", fill=GRIS, italic=True)
    return svg.render()


# ---------------------------------------------------------------------------
# Diagrammes à boîtes (composants, déploiement, classes, cas d'utilisation)
# ---------------------------------------------------------------------------

def boite(svg, x, y, w, h, titre_b, lignes=(), stereo="", fill="#fff", stroke=TRAIT, titre_fill=None):
    svg.rect(x, y, w, h, fill=fill, stroke=stroke)
    ty = y + 18
    if stereo:
        svg.text(x + w / 2, y + 15, f"«{stereo}»", 10, fill=GRIS, italic=True)
        ty += 12
    svg.text(x + w / 2, ty, titre_b, 12.5, weight="bold")
    yy = ty + 8
    if lignes:
        svg.line(x, yy, x + w, yy, stroke=stroke, sw=1)
        for l in lignes:
            yy += 15
            svg.text(x + 8, yy, l, 10.5, anchor="start", fill="#1e293b")
    return (x, y, w, h)


def classe(svg, x, y, w, nom, attrs, meths, stereo=""):
    h = 28 + (12 if stereo else 0) + 15 * len(attrs) + 15 * len(meths) + 14
    svg.rect(x, y, w, h, fill="#fff", stroke=ACCENT)
    svg.add(f'<rect x="{x}" y="{y}" width="{w}" height="{24 + (12 if stereo else 0)}" rx="6" fill="{ACCENT_PALE}" stroke="{ACCENT}" stroke-width="1.3"/>')
    ty = y + 17
    if stereo:
        svg.text(x + w / 2, y + 13, f"«{stereo}»", 9.5, fill=GRIS, italic=True)
        ty += 11
    svg.text(x + w / 2, ty, nom, 12, weight="bold")
    yy = y + 24 + (12 if stereo else 0)
    for a in attrs:
        yy += 15
        svg.text(x + 7, yy - 2, a, 10, anchor="start", fill="#1e293b")
    yy += 5
    svg.line(x, yy, x + w, yy, stroke=ACCENT, sw=1)
    for m in meths:
        yy += 15
        svg.text(x + 7, yy - 1, m, 10, anchor="start", fill="#1e293b")
    return (x, y, w, h)


def groupe(svg, x, y, w, h, nom, fill=FOND_GROUPE, stroke="#94a3b8"):
    svg.rect(x, y, w, h, fill=fill, stroke=stroke, rx=10, dash="6 4", sw=1.1)
    svg.text(x + 12, y + 18, nom, 12, anchor="start", weight="bold", fill="#475569")


# ----- 1. Cas d'utilisation -------------------------------------------------

def cas_utilisation():
    svg = Svg(1500, 1070, "Cas d'utilisation")
    titre(svg, f"{NOM} : diagramme des cas d'utilisation",
          "Ce que chaque acteur peut faire. Les actions marquées (UAC) demandent l'accord administrateur de Windows.")
    paquets = [
        ("Protection antivirus", 250, 80, [
            "Activer / désactiver la protection (UAC)", "Lancer une analyse rapide / complète",
            "Analyser des dossiers, fichiers, clé USB", "Planifier les analyses automatiques (UAC)",
            "Restaurer / supprimer de la quarantaine (UAC)", "Consulter le journal"]),
        ("Réseau (périmètre autorisé)", 760, 80, [
            "Déclarer le périmètre autorisé", "Découvrir les appareils du réseau",
            "Scanner les ports et services", "Capturer le trafic (pktmon, UAC)",
            "Produire un rapport d'audit", "Consulter la carte des menaces"]),
        ("Intelligence réseau", 250, 520, [
            "Consulter les anomalies expliquées", "Marquer « c'est normal »",
            "Simuler une riposte (dry-run)", "Appliquer la riposte / isoler (UAC)"]),
        ("Confidentialité", 760, 520, [
            "Voir le trafic par programme", "Gérer les programmes au démarrage",
            "Voir l'accès caméra et micro", "Bloquer un programme au pare-feu (UAC)"]),
        ("Protection avancée", 250, 800, [
            "Restaurer une version du coffre (UAC)", "Tester une commande (anti-exploit)",
            "Calculer le score de risque d'un programme"]),
        ("Réglages", 760, 800, [
            "Mettre à jour les signatures", "Mettre à jour l'application (UAC)",
            "Choisir thème et notifications"]),
    ]
    svg.rect(220, 70, 1060, 950, fill="#fcfcfd", stroke="#cbd5e1", rx=14)
    svg.text(750, 92 - 4, f"Système {NOM}", 12, weight="bold", fill=GRIS)
    ADMIN = {"Activer / désactiver la protection (UAC)", "Planifier les analyses automatiques (UAC)",
             "Restaurer / supprimer de la quarantaine (UAC)", "Capturer le trafic (pktmon, UAC)",
             "Appliquer la riposte / isoler (UAC)", "Bloquer un programme au pare-feu (UAC)",
             "Restaurer une version du coffre (UAC)", "Mettre à jour l'application (UAC)"}
    SECOND = {"Lancer une analyse rapide / complète": ["Service"], "Analyser des dossiers, fichiers, clé USB": ["Service"],
              "Planifier les analyses automatiques (UAC)": ["Service"], "Mettre à jour les signatures": ["Service", "Dépôt"],
              "Mettre à jour l'application (UAC)": ["Dépôt"], "Consulter la carte des menaces": ["OSINT"],
              "Produire un rapport d'audit": ["OSINT"], "Scanner les ports et services": ["OSINT"],
              "Consulter les anomalies expliquées": ["OSINT"]}
    for nom, px, py, cas in paquets:
        hh = 40 + 52 * len(cas)
        groupe(svg, px, py + 14, 480, hh, nom)
        for i, c in enumerate(cas):
            cx, cy = px + 225, py + 14 + 52 + i * 52
            adm = c in ADMIN
            fill, st = ("#fef9c3", "#eab308") if adm else (ACCENT_PALE, ACCENT)
            svg.add(f'<ellipse cx="{cx}" cy="{cy}" rx="190" ry="20" fill="{fill}" stroke="{st}" stroke-width="1.2"/>')
            svg.text(cx, cy + 4, c.replace(" (UAC)", ""), 11)
            tx = px + 420
            for j, t in enumerate(SECOND.get(c, [])):
                w = text_w(t, 9) + 10
                svg.rect(tx, cy - 8 - 0 + j * 0, w, 16, fill="#fef2f2" if t != "Service" else "#ffedd5", stroke="#ef4444" if t != "Service" else "#f97316", rx=8, sw=1)
                svg.text(tx + w / 2, cy + 3.5, t, 9, weight="bold", fill="#7f1d1d" if t != "Service" else "#7c2d12")
                tx += w + 4

    def acteur(x, y, nom):
        svg.add(f'<circle cx="{x}" cy="{y}" r="11" fill="#fff" stroke="{TRAIT}" stroke-width="1.5"/>')
        svg.line(x, y + 11, x, y + 40, sw=1.5); svg.line(x - 16, y + 22, x + 16, y + 22, sw=1.5)
        svg.line(x, y + 40, x - 12, y + 58, sw=1.5); svg.line(x, y + 40, x + 12, y + 58, sw=1.5)
        for i, l in enumerate(nom.split("\n")):
            svg.text(x, y + 76 + i * 14, l, 11.5, weight="bold")

    acteur(110, 300, "Utilisateur")
    acteur(110, 600, "Administrateur\n(accord UAC)")
    svg.add(f'<line x1="110" y1="580" x2="110" y2="410" stroke="{TRAIT}" stroke-width="1.2" marker-end="url(#herit)"/>')
    svg.text(122, 500, "est un", 10, anchor="start", fill=GRIS, italic=True)
    svg.line(128, 325, 220, 325, stroke=ACCENT, sw=1.6); svg.line(128, 625, 220, 625, stroke="#eab308", sw=1.6)
    acteur(1390, 200, "Service\nWindows (SYSTEM)")
    acteur(1390, 500, "Sources OSINT\n(NVD, abuse.ch)")
    acteur(1390, 800, "Dépôt de\nmises à jour")
    for y, c in ((225, "#f97316"), (525, "#ef4444"), (825, "#ef4444")):
        svg.line(1280, y, 1372, y, stroke=c, sw=1.6)
    # légende
    ly = 1040
    svg.add(f'<ellipse cx="260" cy="{ly}" rx="26" ry="10" fill="{ACCENT_PALE}" stroke="{ACCENT}"/>')
    svg.text(295, ly + 4, "lancé par l'utilisateur", 11, anchor="start")
    svg.add(f'<ellipse cx="480" cy="{ly}" rx="26" ry="10" fill="#fef9c3" stroke="#eab308"/>')
    svg.text(515, ly + 4, "demande l'accord administrateur (fenêtre UAC)", 11, anchor="start")
    svg.rect(850, ly - 8, 52, 16, fill="#ffedd5", stroke="#f97316", rx=8, sw=1)
    svg.text(876, ly + 3.5, "Service", 9, weight="bold", fill="#7c2d12")
    svg.rect(906, ly - 8, 46, 16, fill="#fef2f2", stroke="#ef4444", rx=8, sw=1)
    svg.text(929, ly + 3.5, "Dépôt", 9, weight="bold", fill="#7f1d1d")
    svg.text(960, ly + 4, "acteur secondaire qui participe au cas", 11, anchor="start")
    return svg.render()


PUML_CAS = r"""@startuml cas-utilisation
!define NOM "{NOM}"
left to right direction
skinparam packageStyle rectangle
actor Utilisateur as U
actor "Administrateur\n(accord UAC)" as A
actor "Service Windows\n(SYSTEM)" as S
actor "Dépôt de mises à jour" as M
actor "Sources OSINT\n(NVD, abuse.ch)" as O
A -|> U
rectangle "{NOM}" {
  package "Protection antivirus" {
    usecase "Activer / désactiver la protection" as UC1
    usecase "Lancer une analyse rapide / complète" as UC2
    usecase "Analyser dossiers, fichiers, clé USB" as UC3
    usecase "Planifier les analyses automatiques" as UC4
    usecase "Restaurer / supprimer de la quarantaine" as UC5
    usecase "Consulter le journal" as UC6
  }
  package "Réseau (périmètre autorisé)" {
    usecase "Déclarer le périmètre autorisé" as N1
    usecase "Découvrir les appareils" as N2
    usecase "Scanner ports et services" as N3
    usecase "Capturer le trafic (pktmon)" as N4
    usecase "Rapport d'audit" as N5
    usecase "Carte des menaces" as N6
  }
  package "Intelligence réseau" {
    usecase "Consulter les anomalies expliquées" as I1
    usecase "Marquer « c'est normal »" as I2
    usecase "Simuler une riposte" as I3
    usecase "Appliquer la riposte / isoler" as I4
  }
  package "Confidentialité" {
    usecase "Trafic par programme" as P1
    usecase "Programmes au démarrage" as P2
    usecase "Accès caméra et micro" as P3
    usecase "Bloquer au pare-feu" as P4
  }
  package "Protection avancée" {
    usecase "Restaurer une version du coffre" as V1
    usecase "Tester une commande" as V2
    usecase "Score de risque d'un programme" as V3
  }
  package "Réglages" {
    usecase "Mettre à jour les signatures" as R1
    usecase "Mettre à jour l'application" as R2
    usecase "Thème et notifications" as R3
  }
}
U --> UC2
U --> UC3
U --> UC6
U --> N1
U --> N2
U --> N3
U --> N5
U --> N6
U --> I1
U --> I2
U --> I3
U --> P1
U --> P2
U --> P3
U --> V2
U --> V3
U --> R1
U --> R3
A --> UC1
A --> UC4
A --> UC5
A --> N4
A --> I4
A --> P4
A --> V1
A --> R2
UC2 <-- S
UC3 <-- S
R1 <-- S
R1 <-- M
R2 <-- M
N5 <-- O
N6 <-- O
note right of N3 : Toute action réseau active\nest vérifiée contre le périmètre\net inscrite au journal d'audit.
@enduml
"""


# ----- 2. Composants ---------------------------------------------------------

def composants():
    svg = Svg(1500, 1000, "Composants")
    titre(svg, f"{NOM} : diagramme de composants",
          "Trois programmes Windows et huit bibliothèques Rust (crates). Flèche = « utilise ».")
    # programmes
    groupe(svg, 30, 75, 1440, 210, "Programmes livrés (.exe)", fill="#f5f8ff", stroke=ACCENT)
    ui = boite(svg, 50, 110, 440, 160, "nguba-ui.exe", [
        "Interface Tauri 2 + WebView2 (HTML/JS)", "61 + 6 commandes Tauri (IPC)",
        "Intelligence réseau (fil toutes les 5 s)", "Notifications, icône près de l'horloge",
        "Actions sensibles → UAC → CLI / service"], stereo="application utilisateur", fill=ACCENT_PALE, stroke=ACCENT)
    cli = boite(svg, 530, 110, 420, 160, "nguba.exe", [
        "Ligne de commande : scan, quarantine, update,", "net, intel, osint, privacy, firewall, protect",
        "Exécute les actions administrateur", "demandées par l'interface",
        "Codes de sortie 0/1/2 (3 = hors périmètre)"], stereo="ligne de commande", fill=ACCENT_PALE, stroke=ACCENT)
    svc = boite(svg, 990, 110, 460, 160, "nguba-service.exe", [
        "Service Windows « Nguba » (SYSTEM)", "Surveillance temps réel, planificateur, USB",
        "ETW : attribution, garde anti-exploit, trafic", "Autoprotection (DACL, relance auto)",
        "Mises à jour des règles toutes les 6 h ; app-update"], stereo="service SYSTEM", fill=ACCENT_PALE, stroke=ACCENT)
    groupe(svg, 30, 315, 1440, 400, "Bibliothèques (crates Rust)")
    eng = boite(svg, 60, 350, 300, 135, "nguba-engine", ["Moteur YARA-X, 1 241 règles", "Quarantaine (XOR + JSON)",
                                                         "Paquets de règles signés Ed25519", "Score de risque PE", "Cibles d'analyse"])
    mon = boite(svg, 420, 350, 300, 135, "nguba-monitor", ["Surveillance des dossiers (notify)", "Configuration config.json",
                                                          "Coffre de documents (vault)", "Restauration après attaque", "→ engine, behavior, privacy"])
    beh = boite(svg, 780, 350, 300, 135, "nguba-behavior", ["Analyse comportementale", "anti-rançongiciel (entropie,", "renommages, fichiers-pièges)",
                                                           "Règles anti-exploit"])
    itl = boite(svg, 1140, 350, 300, 135, "nguba-intel", ["Profil appris par programme", "Détecteurs : balise, balayage, DGA…",
                                                         "Explications + MITRE ATT&CK", "Riposte simulée puis appliquée", "→ net, osint, privacy"])
    net = boite(svg, 60, 545, 300, 150, "nguba-net", ["Périmètre + journal d'audit", "Découverte, scan TCP/UDP",
                                                     "Empreintes de services, OS", "Capture pktmon + analyse pcapng",
                                                     "Vérifications A-E, rapport HTML"])
    osi = boite(svg, 420, 545, 300, 150, "nguba-osint", ["Géolocalisation DB-IP (hors ligne)", "Opérateurs (ASN)",
                                                        "Listes de blocage (Feodo)", "CVE : NVD + catalogue KEV", "Carte des menaces  → net"])
    pri = boite(svg, 780, 545, 300, 150, "nguba-privacy", ["Trafic par programme (ETW)", "Programmes au démarrage",
                                                          "Caméra / micro (ConsentStore)", "Signatures (WinVerifyTrust)", "Pare-feu (netsh)"])
    upd = boite(svg, 1140, 545, 300, 150, "nguba-update", ["Téléchargement des règles", "Manifeste d'application signé",
                                                          "Vérification SHA-256", "nguba-rules-tool (publication)", "→ engine"])
    groupe(svg, 30, 745, 1440, 235, "Windows et services externes", fill="#fff7f7", stroke="#fca5a5")
    win = boite(svg, 60, 785, 560, 150, "API Windows", ["ETW (Kernel-File, Kernel-Process, Kernel-Network)", "SCM (services), UAC (ShellExecuteEx runas)",
                                                       "IP Helper (ARP, ICMP, tables TCP/UDP), pktmon.exe, netsh advfirewall", "WinVerifyTrust, registre, DnsGetCacheDataTable",
                                                       "WebView2, notifications (toasts)"], stereo="système", stroke="#ef4444")
    nvd = boite(svg, 660, 785, 380, 120, "Sources ouvertes (OSINT)", ["NVD (API CVE 2.0), catalogue CISA KEV", "abuse.ch Feodo Tracker (CC0)",
                                                                      "Opérateurs BGP (origin-asn, PDDL)"], stereo="externe", stroke="#ef4444")
    ghb = boite(svg, 1080, 785, 380, 120, "Dépôt public de mises à jour", ["raw.githubusercontent.com/…/cubic-defender-updates", "rules-bundle.json + .sig",
                                                                         "nguba-latest.json + .sig, app/<version>/*.exe"], stereo="externe", stroke="#ef4444")
    # Programmes → crates : une flèche par programme vers le groupe, crates listées.
    for box, txt in ((ui, "utilise les 8 crates"), (cli, "utilise engine, net, osint, privacy, intel, update"), (svc, "utilise engine, monitor, behavior, privacy, update")):
        x = box[0] + box[2] / 2
        svg.line(x, box[1] + box[3], x, 313, arrow="ouvert")
        svg.text(x + 6, 300, txt, 10, anchor="start", fill=GRIS, italic=True)
    edge(svg, ui, cli, "UAC")
    edge(svg, mon, eng); edge(svg, mon, beh)
    edge(svg, osi, net)
    edge(svg, itl, pri)
    edge(svg, upd, ghb, "HTTPS", dash="6 4")
    edge(svg, osi, nvd, "HTTPS", dash="6 4")
    edge(svg, net, win, "", dash="6 4")
    svg.text(640, 960, "Le service, la confidentialité et la capture appellent aussi les API Windows (ETW, SCM, netsh).", 10.5, anchor="start", fill=GRIS, italic=True)
    return svg.render()


PUML_COMPOSANTS = r"""@startuml composants
title {NOM} : composants
package "Programmes livrés" {
  [nguba-ui.exe] as UI <<Tauri 2 + WebView2>>
  [nguba.exe] as CLI <<ligne de commande>>
  [nguba-service.exe] as SVC <<service SYSTEM>>
}
package "Crates Rust" {
  [nguba-engine] as ENG
  [nguba-monitor] as MON
  [nguba-behavior] as BEH
  [nguba-update] as UPD
  [nguba-net] as NET
  [nguba-osint] as OSI
  [nguba-privacy] as PRI
  [nguba-intel] as ITL
}
cloud "Externe" {
  [Dépôt de mises à jour\n(raw.githubusercontent.com)] as GH
  [NVD / CISA KEV / abuse.ch] as OS
}
node "Windows" {
  [ETW] as ETW
  [SCM / UAC] as SCM
  [pktmon / netsh / IP Helper] as NETAPI
}
UI --> CLI : UAC (runas)
UI --> SVC : UAC (enable, configure, app-update)
UI ..> ENG
UI ..> MON
UI ..> NET
UI ..> OSI
UI ..> PRI
UI ..> ITL
UI ..> UPD
CLI ..> ENG
CLI ..> NET
CLI ..> OSI
CLI ..> PRI
CLI ..> ITL
CLI ..> UPD
SVC ..> MON
SVC ..> BEH
SVC ..> UPD
SVC ..> PRI
SVC ..> ENG
MON ..> ENG
MON ..> BEH
MON ..> PRI
ITL ..> NET
ITL ..> OSI
ITL ..> PRI
OSI ..> NET
UPD ..> ENG
UPD --> GH : HTTPS
OSI --> OS : HTTPS
SVC --> ETW
SVC --> SCM
NET --> NETAPI
@enduml
"""


# ----- 3. Déploiement --------------------------------------------------------

def deploiement():
    svg = Svg(1500, 900, "Déploiement")
    titre(svg, f"{NOM} : diagramme de déploiement",
          "Où chaque programme s'exécute, avec quels droits, et où il range ses données.")
    groupe(svg, 30, 75, 1010, 800, "Ordinateur Windows 10 / 11 (x64)", fill="#f8fafc", stroke=TRAIT)
    groupe(svg, 55, 110, 470, 330, "Session de l'utilisateur (droits standard)", fill="#f5f8ff", stroke=ACCENT)
    ui = boite(svg, 80, 150, 420, 105, "nguba-ui.exe", ["Dossier choisi (portable) ou Program Files (installateur)",
                                                               "Démarre avec Windows (HKCU\\…\\Run --background)", "HTTPS : mises à jour (Réglages), NVD à la demande"], stereo="processus", fill=ACCENT_PALE, stroke=ACCENT)
    loc = boite(svg, 80, 285, 420, 140, "%LOCALAPPDATA%\\Nguba", ["net-scope.json, net-audit.jsonl (périmètre, audit)", "intel\\intel-state.json, devices.json, net-history\\",
                                                                         "captures\\*.pcapng, rapports\\*.html", "osint\\ (listes, opérateurs), rules.cache", "ui-settings.json"], stereo="données utilisateur", fill="#ecfdf5", stroke="#10b981")
    groupe(svg, 555, 110, 460, 330, "Compte SYSTEM", fill="#fff7ed", stroke="#f97316")
    svc = boite(svg, 580, 150, 410, 105, "nguba-service.exe", ["C:\\Program Files\\NGUBA\\ (copie protégée)",
                                                                       "Service « Nguba », démarrage auto", "Priorité basse, relance 2 s / 5 s / 30 s"], stereo="service Windows", fill="#ffedd5", stroke="#f97316")
    pdata = boite(svg, 580, 285, 410, 140, "%ProgramData%\\Nguba", ["config.json, events.jsonl (rotation 5 Mo)", "rules\\ (paquets signés), net-usage.json",
                                                                           "Quarantine\\ (SYSTEM + admin ; dépôt utilisateur)", "Vault\\ (SYSTEM + admin seulement)", "DACL posée par l'autoprotection"], stereo="données machine", fill="#ecfdf5", stroke="#10b981")
    groupe(svg, 55, 470, 960, 380, "Processus élevés à la demande (fenêtre UAC)", fill="#fefce8", stroke="#eab308")
    cfg = boite(svg, 80, 510, 430, 120, "cmd.exe /c nguba-service.exe …", ["enable | disable (installe / démarre le service)",
                                                                                 "configure (planification, USB, protection avancée)", "app-update (installe une version vérifiée)"], stereo="processus administrateur", fill="#fef9c3", stroke="#eab308")
    cli = boite(svg, 560, 510, 430, 120, "cmd.exe /c nguba.exe …", ["quarantine restore|delete, update, net capture,", "firewall block, intel respond --apply,",
                                                                          "protect vault-restore"], stereo="processus administrateur", fill="#fef9c3", stroke="#eab308")
    win = boite(svg, 80, 665, 910, 160, "Composants Windows utilisés", ["Service Control Manager • Event Tracing for Windows (sessions Nguba-*) • pktmon.exe",
                                                                       "Pare-feu Windows (netsh advfirewall, règles « NGUBA - … ») • IP Helper (ICMP, ARP, tables)",
                                                                       "WinVerifyTrust + catalogues • Registre (Run, StartupApproved, ConsentStore) • Cache DNS",
                                                                       "WebView2 (rendu de l'interface) • Notifications Windows (AppUserModelId org.nguba.app)"], stereo="système d'exploitation")
    gh = boite(svg, 1090, 110, 380, 140, "raw.githubusercontent.com", ["UMUTUM-LAB/cubic-defender-updates (public)", "rules-bundle.json + .sig",
                                                                      "nguba-latest.json + .sig", "app/<version>/*.exe"], stereo="serveur de mises à jour", stroke="#ef4444", fill="#fef2f2")
    nvd = boite(svg, 1090, 300, 380, 125, "Sources OSINT", ["services.nvd.nist.gov (CVE)", "cisa.gov (KEV)", "feodotracker.abuse.ch",
                                                           "ip-location-db (opérateurs)"], stereo="serveurs publics", stroke="#ef4444", fill="#fef2f2")
    lan = boite(svg, 1090, 510, 380, 120, "Réseau local / cibles déclarées", ["Appareils du périmètre autorisé", "ping, ARP, connexions TCP, sondes UDP",
                                                                             "Aucune cible hors périmètre"], stereo="réseau", stroke="#64748b")
    svg.add(f'<path d="M80,215 H40 V560 H78" fill="none" stroke="{TRAIT}" stroke-width="1.3" stroke-dasharray="6 4" marker-end="url(#ouvert)"/>')
    svg.add(f'<rect x="8" y="372" width="64" height="16" fill="#fff"/>')
    svg.text(40, 384, "UAC", 10.5, weight="bold", fill=GRIS)
    edge(svg, ui, loc, "lit / écrit"); edge(svg, svc, pdata, "lit / écrit")
    edge(svg, ui, pdata, "lit (journal, coffre)", label_pos=0.4)
    edge(svg, svc, gh, "HTTPS / 6 h", dash="6 4")
    edge(svg, cli, lan, "scan, capture", dash="6 4")
    svg.text(1090, 455, "L'interface contacte aussi le dépôt et les sources", 10.5, anchor="start", fill=GRIS, italic=True)
    svg.text(1090, 470, "OSINT en HTTPS (non dessiné pour la lisibilité).", 10.5, anchor="start", fill=GRIS, italic=True)
    return svg.render()


PUML_DEPLOIEMENT = r"""@startuml deploiement
title {NOM} : déploiement
node "PC Windows 10/11 x64" {
  node "Session utilisateur (droits standard)" {
    artifact "nguba-ui.exe" as UI
    folder "%LOCALAPPDATA%\\Nguba" as LOC
  }
  node "Compte SYSTEM" {
    artifact "nguba-service.exe\n(C:\\Program Files\\NGUBA)" as SVC
    folder "%ProgramData%\\Nguba\n(config, journal, règles,\nQuarantine, Vault)" as PD
  }
  node "Élévation à la demande (UAC)" {
    artifact "nguba.exe (admin)" as CLI
    artifact "nguba-service.exe enable|configure|app-update" as CFG
  }
}
cloud "raw.githubusercontent.com\nUMUTUM-LAB/cubic-defender-updates" as GH
cloud "NVD / CISA KEV / abuse.ch" as OS
node "Réseau local (périmètre déclaré)" as LAN
UI ..> CLI : runas
UI ..> CFG : runas
UI --> LOC
SVC --> PD
UI --> PD : lecture
SVC --> GH : HTTPS / 6 h
UI --> GH : HTTPS
UI --> OS : HTTPS
CLI --> LAN : scan / capture
@enduml
"""


# ----- 4. Classes -------------------------------------------------------------

def classes():
    svg = Svg(1560, 1160, "Classes")
    titre(svg, f"{NOM} : diagramme de classes (types principaux)",
          "Structures Rust simplifiées : seuls les champs et fonctions utiles à la compréhension sont montrés.")
    groupe(svg, 25, 70, 760, 520, "nguba-engine")
    eng = classe(svg, 45, 105, 330, "Engine", ["- rules : yara_x::Rules", "- rules_version : u64", "- max_file_size : u64"],
                 ["+ new() / load_cached(data, cache)", "+ from_bundle(RuleBundle)", "+ scan_file(path) : FileReport",
                  "+ scan_targets(cibles, fils, annul.)", "+ rule_count() : usize"])
    fr = classe(svg, 420, 105, 340, "FileReport", ["+ path : PathBuf", "+ detections : Vec<Detection>", "+ skipped : Option<String>"],
                ["+ is_infected() : bool"])
    det = classe(svg, 420, 265, 340, "Detection", ["+ rule : String", "+ namespace : String", "+ tags : Vec<String>"], [])
    q = classe(svg, 45, 335, 330, "Quarantine", ["- dir : PathBuf"],
               ["+ open(dir) / default_dir()", "+ add(path, detection) : QuarantineEntry", "+ list() / restore(id) / delete(id)"])
    qe = classe(svg, 420, 395, 340, "QuarantineEntry", ["+ id : String", "+ original_path : PathBuf", "+ sha256 : String", "+ threat : String", "+ date : u64"], [])
    rb = classe(svg, 45, 458, 330, "RuleBundle", ["+ format : u32", "+ version : u64", "+ files : Vec<RuleFile>"], ["+ embedded() / from_json()"], stereo="signé Ed25519")
    groupe(svg, 805, 70, 730, 520, "nguba-monitor / nguba-behavior")
    mo = classe(svg, 825, 105, 330, "Monitor", ["- watcher : notify", "- options : MonitorOptions"],
                ["+ start(engine, options, on_event)", "+ stop()"])
    mopt = classe(svg, 825, 235, 330, "MonitorOptions", ["+ paths : Vec<PathBuf>", "+ settle : Duration", "+ canaries : bool",
                                                         "+ vault : Option<Arc<Mutex<Vault>>>", "+ attributor / responder"], [])
    mev = classe(svg, 1185, 105, 330, "MonitorEvent", ["Threat { path, rule, quarantine_id }", "Behavior { verdict, actions }",
                                                       "FilesRestored { restored, … }", "VaultReady, WatchFailed, Stopped", "ExploitBehavior, RiskyFile, …"], [], stereo="enum")
    an = classe(svg, 1185, 300, 330, "Analyzer", ["- par processus : écritures, entropie,", "  renommages, fichiers-pièges"],
                ["+ observe(FileActivity) : Option<Verdict>", "+ add_canary(path)"], stereo="nguba-behavior")
    ve = classe(svg, 1185, 445, 330, "Verdict", ["+ actor : Actor (pid, image)", "+ score : u32", "+ level : Level (Watch|Alert|Block)", "+ reasons : Vec<String>"], [])
    va = classe(svg, 825, 400, 330, "Vault", ["- objects : dossier par SHA-256", "- entries : FileHistory par chemin", "- cfg : VaultConfig (5 versions, 5 Go)"],
                ["+ backup(path) : Option<Version>", "+ restore_to(sha, dest)", "+ set_aside(path) (remnants)", "+ version_before(path, t)"])
    groupe(svg, 25, 615, 760, 520, "nguba-net / nguba-update")
    sc = classe(svg, 45, 650, 330, "Scope", ["+ entries : Vec<ScopeEntry>"], ["+ load(path) / save(path)", "+ add(spec, note) / remove(spec)",
                                                                              "+ contains(ip) : bool", "+ resolve(spec) : Vec<IpAddr>"])
    au = classe(svg, 420, 650, 340, "AuditEntry", ["+ time, user, action", "+ target : String", "+ allowed : bool", "+ result : String"], [])
    ops = classe(svg, 45, 820, 330, "ops", [], ["- check(paths, action, spec)", "+ discover(paths, spec)", "+ port_scan(paths, spec, req)",
                                                "+ capture(…) / traceroute(…)", "+ report(…)"], stereo="module")
    rep = classe(svg, 420, 820, 340, "ScanReport", ["+ hosts : Vec<HostReport>", "+ findings (vérifications)", "+ grade : A … E"], [])
    ar = classe(svg, 45, 1000, 330, "AppRelease", ["+ version : String", "+ files : Vec<AppFile>", "+ notes"], ["verify_staged(dir, clé)", "install_files(staged, r, dir)"], stereo="nguba-update")
    af = classe(svg, 420, 1010, 340, "AppFile", ["+ name (liste blanche)", "+ url, size", "+ sha256 : String"], [])
    groupe(svg, 805, 615, 730, 520, "nguba-intel")
    ie = classe(svg, 825, 650, 330, "intel::Engine", ["- state : State (profils, constats)", "- learning : 1 h + 30 min / programme"],
                ["+ observe(Observation, ctx)", "+ set_status(id, Status)", "+ reset()"])
    pr = classe(svg, 1185, 650, 330, "Profile", ["+ ports, pays, opérateurs", "+ écoutes (listens)", "+ first_seen"], [])
    fi = classe(svg, 1185, 790, 330, "Finding", ["+ id, kind : Kind, severity", "+ program, target", "+ status : Open|Acknowledged|Allowed",
                                                 "+ suggested : Suggested"], [])
    ex = classe(svg, 825, 820, 330, "Explanation", ["+ quoi, pourquoi, sans danger si…", "+ que faire", "+ attack : MITRE ATT&CK"], [])
    pl = classe(svg, 825, 985, 330, "respond::Plan", ["+ action : Action", "+ effects, commandes netsh", "+ undo"],
                ["+ command_lines()"], stereo="dry-run")
    ac = classe(svg, 1185, 985, 330, "Action", ["BlockProgram, UnblockProgram", "BlockIp, UnblockIp", "Isolate(internet|total), Release"], [], stereo="enum")
    # relations
    edge(svg, eng, fr, "produit", arrow="ouvert")
    edge(svg, fr, det, "0..*", arrow="ouvert", start="losange")
    edge(svg, q, qe, "contient", arrow="ouvert")
    edge(svg, eng, rb, "charge", arrow="ouvert", dash="6 4")
    edge(svg, mo, mopt, "", arrow="ouvert", start="losange")
    edge(svg, mo, mev, "émet", arrow="ouvert", dash="6 4")
    edge(svg, mopt, va, "0..1", arrow="ouvert")
    edge(svg, an, ve, "produit", arrow="ouvert")
    edge(svg, mo, an, "utilise", arrow="ouvert", dash="6 4")
    edge(svg, ops, sc, "vérifie", arrow="ouvert", dash="6 4")
    edge(svg, ops, au, "inscrit", arrow="ouvert", dash="6 4")
    edge(svg, ops, rep, "produit", arrow="ouvert", dash="6 4")
    edge(svg, ar, af, "1..*", arrow="ouvert", start="losange")
    edge(svg, ie, pr, "par programme", arrow="ouvert", start="losange")
    edge(svg, ie, fi, "0..*", arrow="ouvert", start="losange")
    edge(svg, fi, ex, "expliqué par", arrow="ouvert", dash="6 4")
    edge(svg, pl, ac, "", arrow="ouvert")
    edge(svg, fi, pl, "riposte proposée", arrow="ouvert", dash="6 4")
    return svg.render()


PUML_CLASSES = r"""@startuml classes
title {NOM} : types principaux
package nguba_engine {
  class Engine {
    - rules : yara_x::Rules
    - rules_version : u64
    + new() / load_cached()
    + from_bundle(RuleBundle)
    + scan_file(path) : FileReport
    + scan_targets(...)
  }
  class FileReport { + path ; + detections ; + is_infected() }
  class Detection { + rule ; + namespace ; + tags }
  class Quarantine { + add() ; + list() ; + restore(id) ; + delete(id) }
  class QuarantineEntry { + id ; + original_path ; + sha256 ; + threat }
  class RuleBundle <<signé Ed25519>> { + version : u64 ; + files }
  Engine ..> FileReport
  FileReport *-- "0..*" Detection
  Quarantine --> "0..*" QuarantineEntry
  Engine ..> RuleBundle
}
package nguba_monitor {
  class Monitor { + start(engine, options, on_event) ; + stop() }
  class MonitorOptions { + paths ; + canaries ; + vault ; + attributor ; + responder }
  enum MonitorEvent { Threat ; Behavior ; FilesRestored ; VaultReady ; ExploitBehavior ; RiskyFile }
  class Vault { + backup(path) ; + restore_to(sha, dest) ; + set_aside(path) }
  Monitor *-- MonitorOptions
  Monitor ..> MonitorEvent
  MonitorOptions --> "0..1" Vault
}
package nguba_behavior {
  class Analyzer { + observe(FileActivity) : Option<Verdict> ; + add_canary() }
  class Verdict { + actor ; + score ; + level ; + reasons }
  Analyzer ..> Verdict
}
Monitor ..> Analyzer
package nguba_net {
  class Scope { + contains(ip) ; + resolve(spec) }
  class AuditEntry { + user ; + action ; + target ; + allowed ; + result }
  class ops <<module>> { - check() ; + discover() ; + port_scan() ; + capture() }
  class ScanReport { + hosts ; + findings ; + grade }
  ops ..> Scope : vérifie
  ops ..> AuditEntry : inscrit
  ops ..> ScanReport
}
package nguba_update {
  class AppRelease { + version ; + files ; verify_staged() ; install_files() }
  class AppFile { + name ; + url ; + sha256 }
  AppRelease *-- "1..*" AppFile
}
package nguba_intel {
  class "intel::Engine" as IE { + observe() ; + set_status() ; + reset() }
  class Profile { + ports ; + pays ; + opérateurs ; + écoutes }
  class Finding { + kind ; + severity ; + status ; + suggested }
  class Explanation { + quoi ; + pourquoi ; + que_faire ; + attack }
  class "respond::Plan" as Plan <<dry-run>> { + effects ; + command_lines() ; + undo }
  enum Action { BlockProgram ; BlockIp ; Isolate ; Release }
  IE *-- Profile
  IE *-- "0..*" Finding
  Finding ..> Explanation
  Finding ..> Plan
  Plan --> Action
}
@enduml
"""


# ----- 5. Séquences -------------------------------------------------------------

def seq_analyse():
    P = [("u", "Utilisateur", "acteur"), ("ui", "Interface\n(nguba-ui)", "composant"),
         ("eng", "Engine\n(nguba-engine)", "composant"), ("fs", "Fichiers", "donnees"),
         ("q", "Quarantaine", "donnees"), ("cli", "nguba.exe\n(admin)", "composant")]
    S = [("msg", "u", "ui", "Analyse rapide / complète / personnalisée"),
         ("msg", "ui", "eng", "scan_targets(cibles, fils, annulation)"),
         ("self", "eng", "liste des cibles (dossiers sensibles, démarrage…)"),
         ("msg", "eng", "fs", "lecture de chaque fichier (≤ taille max)"),
         ("ret", "fs", "eng", "contenu"),
         ("self", "eng", "règles YARA-X (1 241)"),
         ("ret", "eng", "ui", "progression (événement scan-progress)"),
         ("alt", "menace détectée"),
         ("ret", "eng", "ui", "FileReport { detections }"),
         ("msg", "ui", "q", "Quarantine::add (si « mise en quarantaine auto »)"),
         ("ret", "q", "ui", "QuarantineEntry (id)"),
         ("else", "fichier sain"),
         ("ret", "eng", "ui", "FileReport (sain)"),
         ("end",),
         ("msg", "u", "ui", "Restaurer depuis la quarantaine"),
         ("msg", "ui", "cli", "UAC : quarantine restore <id>"),
         ("msg", "cli", "q", "restore(id) : déchiffre, remet en place"),
         ("ret", "cli", "ui", "code 0 + message"),
         ]
    return sequence(f"{NOM} : séquence « analyse et quarantaine »", "Analyse lancée depuis l'interface, puis restauration d'un fichier isolé.", P, S,
                    "L'identifiant de quarantaine est filtré (lettres, chiffres, tirets) avant d'être passé à la commande administrateur.")


def seq_temps_reel():
    P = [("fs", "Programme\nquelconque", "externe"), ("mon", "Monitor\n(service SYSTEM)", "composant"), ("eng", "Engine", "composant"),
         ("q", "Quarantaine", "donnees"), ("log", "events.jsonl", "donnees"), ("ui", "Interface\n(notifications)", "composant")]
    S = [("msg", "fs", "mon", "crée / modifie un fichier"),
         ("self", "mon", "attente de stabilisation (settle)"),
         ("msg", "mon", "eng", "scan_file(chemin)"),
         ("ret", "eng", "mon", "FileReport"),
         ("alt", "menace"),
         ("msg", "mon", "q", "add(fichier) : chiffré, original supprimé"),
         ("msg", "mon", "log", "Threat { path, rule, quarantine_id }"),
         ("msg", "ui", "log", "lecture toutes les 4 s"),
         ("self", "ui", "notification Windows « menace bloquée »"),
         ("else", "sain"),
         ("self", "mon", "fichier ignoré jusqu'à sa prochaine modification"),
         ("end",)]
    return sequence(f"{NOM} : séquence « protection en temps réel »", "Nouveau fichier écrit dans un dossier surveillé.", P, S)


def seq_maj():
    P = [("svc", "Service\n(toutes les 6 h)", "composant"), ("gh", "Dépôt de\nmises à jour", "externe"), ("upd", "nguba-update", "composant"),
         ("data", "ProgramData\\\nrules", "donnees"), ("ui", "Interface\n(Réglages)", "composant"), ("adm", "service.exe\napp-update (admin)", "composant")]
    S = [("note", "A. Règles de détection"),
         ("msg", "svc", "gh", "GET rules-bundle.json + .sig"),
         ("ret", "gh", "svc", "paquet + signature"),
         ("msg", "svc", "upd", "install_if_newer(paquet, sig)"),
         ("self", "upd", "vérifie Ed25519 (clé publique embarquée)"),
         ("alt", "signature valide et version plus récente"),
         ("msg", "upd", "data", "écrit le paquet"),
         ("self", "svc", "recharge le moteur"),
         ("else", "signature invalide / pas plus récent"),
         ("ret", "upd", "svc", "refus (paquet ignoré)"),
         ("end",),
         ("note", "B. Application"),
         ("msg", "ui", "gh", "GET nguba-latest.json + .sig"),
         ("self", "ui", "vérifie la signature, compare la version"),
         ("msg", "ui", "gh", "télécharge app/<version>/*.exe"),
         ("self", "ui", "SHA-256 de chaque fichier → dossier préparé"),
         ("msg", "ui", "adm", "UAC : app-update --staged … --install-dir …"),
         ("self", "adm", "revérifie signature + SHA-256"),
         ("self", "adm", "arrête le service, remplace, relance"),
         ("ret", "adm", "ui", "« Version x installée »")]
    return sequence(f"{NOM} : séquence « mises à jour signées »", "Règles (automatique) et application (à la demande).", P, S)


def seq_rancon():
    P = [("mal", "Rançongiciel", "externe"), ("etw", "ETW\n(Kernel-File/Process)", "composant"), ("mon", "Monitor", "composant"),
         ("beh", "Analyzer\n(nguba-behavior)", "composant"), ("vault", "Vault\n(coffre)", "donnees"), ("ui", "Interface", "composant")]
    S = [("note", "Avant l'attaque : chaque document modifié est copié dans le coffre\n(5 versions par fichier, contenu chiffré refusé)."),
         ("msg", "mal", "mon", "réécrit et renomme des documents (.locked)"),
         ("msg", "etw", "mon", "attribution : pid + image du processus"),
         ("msg", "mon", "beh", "observe(FileActivity)"),
         ("self", "beh", "score : entropie, renommages, fichiers-pièges"),
         ("ret", "beh", "mon", "Verdict { level: Block, score }"),
         ("msg", "mon", "mal", "responder : arrêt du processus (+ quarantaine)"),
         ("alt", "processus bien arrêté (killed_action)"),
         ("msg", "mon", "vault", "version_before(fichier, début de l'attaque)"),
         ("msg", "vault", "mon", "restore_to(sha, chemin d'origine)"),
         ("msg", "mon", "vault", "set_aside(copie chiffrée → remnants)"),
         ("msg", "mon", "ui", "FilesRestored { restored }"),
         ("else", "arrêt impossible"),
         ("msg", "mon", "ui", "alerte, aucune restauration automatique"),
         ("end",)]
    return sequence(f"{NOM} : séquence « rançongiciel arrêté puis fichiers restaurés »", "Réaction en environ 1 s, après coup (pas de pilote noyau).", P, S)


def seq_reseau():
    P = [("u", "Utilisateur", "acteur"), ("ui", "Interface ou CLI", "composant"), ("ops", "nguba_net::ops", "composant"),
         ("scope", "Scope\n(net-scope.json)", "donnees"), ("audit", "Journal d'audit\n(net-audit.jsonl)", "donnees"), ("cible", "Hôtes du\npérimètre", "externe")]
    S = [("msg", "u", "ui", "Scanner 192.168.1.0/24, profil « standard »"),
         ("msg", "ui", "ops", "port_scan(paths, spec, requête)"),
         ("msg", "ops", "scope", "resolve(spec)"),
         ("alt", "toutes les adresses sont dans le périmètre"),
         ("ret", "scope", "ops", "liste d'IP (≤ 4 096)"),
         ("msg", "ops", "audit", "record(action, cible, autorisé)"),
         ("msg", "ops", "cible", "connexions TCP, sondes UDP, empreintes"),
         ("ret", "cible", "ops", "ports ouverts, bannières"),
         ("self", "ops", "vérifications de sécurité, note A-E"),
         ("msg", "ops", "audit", "record(résultat)"),
         ("ret", "ops", "ui", "ScanReport (+ CVE si demandé)"),
         ("else", "au moins une adresse hors périmètre"),
         ("ret", "scope", "ops", "erreur « hors périmètre »"),
         ("msg", "ops", "audit", "record(refus)"),
         ("ret", "ops", "ui", "refus (code de sortie 3)"),
         ("end",)]
    return sequence(f"{NOM} : séquence « scan réseau avec contrôle du périmètre »", "Toute action active passe par ops::check : périmètre puis journal d'audit.", P, S)


def seq_puml(nom, src_fn):
    """Source PlantUML d'une séquence, déduite de la même description."""
    import inspect
    return None


SEQ_PUML = {
    "sequence-analyse-quarantaine": r"""@startuml sequence-analyse-quarantaine
title {NOM} : analyse et quarantaine
actor Utilisateur as U
participant "Interface" as UI
participant "Engine\n(nguba-engine)" as ENG
database "Fichiers" as FS
database "Quarantaine" as Q
participant "nguba.exe\n(admin)" as CLI
U -> UI : Analyse rapide / complète / personnalisée
UI -> ENG : scan_targets(cibles, fils, annulation)
ENG -> ENG : liste des cibles
ENG -> FS : lecture de chaque fichier
FS --> ENG : contenu
ENG -> ENG : règles YARA-X
ENG --> UI : progression
alt menace détectée
  ENG --> UI : FileReport { detections }
  UI -> Q : Quarantine::add (si quarantaine auto)
  Q --> UI : QuarantineEntry (id)
else fichier sain
  ENG --> UI : FileReport (sain)
end
U -> UI : Restaurer depuis la quarantaine
UI -> CLI : UAC : quarantine restore <id>
CLI -> Q : restore(id)
CLI --> UI : code 0 + message
@enduml
""",
    "sequence-temps-reel": r"""@startuml sequence-temps-reel
title {NOM} : protection en temps réel
participant "Programme" as P
participant "Monitor\n(service SYSTEM)" as MON
participant "Engine" as ENG
database "Quarantaine" as Q
database "events.jsonl" as LOG
participant "Interface" as UI
P -> MON : crée / modifie un fichier
MON -> MON : attente de stabilisation
MON -> ENG : scan_file(chemin)
ENG --> MON : FileReport
alt menace
  MON -> Q : add(fichier)
  MON -> LOG : Threat { path, rule, quarantine_id }
  UI -> LOG : lecture toutes les 4 s
  UI -> UI : notification Windows
else sain
  MON -> MON : ignoré jusqu'à la prochaine modification
end
@enduml
""",
    "sequence-mises-a-jour": r"""@startuml sequence-mises-a-jour
title {NOM} : mises à jour signées
participant "Service (6 h)" as SVC
participant "Dépôt de mises à jour" as GH
participant "nguba-update" as UPD
database "ProgramData\\rules" as DATA
participant "Interface (Réglages)" as UI
participant "service.exe app-update (admin)" as ADM
== A. Règles ==
SVC -> GH : GET rules-bundle.json + .sig
GH --> SVC : paquet + signature
SVC -> UPD : install_if_newer()
UPD -> UPD : vérifie Ed25519
alt signature valide et plus récent
  UPD -> DATA : écrit le paquet
  SVC -> SVC : recharge le moteur
else invalide ou pas plus récent
  UPD --> SVC : refus
end
== B. Application ==
UI -> GH : GET nguba-latest.json + .sig
UI -> UI : vérifie signature et version
UI -> GH : télécharge app/<version>/*.exe
UI -> UI : SHA-256 → dossier préparé
UI -> ADM : UAC : app-update --staged --install-dir
ADM -> ADM : revérifie signature + SHA-256
ADM -> ADM : arrête le service, remplace, relance
ADM --> UI : version installée
@enduml
""",
    "sequence-rancongiciel-restauration": r"""@startuml sequence-rancongiciel-restauration
title {NOM} : rançongiciel arrêté puis fichiers restaurés
participant "Rançongiciel" as MAL
participant "ETW" as ETW
participant "Monitor" as MON
participant "Analyzer" as BEH
database "Coffre (Vault)" as V
participant "Interface" as UI
note over MON, V : Avant l'attaque : chaque document modifié est copié dans le coffre
MAL -> MON : réécrit et renomme des documents
ETW -> MON : attribution pid + image
MON -> BEH : observe(FileActivity)
BEH -> BEH : score (entropie, renommages, pièges)
BEH --> MON : Verdict { Block }
MON -> MAL : arrêt du processus
alt processus arrêté
  MON -> V : version_before(fichier, début)
  V -> MON : restore_to(sha, chemin)
  MON -> V : set_aside(copie chiffrée)
  MON -> UI : FilesRestored
else arrêt impossible
  MON -> UI : alerte, pas de restauration auto
end
@enduml
""",
    "sequence-scan-reseau-perimetre": r"""@startuml sequence-scan-reseau-perimetre
title {NOM} : scan réseau avec contrôle du périmètre
actor Utilisateur as U
participant "Interface ou CLI" as UI
participant "nguba_net::ops" as OPS
database "Scope (net-scope.json)" as S
database "Audit (net-audit.jsonl)" as A
participant "Hôtes du périmètre" as H
U -> UI : scanner 192.168.1.0/24 (standard)
UI -> OPS : port_scan(paths, spec, req)
OPS -> S : resolve(spec)
alt tout est dans le périmètre
  S --> OPS : IP (≤ 4096)
  OPS -> A : record(autorisé)
  OPS -> H : TCP, UDP, empreintes
  H --> OPS : ports, bannières
  OPS -> OPS : vérifications, note A-E
  OPS -> A : record(résultat)
  OPS --> UI : ScanReport
else hors périmètre
  S --> OPS : erreur
  OPS -> A : record(refus)
  OPS --> UI : refus (code 3)
end
@enduml
""",
}


def main():
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else ICI
    out.mkdir(parents=True, exist_ok=True)
    diagrammes = {
        "cas-utilisation": (cas_utilisation, PUML_CAS),
        "composants": (composants, PUML_COMPOSANTS),
        "deploiement": (deploiement, PUML_DEPLOIEMENT),
        "classes": (classes, PUML_CLASSES),
        "sequence-analyse-quarantaine": (seq_analyse, SEQ_PUML["sequence-analyse-quarantaine"]),
        "sequence-temps-reel": (seq_temps_reel, SEQ_PUML["sequence-temps-reel"]),
        "sequence-mises-a-jour": (seq_maj, SEQ_PUML["sequence-mises-a-jour"]),
        "sequence-rancongiciel-restauration": (seq_rancon, SEQ_PUML["sequence-rancongiciel-restauration"]),
        "sequence-scan-reseau-perimetre": (seq_reseau, SEQ_PUML["sequence-scan-reseau-perimetre"]),
    }
    for nom, (fn, puml) in diagrammes.items():
        (out / f"{nom}.svg").write_text(fn(), encoding="utf-8")
        (out / f"{nom}.puml").write_text(puml.replace("{NOM}", NOM), encoding="utf-8")
        print(nom)


if __name__ == "__main__":
    main()
