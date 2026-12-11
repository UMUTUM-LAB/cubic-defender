#!/usr/bin/env python3
"""Construit le diaporama de présentation (PowerPoint) à partir de produit.json,
des captures de docs/images et des diagrammes de docs/uml.

Usage : python3 presentation.py <fichier.pptx>
"""
import json
import sys
from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.util import Emu, Pt

DOCS = Path(__file__).resolve().parent.parent
P = json.loads((DOCS / "produit.json").read_text(encoding="utf-8"))
NOM = P["nom"]            # ex. « Nguba » (dans les phrases)
NOM_MAJ = P.get("nom_majuscules", NOM.upper())
IMG = DOCS / "images"
UML = DOCS / "uml"

FOND = RGBColor(0x0B, 0x12, 0x20)
CARTE = RGBColor(0x13, 0x1C, 0x2E)
BORD = RGBColor(0x26, 0x33, 0x4D)
ACCENT = RGBColor(0x4F, 0x7C, 0xFF)
CYAN = RGBColor(0x38, 0xBD, 0xF8)
BLANC = RGBColor(0xF1, 0xF5, 0xF9)
GRIS = RGBColor(0x94, 0xA3, 0xB8)
VERT = RGBColor(0x34, 0xD3, 0x99)
ORANGE = RGBColor(0xF5, 0x9E, 0x0B)
ROUGE = RGBColor(0xF8, 0x71, 0x71)
POLICE = "Arial"

prs = Presentation()
prs.slide_width = Emu(12192000)   # 16:9, 13,333 pouces
prs.slide_height = Emu(6858000)
W, H = prs.slide_width, prs.slide_height
VIDE = prs.slide_layouts[6]


def inch(x):
    return Emu(int(x * 914400))


def fond(s):
    r = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, W, H)
    r.fill.solid(); r.fill.fore_color.rgb = FOND; r.line.fill.background()
    # liseré d'accent en haut
    b = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, W, inch(0.06))
    b.fill.solid(); b.fill.fore_color.rgb = ACCENT; b.line.fill.background()


def texte(s, x, y, w, h, contenu, taille=18, couleur=BLANC, gras=False, align=PP_ALIGN.LEFT, ancre=MSO_ANCHOR.TOP, interligne=1.1):
    tb = s.shapes.add_textbox(inch(x), inch(y), inch(w), inch(h))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = ancre
    tf.margin_left = tf.margin_right = inch(0.05)
    lignes = contenu if isinstance(contenu, list) else [contenu]
    for i, l in enumerate(lignes):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        p.line_spacing = interligne
        if isinstance(l, tuple):
            l, opts = l
        else:
            opts = {}
        r = p.add_run()
        r.text = l
        r.font.name = POLICE
        r.font.size = Pt(opts.get("taille", taille))
        r.font.bold = opts.get("gras", gras)
        r.font.color.rgb = opts.get("couleur", couleur)
        if opts.get("espace"):
            p.space_before = Pt(opts["espace"])
    return tb


def carte(s, x, y, w, h, couleur_bord=BORD):
    r = s.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, inch(x), inch(y), inch(w), inch(h))
    r.adjustments[0] = 0.06
    r.fill.solid(); r.fill.fore_color.rgb = CARTE
    r.line.color.rgb = couleur_bord; r.line.width = Pt(1.25)
    r.shadow.inherit = False
    return r


def titre(s, surtitre, t):
    texte(s, 0.6, 0.35, 12, 0.4, surtitre.upper(), 12, CYAN, True)
    texte(s, 0.6, 0.65, 12.2, 0.9, t, 30, BLANC, True)


def pied(s, n):
    texte(s, 0.6, 7.05, 8, 0.3, f"{NOM} · {P['createur']} · {P['date']}", 10, GRIS)
    texte(s, 12.0, 7.05, 0.8, 0.3, str(n), 10, GRIS, align=PP_ALIGN.RIGHT)


def image(s, chemin, x, y, w=None, h=None):
    kw = {}
    if w:
        kw["width"] = inch(w)
    if h:
        kw["height"] = inch(h)
    pic = s.shapes.add_picture(str(chemin), inch(x), inch(y), **kw)
    pic.line.color.rgb = BORD
    pic.line.width = Pt(1)
    return pic


def puces(s, x, y, w, h, items, taille=16):
    lignes = []
    for i, it in enumerate(items):
        if isinstance(it, tuple):
            t, d = it
            lignes.append((t, {"gras": True, "taille": taille, "couleur": BLANC, "espace": 10 if i else 0}))
            lignes.append((d, {"taille": taille - 2, "couleur": GRIS}))
        else:
            lignes.append(("•  " + it, {"taille": taille, "espace": 8 if i else 0}))
    return texte(s, x, y, w, h, lignes)


n = 0


def nouvelle():
    global n
    n += 1
    s = prs.slides.add_slide(VIDE)
    fond(s)
    return s


# 1. Titre ---------------------------------------------------------------------
s = nouvelle()
logo = DOCS.parent / "crates" / "nguba-ui" / "ui" / "logo.png"
for cand in sorted((DOCS.parent / "crates").glob("*-ui/ui/logo.png")):
    logo = cand
if logo.exists():
    s.shapes.add_picture(str(logo), inch(0.8), inch(1.6), height=inch(1.4))
texte(s, 0.8, 3.15, 11.5, 1.2, NOM_MAJ, 66, BLANC, True)
texte(s, 0.8, 4.3, 11.5, 0.6, "Le bouclier de votre ordinateur et de votre réseau", 26, CYAN)
texte(s, 0.8, 5.0, 11.5, 0.9, [f"« {NOM} » signifie « bouclier » en douala.",
                               "Antivirus, analyse réseau et protection de la vie privée pour Windows, en une seule application."], 16, GRIS)
texte(s, 0.8, 6.3, 11.5, 0.5, f"{P['createur']}  ·  version {P['version']}  ·  {P['date']}", 14, GRIS)

# 2. Problème ------------------------------------------------------------------
s = nouvelle(); titre(s, "Le constat", "Se protéger demande aujourd'hui cinq outils et un expert")
items = [
    ("Rançongiciels", "Une erreur de clic suffit à chiffrer des années de documents. Les sauvegardes sont souvent absentes ou détruites par l'attaque."),
    ("Réseaux jamais audités", "Box, caméras, imprimantes, NAS : mots de passe par défaut et services anciens. Les outils d'audit sont réservés aux spécialistes."),
    ("Programmes trop bavards", "Qui envoie quoi, vers quel pays ? Qui utilise la caméra ? Windows ne le montre pas simplement."),
    ("Alertes incompréhensibles", "Les logiciels de sécurité parlent en jargon anglais. L'utilisateur clique « Autoriser » pour s'en débarrasser."),
]
for i, (t, d) in enumerate(items):
    x = 0.6 + (i % 2) * 6.15; y = 1.75 + (i // 2) * 2.55
    carte(s, x, y, 5.95, 2.3)
    texte(s, x + 0.3, y + 0.25, 5.4, 0.5, t, 20, ORANGE, True)
    texte(s, x + 0.3, y + 0.85, 5.4, 1.4, d, 15, GRIS)
pied(s, n)

# 3. Solution ------------------------------------------------------------------
s = nouvelle(); titre(s, "La solution", f"{NOM} : une seule application, trois boucliers")
cols = [
    ("Ordinateur", ACCENT, ["Antivirus temps réel (YARA-X, 1 241 familles)", "Analyses rapide, complète, planifiée, USB",
                            "Anti-rançongiciel + coffre de documents", "Récupération automatique des fichiers",
                            "Garde anti-exploit, score de risque"]),
    ("Réseau", CYAN, ["Découverte des appareils et des services", "Note de sécurité A à E avec corrections",
                      "Failles connues (CVE), rapport d'audit", "Intelligence : anomalies expliquées",
                      "Riposte simulée puis appliquée"]),
    ("Vie privée", VERT, ["Trafic par programme et alertes de fuite", "Caméra et micro : qui, quand",
                          "Programmes au démarrage", "Blocage au pare-feu en un clic",
                          "Aucune télémétrie, tout reste local"]),
]
for i, (t, c, lst) in enumerate(cols):
    x = 0.6 + i * 4.1
    carte(s, x, 1.75, 3.9, 4.9, c)
    texte(s, x + 0.3, 1.95, 3.4, 0.5, t, 22, c, True)
    puces(s, x + 0.3, 2.65, 3.45, 3.9, lst, 14)
pied(s, n)

# 4-8. Démonstration ----------------------------------------------------------
demo = [
    ("Démonstration", "Un tableau de bord : suis-je protégé ?", "03-accueil.jpg",
     ["Niveau de sécurité sur 100 et action à faire", "Menaces, quarantaine, connexions en direct", "Carte des pays contactés en temps réel", "Trois thèmes au choix"]),
    ("Anti-rançongiciel", "Le rançongiciel est arrêté, les documents reviennent", "19-protection-avancee.jpg",
     ["Comportement détecté en ~1 seconde (ETW)", "Processus arrêté et mis en quarantaine", "Documents restaurés depuis le coffre", "Chaque intervention expliquée"]),
    ("Audit réseau", "Un audit de niveau professionnel, compréhensible par tous", "08-reseau-bilan.jpg",
     ["Uniquement sur le périmètre autorisé, tout est journalisé", "Note A à E et correction pour chaque problème", "Failles connues (NVD, catalogue KEV)", "Rapport imprimable en PDF"]),
    ("Intelligence réseau", "Il apprend vos habitudes et explique ce qui change", "14-anomalie-expliquee.jpg",
     ["Balises, balayages, domaines générés, tunnels DNS", "Quoi, pourquoi, explications sans danger, que faire", "Référence MITRE ATT&CK", "Rien n'est envoyé en ligne"]),
    ("Vie privée", "Voir enfin ce que font vos programmes", "16-confidentialite-trafic.jpg",
     ["Octets envoyés et reçus par programme", "Alerte au premier accès à Internet", "Alerte de fuite de données", "Caméra, micro, démarrage, pare-feu"]),
]
for sur, t, img, pts in demo:
    s = nouvelle(); titre(s, sur, t)
    image(s, IMG / img, 0.6, 1.7, w=8.4)
    carte(s, 9.25, 1.7, 3.5, 5.15)
    puces(s, 9.45, 1.95, 3.15, 4.8, pts, 15)
    pied(s, n)

# 9. Différenciation ----------------------------------------------------------
s = nouvelle(); titre(s, "Positionnement", "Ce que les autres font séparément, réuni et expliqué")
lignes = [
    ("", "Antivirus grand public", "Outils réseau pour experts", "Solutions EDR d'entreprise", NOM),
    ("Antivirus + anti-rançongiciel", "oui", "non", "oui", "oui"),
    ("Restauration des documents", "parfois", "non", "parfois", "oui"),
    ("Audit du réseau local", "limité", "oui", "non", "oui"),
    ("Anomalies expliquées simplement", "non", "non", "pour analystes", "oui"),
    ("En français, sans jargon", "partiel", "non", "non", "oui"),
    ("Sans télémétrie", "rarement", "oui", "non", "oui"),
    ("Code source ouvert", "non", "souvent", "non", "oui (Apache 2.0)"),
]
tab = s.shapes.add_table(len(lignes), 5, inch(0.6), inch(1.75), inch(12.1), inch(4.6)).table
larg = [3.3, 2.1, 2.1, 2.3, 2.3]
for j, wv in enumerate(larg):
    tab.columns[j].width = inch(wv)
for i, row in enumerate(lignes):
    for j, v in enumerate(row):
        c = tab.cell(i, j)
        c.fill.solid(); c.fill.fore_color.rgb = CARTE if i else BORD
        if j == 4 and i:
            c.fill.fore_color.rgb = RGBColor(0x18, 0x2A, 0x55)
        tf = c.text_frame; tf.paragraphs[0].text = ""
        r = tf.paragraphs[0].add_run(); r.text = v
        r.font.name = POLICE; r.font.size = Pt(13); r.font.bold = (i == 0 or j == 0 or j == 4)
        r.font.color.rgb = (VERT if (j == 4 and i) else BLANC if (i == 0 or j == 0) else GRIS)
        tf.paragraphs[0].alignment = PP_ALIGN.LEFT if j == 0 else PP_ALIGN.CENTER
texte(s, 0.6, 6.5, 12, 0.4, "Comparaison par catégories de produits, à titre indicatif.", 11, GRIS)
pied(s, n)

# 10. Technologie -------------------------------------------------------------
s = nouvelle(); titre(s, "Technologie", "Construit pour être sûr, léger et vérifiable")
image(s, UML / "composants.png", 0.6, 1.7, w=7.6)
puces(s, 8.5, 1.75, 4.3, 5.0, [
    ("Rust", "Sécurité mémoire pour lire fichiers et paquets hostiles."),
    ("YARA-X + règles ReversingLabs", "Moteur moderne, règles du marché."),
    ("ETW de Windows", "Observation fine sans pilote noyau (MVP)."),
    ("Mises à jour signées Ed25519", "Règles et application vérifiées."),
    ("Tauri + WebView2", "Interface légère, trois thèmes."),
], 15)
pied(s, n)

# 11. Modèle économique -------------------------------------------------------
s = nouvelle(); titre(s, "Modèle économique (proposé)", "Open core : le cœur est libre, les services sont payants")
offres = [
    ("Gratuit", "Particuliers", ACCENT, ["Toute la protection du poste", "Audit du réseau domestique", "Mises à jour des règles", "Code source Apache 2.0"]),
    ("Pro", "Indépendants, PME", CYAN, ["Console multi-postes", "Rapports d'audit à votre marque", "Support prioritaire", "Réputation des fichiers en ligne (option)"]),
    ("Services", "Entreprises, administrations", VERT, ["Audit de sécurité sur mandat", "Déploiement et formation", "Intégration et personnalisation", "Accompagnement après incident"]),
]
for i, (t, cible, c, lst) in enumerate(offres):
    x = 0.6 + i * 4.1
    carte(s, x, 1.75, 3.9, 4.9, c)
    texte(s, x + 0.3, 1.95, 3.4, 0.5, t, 24, c, True)
    texte(s, x + 0.3, 2.5, 3.4, 0.4, cible, 14, GRIS)
    puces(s, x + 0.3, 3.05, 3.45, 3.5, lst, 14)
pied(s, n)

# 12. Avancement --------------------------------------------------------------
s = nouvelle(); titre(s, "Où en sommes-nous", "Un produit complet, à fiabiliser avant la 1.0")
carte(s, 0.6, 1.75, 6.0, 4.9, VERT)
texte(s, 0.9, 1.95, 5.5, 0.5, "Fait", 22, VERT, True)
puces(s, 0.9, 2.55, 5.5, 4.0, ["Antivirus, temps réel, quarantaine, USB, planification",
                               "Anti-rançongiciel + coffre + restauration", "Garde anti-exploit, score de risque",
                               "Audit réseau complet, carte, CVE", "Intelligence réseau, confidentialité",
                               "Mises à jour signées, autoprotection"], 14)
carte(s, 6.75, 1.75, 6.0, 4.9, ORANGE)
texte(s, 7.05, 1.95, 5.5, 0.5, "Avant la version 1.0", 22, ORANGE, True)
puces(s, 7.05, 2.55, 5.5, 4.0, ["Campagne de tests sur de vrais Windows",
                                "3 corrections de sécurité prioritaires (rapport de pentest)",
                                "Certificat de signature de code", "Essais par des utilisateurs non techniques",
                                "V1 : pilote noyau (certificat EV, attestation Microsoft)",
                                "Audit de sécurité indépendant"], 14)
pied(s, n)

# 13. Clôture -----------------------------------------------------------------
s = nouvelle()
texte(s, 0.8, 2.2, 11.5, 1.0, NOM_MAJ, 54, BLANC, True)
texte(s, 0.8, 3.3, 11.5, 0.6, "Protéger, expliquer, rendre la main à l'utilisateur.", 24, CYAN)
texte(s, 0.8, 4.4, 11.5, 1.2, [f"Créé par {P['createur']}", "Code source : github.com/UMUTUM-LAB/cubic-defender (Apache 2.0)"], 16, GRIS)

out = Path(sys.argv[1]) if len(sys.argv) > 1 else DOCS / "presentation.pptx"
prs.save(out)
print(out)
