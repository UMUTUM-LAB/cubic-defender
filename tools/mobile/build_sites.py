#!/usr/bin/env python3
"""Assemble la liste des sites d'arnaque de Nguba (hameçonnage).

Usage : python3 -I build_sites.py VERSION CENT_MILLE_SITES.csv sortie.bin LISTE.txt...
- LISTE.txt : phishing-domains-ACTIVE*.txt de Phishing-Database/Phishing.Database (MIT).
- CENT_MILLE_SITES.csv : « rang,domaine » des sites les plus demandés (Cisco Umbrella).
  Sert seulement à retirer de la liste les vrais sites ; rien n'en est repris.
VERSION : AAAAMMJJNN.

Format : « NGSITES1 », version (u64 petit-boutiste), puis les 5 premiers octets du
SHA-256 de chaque domaine, triés. Le nom des sites n'est pas gardé.
"""
import hashlib
import re
import struct
import sys

version, popular, out, sources = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4:]
HOST = re.compile(r"^(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?\.)+[a-z][a-z0-9-]*[a-z0-9]$")
# Domaines où personne d'autre que l'entreprise ne publie de page.
OWNED = re.compile(r"(^|\.)(google|microsoft|apple|icloud|amazon|facebook|whatsapp|instagram|live|office|youtube|paypal|netflix)\.com$")
sites = set()
for f in sources:
    for l in open(f, encoding="utf-8", errors="replace"):
        h = l.strip().lower().rstrip(".")
        h = h[4:] if h.startswith("www.") and h.count(".") > 1 else h
        if HOST.match(h) and not OWNED.search(h):
            sites.add(h)
total = len(sites)


def parents(h):
    while "." in h:
        yield h
        h = h.split(".", 1)[1]


# Bloquer un domaine bloque ses sous-domaines : un hébergeur ou un site très visité
# ne doit donc jamais y figurer, même si l'une de ses pages a servi à une arnaque.
for l in open(popular, encoding="utf-8", errors="replace"):
    sites.difference_update(parents(l.strip().split(",", 1)[1]))
kept = len(sites)
sites = {h for h in sites if not any(p in sites for p in parents(h.split(".", 1)[1]))}
prints = sorted({hashlib.sha256(h.encode()).digest()[:5] for h in sites})
with open(out, "wb") as f:
    f.write(b"NGSITES1" + struct.pack("<Q", version) + b"".join(prints))
print(f"{total} sites lus, {total - kept} vrais sites retirés, {len(prints)} empreintes")
