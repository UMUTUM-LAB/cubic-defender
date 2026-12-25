#!/usr/bin/env python3
"""Assemble la liste des serveurs de publicité et de suivi de Nguba.

Usage : python3 -I build_pubs.py VERSION EXCEPTIONS.txt sortie.bin LISTE.txt...
- LISTE.txt : fichiers « hosts » d'AdAway (CC BY 3.0), d'anudeepND/blacklist (MIT)
  et de StevenBlack/hosts, dossier data/StevenBlack (MIT).
- EXCEPTIONS.txt : pubs-exceptions.txt, domaines utiles à ne jamais bloquer.
VERSION : AAAAMMJJNN.

Format : « NGPUBS_1 », version (u64 petit-boutiste), puis les 5 premiers octets du
SHA-256 de chaque domaine, triés. Le nom des serveurs n'est pas gardé.
"""
import hashlib
import re
import struct
import sys

version, exceptions, out, sources = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4:]
LINE = re.compile(r"^(?:0\.0\.0\.0|127\.0\.0\.1)\s+((?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?\.)+[a-z][a-z0-9-]*[a-z0-9])\s*(?:#.*)?$", re.I)
# Fabricants de téléphones : leurs serveurs servent aussi au compte, au magasin et aux
# mises à jour. Seuls ceux dont le nom dit « publicité » ou « mesure » sont gardés.
MAKER = re.compile(r"(^|\.)(miui|xiaomi|heytapmobi|heytapmobile|heytapdl|oppomobile|oneplus|vivo|vivoglobal|samsung|samsungapps|huawei|hicloud|dbankcloud|shalltry|transsion|transsion-os|realme|realmemobile|coloros|lge|sony)\.[a-z.]+$")
MEASURE = re.compile(r"(^|[.-])(m?ads?|adv|adsdk|admob|stats?|mistat|track|tracking|log|logs|sdklog|analytics|metrics|nmetrics|telemetry|bigdata)(?=[.-])")


def parents(h):
    while "." in h:
        yield h
        h = h.split(".", 1)[1]


keep = {l.strip() for l in open(exceptions, encoding="utf-8") if l.strip() and not l.startswith("#")}
# Un parent d'une exception la bloquerait aussi.
useful = {p for k in keep for p in parents(k)}
servers, total = set(), 0
for f in sources:
    for l in open(f, encoding="utf-8", errors="replace"):
        if m := LINE.match(l.strip()):
            h = m[1].lower()
            total += 1
            if h in useful or any(p in keep for p in parents(h)) or MAKER.search(h) and not MEASURE.search(h):
                continue
            servers.add(h)
servers = {h for h in servers if not any(p in servers for p in parents(h.split(".", 1)[1]))}
prints = sorted({hashlib.sha256(h.encode()).digest()[:5] for h in servers})
with open(out, "wb") as f:
    f.write(b"NGPUBS_1" + struct.pack("<Q", version) + b"".join(prints))
print(f"{total} lignes lues, {len(prints)} empreintes")
