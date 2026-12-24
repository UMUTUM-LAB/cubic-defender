#!/usr/bin/env python3
"""Convertit la liste publique de logiciels espions pour téléphone
(AssoEchap/stalkerware-indicators, CC BY 4.0) en fichier compact pour Nguba.

Usage : python3 -I build_indicators.py ioc.yaml VERSION sortie.json
VERSION : AAAAMMJJNN, comme pour les règles.
"""
import json
import re
import sys

import yaml

src, version, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
# Clés de test publiques d'Android : utilisées par des milliers d'applications saines.
SHARED_CERTS = {
    "61ED377E85D386A8DFEE6B864BD85B0BFAA5AF81",
    "27196E386B875E76ADF700E7EA84E4C6EEE33DFA",
}
families = []
for f in yaml.safe_load(open(src, encoding="utf-8")):
    certs = sorted({c.strip().upper() for c in f.get("certificates", [])} - SHARED_CERTS)
    assert all(re.fullmatch(r"[0-9A-F]{40}", c) for c in certs), f["name"]
    families.append({
        "name": f["name"],
        "packages": sorted(set(f.get("packages", []))),
        "certs": certs,
        "domains": sorted({d.strip().lower() for d in (f.get("c2") or {}).get("domains", [])}),
    })
json.dump({
    "format": 1,
    "version": version,
    "source": "AssoEchap/stalkerware-indicators (CC BY 4.0)",
    "families": families,
}, open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=0)
print(len(families), "familles,", sum(len(f["packages"]) for f in families), "paquets,",
      sum(len(f["certs"]) for f in families), "certificats,", sum(len(f["domains"]) for f in families), "domaines")
