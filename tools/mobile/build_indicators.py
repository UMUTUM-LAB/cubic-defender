#!/usr/bin/env python3
"""Assemble la liste d'applications mobiles malveillantes connues de Nguba.

Usage : python3 -I build_indicators.py DOSSIER VERSION sortie.json
DOSSIER contient une copie de chaque dépôt public (nom : proprietaire_depot) :
- AssoEchap/stalkerware-indicators (CC BY 4.0)
- eset/malware-ioc (BSD 2 clauses)
- mvt-project/mvt-indicators (MIT)
- AmnestyTech/investigations (CC BY 2.0)
- prodaft/malware-ioc (MIT)
VERSION : AAAAMMJJNN, comme pour les règles.

Écartés faute de licence autorisant la redistribution : Zimperium/IOC,
sophoslabs/IoCs, DoctorWebLtd/malware-iocs ; abuse.ch (conditions d'usage).
"""
import glob
import json
import os
import re
import sys

import yaml

root, version, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
# Clés de test publiques d'Android : utilisées par des milliers d'applications saines.
SHARED_CERTS = {
    "61ED377E85D386A8DFEE6B864BD85B0BFAA5AF81",
    "27196E386B875E76ADF700E7EA84E4C6EEE33DFA",
    "B79DF4A82E90B57EA76525AB7037AB238A42F5D3",
    "5B368CFF2DA2686996BC95EAC190EAA4F5630FE5",
}
# Services légitimes parfois cités dans les rapports : jamais des preuves en eux-mêmes.
SHARED_HOSTS = re.compile(
    r"(^|\.)(google|googleapis|gstatic|android|github|githubusercontent|gitlab|bitbucket|facebook|whatsapp|telegram|t"
    r"|twitter|x|youtube|microsoft|apple|icloud|amazonaws|cloudfront|cloudflare|dropbox|discord|discordapp|pastebin"
    r"|welivesecurity|eset|virustotal|amnesty|citizenlab|bit|wordpress)"
    r"\.(com|org|net|me|io|ly|lab\.ca|ca|be)$")
# Hébergeurs : un sous-domaine précis est une preuve, pas le domaine entier.
HOSTING = {"firebaseio.com", "ngrok.io", "herokuapp.com", "blogspot.com", "weebly.com", "duckdns.org", "web.app", "appspot.com"}
# Serveurs partagés avec des applications saines (mesure d'audience, démonstration
# de Google, tunnels et machines loués à tous) : les bloquer gênerait tout le monde.
COMMON = re.compile(r"(^|\.)umeng\.com$|^apprtc\.appspot\.com$|^\d+\.tcp\.ngrok\.io$|^waws-prod-|\.apps\.googleusercontent\.com$")
HOST = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z]$")
# Vraies applications dont un logiciel espion a copié l'identifiant.
COPIED_PACKAGES = {"yogaworkouts.dailyyoga.yogafitness", "com.dev4playapps.whatsdeleted"}
# Outils honnêtes (antivol, suivi d'enfants, télémaintenance) qu'un proche peut détourner :
# à signaler sans parler de logiciel espion.
TRACKERS = {"Traccar", "WheresMyDroid", "FindMyKids", "FindMyPhone", "SpyDroid", "SMSForward", "WiseMo", "bark", "Cerberus", "TrackView"}
families = {}


def add(name, kind, packages=(), certs=(), domains=(), hashes=()):
    f = families.setdefault(name, {"name": name, "kind": kind, "packages": set(), "certs": set(), "domains": set(), "hashes": set()})
    f["packages"] |= {p.strip() for p in packages if p.strip()} - COPIED_PACKAGES
    f["certs"] |= {c.strip().upper().replace(":", "") for c in certs} - SHARED_CERTS
    for d in domains:
        d = d.strip().lower().replace("[.]", ".").strip(".")
        if HOST.match(d) and not SHARED_HOSTS.search(d) and not COMMON.search(d) and d not in HOSTING:
            f["domains"].add(d)
    f["hashes"] |= {h.lower() for h in hashes if re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", h)}


def read(*parts):
    p = os.path.join(root, *parts)
    return open(p, encoding="utf-8", errors="replace").read() if os.path.exists(p) else ""


# 1. Logiciels espions du commerce.
for f in yaml.safe_load(read("AssoEchap_stalkerware-indicators", "ioc.yaml")):
    add(f["name"], "suivi" if f["name"] in TRACKERS else "espion", f.get("packages", []), f.get("certificates", []), (f.get("c2") or {}).get("domains", []))

# 2. Campagnes Android documentées par ESET.
ESET = {
    "spyloan": ("SpyLoan (faux prêts)", "maliciel"), "ghostchat": ("GhostChat", "espion"), "aridspy": ("AridSpy", "espion"),
    "ngate": ("NGate (vol de cartes par NFC)", "maliciel"), "vajraspy": ("VajraSpy", "espion"),
    "callphantom": ("CallPhantom (arnaque)", "maliciel"), "prospytospy": ("ProSpy / ToSpy", "espion"),
    "kamran": ("Kamran", "espion"), "gref": ("BadBazaar", "espion"), "virtual_invaders": ("eXotic Visit (XploitSPY)", "espion"),
    "evilvideo": ("EvilVideo", "maliciel"), "promptspy": ("PromptSpy", "espion"), "tzrat": ("TzRAT", "maliciel"),
    "gravityrat": ("GravityRAT", "espion"), "pwa_phishing": ("Fausses applications bancaires (PWA)", "maliciel"),
    "scarcruft": ("ScarCruft (BirdCall)", "espion"),
}
for d, (name, kind) in ESET.items():
    readme = read("eset_malware-ioc", d, "README.adoc")
    assert readme, d
    hashes = re.findall(r"\b[0-9a-fA-F]{40}\b|\b[0-9a-fA-F]{64}\b", readme + read("eset_malware-ioc", d, "samples.sha1") + read("eset_malware-ioc", d, "samples.sha256"))
    # Une adresse seule sur sa ligne (serveur) ; les adresses de pages peuvent être des sites piratés.
    lines = [x.strip() for x in readme.splitlines()]
    add(name, kind, hashes=hashes, domains=[x for x in lines if " " not in x])

# 3. Espionnage ciblé : MVT et Amnesty International (fichiers STIX).
STIX = {
    "mvt-project_mvt-indicators/2022-06-23_rcs_lab": "Hermit (RCS Lab)",
    "mvt-project_mvt-indicators/2023-07-25_wyrmspy_dragonegg": "WyrmSpy / DragonEgg",
    "mvt-project_mvt-indicators/2024-12-25_eaglemsgspy": "EagleMsgSpy",
    "mvt-project_mvt-indicators/2026-04-09_sio_spyrtacus": "Spyrtacus (SIO)",
    "mvt-project_mvt-indicators/2026-04-23_ips_morpheus": "Morpheus (IPS)",
    "mvt-project_mvt-indicators/2026-05-26_btmob": "BTMOB",
    "mvt-project_mvt-indicators/2026-12-03_robco_ultramob": "UltraMob (Robco)",
    "mvt-project_mvt-indicators/ResidentBat": "ResidentBat",
    "mvt-project_mvt-indicators/cellebrite": "Cellebrite (extraction de données)",
    "mvt-project_mvt-indicators/intellexa_predator": "Predator (Intellexa)",
    "AmnestyTech_investigations/2021-07-18_nso": "Pegasus (NSO)",
    "AmnestyTech_investigations/2021-12-16_cytrox": "Predator (Intellexa)",
    "AmnestyTech_investigations/2023-03-29_android_campaign": "Campagne d'espionnage Android de 2023",
    "AmnestyTech_investigations/2024-12-16_serbia_novispy": "NoviSpy",
}
for d, name in STIX.items():
    files = glob.glob(os.path.join(root, d, "**", "*.stix2"), recursive=True)
    assert files, d
    text = "".join(open(f, encoding="utf-8").read() for f in files)
    get = lambda key: re.findall(r"\[" + key + r"[^=]*=\s*'([^']+)'", text)
    add(name, "maliciel" if name == "BTMOB" else "espion", get("app:id"),
        get(r"app:cert\.sha"), get("domain-name:value"), get("file:hashes"))

# 4. PRODAFT. Les domaines de FluBot sont des sites piratés : empreintes seulement.
for d, name in {"AntiDot": "AntiDot", "FluBot": "FluBot", "Gorilla": "Gorilla"}.items():
    t = read("prodaft_malware-ioc", d, "README.md")
    assert t, d
    add(name, "maliciel", hashes=re.findall(r"\b[0-9a-fA-F]{64}\b", t),
        domains=[] if d == "FluBot" else [x.strip() for x in t.splitlines()])

result = []
for f in families.values():
    assert all(re.fullmatch(r"[0-9A-F]{40}|[0-9A-F]{64}", c) for c in f["certs"]), f["name"]
    result.append({k: sorted(v) if isinstance(v, set) else v for k, v in f.items()})
json.dump({
    "format": 1,
    "version": version,
    "source": "Echap (CC BY 4.0), ESET (BSD), MVT (MIT), Amnesty International (CC BY 2.0), PRODAFT (MIT)",
    "families": result,
}, open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=0)
total = lambda k, kind=None: sum(len(f[k]) for f in result if kind in (None, f["kind"]))
print(len(result), "familles", {k: total(k) for k in ("packages", "certs", "domains", "hashes")})
for f in result:
    if f["name"] in {n for n, _ in ESET.values()} | set(STIX.values()) | {"AntiDot", "FluBot", "Gorilla"}:
        print(" ", f["name"], *(len(f[k]) for k in ("packages", "certs", "domains", "hashes")), f["domains"][:4])
