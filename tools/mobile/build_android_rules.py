#!/usr/bin/env python3
"""Extrait du paquet « full » de YARA Forge les règles Android retenues par Nguba.

Usage : python3 -I build_android_rules.py yara-rules-full.yar sortie.yar

Choix fait à la main, règle par règle. Écartées :
- sans licence : HARFANGLAB_Samecoin_Campaign_Nativewiper, ARKBIRD_SOLG_APK_Droidwatcher ;
- trop vagues, elles accuseraient des applications saines : TELEKOM_SECURITY_Android_Flubot
  (chaînes présentes dans presque toutes les applications), SEKOIA_Trojan_And_Keepspy,
  SEKOIA_Trojan_Android_Brata, SEKOIA_Apt_Unk_Dex_China_Freedom_Trap_Spyware.
"""
import re
import sys

KEEP = """
TELEKOM_SECURITY_Android_Teabot
VOLEXITY_Apt_Malware_Apk_Badsolar_2Ndstage_Jun23
VOLEXITY_Apt_Malware_Apk_Badsolar_Loader_Jun23
VOLEXITY_Apt_Malware_Apk_Badsignal_Jun23_B
VOLEXITY_Apt_Malware_Apk_Badsignal_Jun23_C
VOLEXITY_Apt_Malware_Apk_Badsignal_Jun23_D
VOLEXITY_Apt_Malware_Apk_Badbazaar_Common_Certificate
VOLEXITY_Apt_Malware_Apk_Badbazaar_Stage2_Implant_May23
VOLEXITY_Apt_Malware_Apk_Badbazaar_Loader_Updater_May23
VOLEXITY_Apt_Malware_Apk_Badbazaar_Loader_May23_A
VOLEXITY_Apt_Malware_Apk_Badbazaar_Variant2
WITHSECURELABS_Fallspy
SEKOIA_Trojan_Android_Cerberus
SEKOIA_Trojan_Android_Xenomorph
SEKOIA_Spyware_And_Bahamut
SEKOIA_Spyware_And_Fastfire
SEKOIA_Spyware_And_Strongpity_Mobile_Backdoor
SEKOIA_Apt_Spynote_Android_Dex_Strings
SEKOIA_Apt_Yemen_Apk_Guardzoo
SEKOIA_Backdoor_Xploitspy_Strings
SEKOIA_Guerrilla_Lemongroup
""".split()

text = open(sys.argv[1], encoding="utf-8").read()
out = ["// Règles Android choisies dans YARA Forge (https://yarahq.github.io) par",
       "// tools/mobile/build_android_rules.py. Licences : voir SOURCE.md.", ""]
for name in KEEP:
    m = re.search(r"^rule " + name + r"\b.*?^\}", text, re.S | re.M)
    assert m, name
    out.append(m[0] + "\n")
open(sys.argv[2], "w", encoding="utf-8").write("\n".join(out))
print(len(KEEP), "règles")
