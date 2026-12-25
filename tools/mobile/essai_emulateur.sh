#!/usr/bin/env bash
# Essai de bout en bout sur un émulateur ou un téléphone branché (adb).
# Usage : essai_emulateur.sh APP_DEBUG.apk LEURRE.apk [DOSSIER_CAPTURES] [NGUBA_SMS.apk] [BANQUE.apk]
set -euo pipefail
P=com.umutumlab.nguba
CAP=${3:-/tmp/captures}; mkdir -p "$CAP"
note() { echo "$1"; [ -z "${GITHUB_ACTIONS:-}" ] || echo "::notice::$1"; }
rate() {
  echo "::error::$1"
  # Dernières lignes utiles, visibles sans télécharger le journal complet.
  adb shell "ps -A | grep -E 'nguba|leurre'; run-as $P ls -l files" 2>&1 | tail -20 | sed 's/^/::error::/' || true
  adb shell appops get $P | tr '\n' ';' | cut -c1-600 | sed 's/^/::error::/' || true
  adb shell ls -la /sdcard/Download 2>&1 | sed 's/^/::error::/' || true
  adb shell dumpsys activity exit-info $P 2>/dev/null | grep -E "reason=|description=" | head -6 | sed 's/^/::error::/' || true
  adb logcat -b crash -d -v brief | tail -40 | sed 's/^/::error::/' || true
  adb logcat -d -v brief | grep -E "ActivityManager|ActivityTaskManager|WindowManager" | grep nguba | tail -15 | sed 's/^/::error::/' || true
  adb logcat -d -v brief | grep -iE "nguba|leurre|FATAL|lowmemory|libc  " | grep -v StrictMode | tail -25 | sed 's/^/::error::/' || true
  adb exec-out screencap -p > "$CAP/echec.png" || true
  exit 1
}
lire() { adb shell run-as $P cat "files/$1" 2>/dev/null || true; }
# attendre SECONDES FICHIER MOTIF DESCRIPTION
attendre() {
  for _ in $(seq "$1"); do lire "$2" | grep -q -- "$3" && { note "OK : $4"; return; }; sleep 1; done
  echo "$2 : $(lire "$2" | tail -c 1500)"
  rate "ÉCHEC : $4"
}
# Écran décrit par Android ; vide si l'émulateur ne sait pas le lire.
ecran() { adb shell uiautomator dump /sdcard/ecran.xml >/dev/null 2>&1 || true; adb shell cat /sdcard/ecran.xml 2>/dev/null | tr '>' '\n' || true; }
# toucher TEXTE : touche le premier élément qui porte exactement ce texte.
toucher() {
  local b; b=$(ecran | grep -i "text=\"$1\"" | head -1 | sed -n 's/.*bounds="\[\([0-9]*\),\([0-9]*\)\]\[\([0-9]*\),\([0-9]*\)\]".*/\1 \2 \3 \4/p')
  [ -n "$b" ] || return 1
  # shellcheck disable=SC2086
  set -- $b; adb shell input tap $((($1 + $3) / 2)) $((($2 + $4) / 2))
}
capture() { sleep 3; adb exec-out screencap -p > "$CAP/$1.png"; }

adb wait-for-device
API=$(adb shell getprop ro.build.version.sdk | tr -d '\r')
adb uninstall $P >/dev/null 2>&1 || true
adb uninstall $P.sms >/dev/null 2>&1 || true
adb uninstall com.exemple.leurre >/dev/null 2>&1 || true
adb uninstall com.exemple.banque >/dev/null 2>&1 || true
adb logcat -c || true
adb install -g "$1"
[ "$API" -lt 30 ] || adb shell appops set --uid $P MANAGE_EXTERNAL_STORAGE allow
adb shell appops set $P GET_USAGE_STATS allow
adb shell settings put global animator_duration_scale 0
# Android 15 : les services finissent de démarrer bien après la fin annoncée.
[ "$API" -lt 33 ] || sleep 45
DEPART=$(adb shell am start -W -n $P/.MainActivity 2>&1 | tr '\n' ' '); echo "$DEPART"
# Le noyau écrit son cache de règles une fois chargé.
for i in $(seq 420); do adb shell run-as $P ls files | grep -q rules.cache && break; sleep 1
  [ -n "$(adb shell pidof $P)" ] || [ "$i" -lt 30 ] || rate "ÉCHEC : l'application s'est arrêtée au démarrage ($DEPART)"
  [ "$i" -lt 420 ] || rate "ÉCHEC : le noyau n'a pas démarré"; done
note "OK : noyau démarré en moins de $i s (API $API, $(adb shell getprop ro.product.cpu.abi))"
# Première ouverture : visite guidée, en anglais sur un téléphone qui n'est pas en français.
nguba() { adb shell am start -W -n $P/.MainActivity "$@" >/dev/null; }
for i in $(seq 8); do ecran > /tmp/ecran.txt; ! grep -qE "Welcome to Nguba|Bienvenue dans Nguba" /tmp/ecran.txt || break; sleep 3; done
if grep -q "Welcome to Nguba" /tmp/ecran.txt; then note "OK : visite guidée en anglais"
elif grep -q "Bienvenue dans Nguba" /tmp/ecran.txt; then rate "ÉCHEC : l'anglais n'est pas choisi sur un téléphone en anglais"
else note "Visite guidée illisible par uiautomator : voir la capture"; fi
capture 0-visite
nguba --es essai_langue fr --ez essai_visite true
capture 1-accueil

# 1. Application inquiétante installée hors magasin : analysée toute seule.
adb install "$2"
attendre 60 journal.json "suspecte" "application factice signalée à son installation"
lire applications.json | grep -q '"level":"suspect"' || rate "ÉCHEC : niveau attendu « suspect »"
capture 2-alerte

# 2. Fichier de test EICAR téléchargé : signalé dès son arrivée.
printf '%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-' 'ANTIVIRUS-TEST-FILE!$H+H*' > /tmp/eicar.com
adb push /tmp/eicar.com /sdcard/Download/essai.com
attendre 60 fichiers.json EICAR_Test_File "fichier EICAR signalé dans Téléchargements"

# Notre propre installateur, gardé sur le téléphone, ne doit jamais être pris pour un virus.
adb push "$1" /sdcard/Download/nguba.apk

# Protection réseau : VPN local, accord donné d'avance.
adb shell appops set $P ACTIVATE_VPN allow
adb shell am start -W -n $P/.MainActivity --ez essai_reseau true
attendre 30 journal.json "Protection réseau activée" "protection réseau demandée"
for i in $(seq 40); do adb shell ip addr show 2>/dev/null | grep -q 10.111.222.1 && break; sleep 1; [ "$i" -lt 40 ] || rate "ÉCHEC : le VPN local ne démarre pas"; done
note "OK : VPN local actif"
capture 2b-reseau
if [ "$API" -ge 31 ]; then
  # Le Wi-Fi des émulateurs n'a pas de mot de passe.
  attendre 30 journal.json "Wi-Fi ouvert" "Wi-Fi sans mot de passe signalé"
fi

# 3. L'application factice disparaît de l'écran et allume le micro puis la caméra.
adb shell pm grant com.exemple.leurre android.permission.RECORD_AUDIO
adb shell pm grant com.exemple.leurre android.permission.CAMERA
adb shell am start -W -n com.exemple.leurre/.Ouvrir
attendre 60 reseau.json 'cp.spystealth.com' "serveur d'espion relevé par la protection réseau"
sleep 2
adb logcat -d -s leurre | grep reseau || true
adb logcat -d -s leurre | grep -q "reseau normal=ok" || rate "ÉCHEC : la protection réseau coupe Internet ($(adb logcat -d -s leurre | grep -m1 normal=))"
adb logcat -d -s leurre | grep -q "reseau espion=refus" || rate "ÉCHEC : le serveur d'espion n'est pas bloqué"
lire reseau.json | grep -q '"kind":"arnaque"' || rate "ÉCHEC : le site d'arnaque n'est pas bloqué"
note "OK : site ordinaire joignable, serveur d'espion refusé"
lire reseau.json > /tmp/reseau.json
QUI=$(python3 -I -c "
import json
r = json.load(open('/tmp/reseau.json'))
print(','.join(p or 'inconnue' for p, l in r.items() if l.get('cp.spystealth.com', {}).get('bloque')))")
note "Serveur d'espion attribué à : $QUI ; applications relevées : $(python3 -I -c "import json; print(len(json.load(open('/tmp/reseau.json'))))")"
[ "$API" -lt 29 ] || [ "$QUI" = com.exemple.leurre ] || rate "ÉCHEC : application non reconnue"
attendre 20 journal.json "serveur du logiciel espion SpyStealth" "alerte serveur d'espion"
if [ "$API" -ge 29 ]; then
  attendre 40 comportements.json "WhatsApp utilise le micro en cachette" "micro utilisé en arrière-plan attribué à l'application factice"
  attendre 40 comportements.json "WhatsApp utilise la caméra en cachette" "caméra utilisée en arrière-plan attribuée à l'application factice"
else
  # Android 8 et 9 ne disent pas quels services tournent : l'usage est noté sans nom.
  attendre 40 comportements.json "Micro utilisé" "micro utilisé en arrière-plan relevé"
  attendre 40 comportements.json "Caméra utilisée" "caméra utilisée en arrière-plan relevée"
fi
attendre 30 comportements.json '"duree"' "durée d'utilisation relevée"

# 4. Analyse complète, lancée depuis l'écran d'accueil.
adb shell input keyevent KEYCODE_BACK || true
adb shell am force-stop $P
adb shell am start -W -n $P/.MainActivity
# La page n'est décrite à uiautomator qu'après une première demande : on réessaie.
XY=
for _ in $(seq 8); do
  sleep 3
  adb shell uiautomator dump /sdcard/ui.xml >/tmp/dump.log 2>&1 || true
  adb shell cat /sdcard/ui.xml > /tmp/ui.xml 2>/dev/null || true
  XY=$(python3 -I - <<'PY'
import re
s = open('/tmp/ui.xml', encoding='utf-8').read()
for n in re.findall(r'<node [^>]*>', s):
    b = re.search(r'bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"', n)
    if b and re.search(r'(text|content-desc)="Analyse complète"', n):
        print((int(b[1]) + int(b[3])) // 2, (int(b[2]) + int(b[4])) // 2)
        break
PY
)
  [ -z "$XY" ] || break
done
if [ -n "$XY" ]; then adb shell input tap $XY
else
  note "Écran illisible par uiautomator ($(tr -d '\n' </tmp/dump.log)) : analyse lancée par adb"
  adb shell am start -n $P/.MainActivity --ez essai_analyse true
fi
capture 3-analyse
# La vérification quotidienne d'Android peut démarrer juste avant l'appui : « Arrêter » a alors pris la place du bouton.
# L'arrêt n'est écrit dans le journal qu'une fois l'application en cours d'analyse terminée.
for _ in $(seq 40); do
  if lire journal.json | grep -q "Analyse rapide arrêtée"; then
    note "Appui tombé sur « Arrêter » pendant la vérification quotidienne : analyse complète relancée"
    adb shell am start -n $P/.MainActivity --ez essai_analyse true
    break
  fi
  ! lire journal.json | grep -q "Analyse complète terminée" || break
  sleep 1
done
attendre 900 journal.json "Analyse complète terminée" "analyse complète terminée"
note "Résultat : $(lire journal.json | grep -o '[0-9]* applications et [0-9]* fichiers analysés, [0-9]* à vérifier' | tail -1)"
capture 4-fin

# 5. « Suis-je sur écoute ? » réunit ce qui précède.
adb shell pm grant com.exemple.leurre android.permission.RECEIVE_SMS
adb shell appops set com.exemple.leurre SYSTEM_ALERT_WINDOW allow
adb shell "am start -W -n $P/.MainActivity --ez essai_ecoute true --es vue ecoute --es android.intent.extra.TEXT 'Orange : voir http://mon-espace-orange.info/x'"
attendre 90 essai.txt 'Très probablement une arnaque' "« Suis-je sur écoute ? », comptes et message vérifiés"
lire essai.txt | grep '^comptes' | grep -q '"package":"com.exemple.leurre","label":"WhatsApp","level":"danger"' || { lire essai.txt | grep '^comptes' | cut -c1-600; rate "ÉCHEC : comptes, application factice oubliée"; }
lire essai.txt | cut -c1-2500
lire essai.txt | grep -q '^coffre intact' || rate "ÉCHEC : coffre, le fichier rendu diffère"
note "OK : coffre, fichier chiffré puis rendu intact, mauvais mot de passe refusé"
# Vrai réseau intact ; faux certificat reconnu ; certificat seulement périmé ignoré.
lire essai.txt | grep '^piege' > /tmp/piege; cat /tmp/piege
python3 -I - <<'PY' || rate "ÉCHEC : test du Wi-Fi piégé $(cat /tmp/piege)"
import json, sys
s, d, r = open('/tmp/piege').read()[6:], json.JSONDecoder(), []
while s.strip():
    x, n = d.raw_decode(s.lstrip()); r.append(x); s = s.lstrip()[n:]
vrai, faux, perime = r
ok = not vrai['forged'] and not vrai['hijacked'] and not vrai['altered'] and vrai['good'] == 2 and not perime['forged']
# Le site d'essai extérieur peut être en panne : il ne compte que s'il a répondu.
sys.exit(not ok or faux['good'] > 0)
PY
note "OK : test du réseau, $(grep -o '"forged":\[[^]]*\]' /tmp/piege | tr '\n' ' ')"
NIVEAU=attention; [ "$API" -lt 29 ] || NIVEAU=danger
lire essai.txt | grep -q "\"level\":\"$NIVEAU\"" || rate "ÉCHEC : écoute, niveau attendu $NIVEAU"
lire essai.txt | grep -q "serveur d'espion ou de virus a été contacté" || rate "ÉCHEC : écoute, serveur d'espion oublié"
capture 5-ecoute
note "OK : « Suis-je sur écoute ? » signale l'application factice ($NIVEAU)"

# 6. Alarme antivol : le téléphone posé est pris en main.
adb emu sensor set acceleration 0:0:9.81 || true
adb shell am start -W -n $P/.MainActivity --ez essai_alarme true --es vue alarme
attendre 40 journal.json "Alarme antivol armée" "alarme antivol armée"
sleep 6
lire journal.json | grep -q "Alarme antivol déclenchée" && rate "ÉCHEC : alarme déclenchée sans mouvement"
capture 6-alarme
adb emu sensor set acceleration 6:4:6
attendre 30 journal.json "Alarme antivol déclenchée" "sirène après un mouvement"
adb shell dumpsys audio | grep -A3 "AudioPlaybackConfiguration" | grep -q "USAGE_ALARM.*state:started\|state:started.*USAGE_ALARM" && note "OK : la sirène sonne" || note "Son de la sirène non relevé"
adb shell am force-stop $P

# 7. Simulation de l'alarme, avec la photo par la caméra avant.
adb emu sensor set acceleration 0:0:9.81 || true
sleep 1
adb shell am start -W -n $P/.MainActivity --ez essai_simulation true --es vue alarme
attendre 30 journal.json "Simulation de l'alarme antivol" "simulation démarrée"
sleep 3
adb emu sensor set acceleration 6:4:6
attendre 30 journal.json "Simulation réussie" "simulation : pas de sirène, avis affiché"
if adb shell dumpsys media.camera 2>/dev/null | grep -qi "Facing: *Front"; then
  if [ "$API" -gt 26 ]; then attendre 30 journal.json "photos prises pendant\|Une photo prise" "photo prise par la caméra avant"
  # La caméra virtuelle d'Android 8.0 plante d'elle-même.
  else sleep 9; note "Photo sur Android 8.0 : $(lire journal.json | grep -o '[A-Z0-9][a-z]* photos\? prises\?' | tail -1)"; fi
else note "Pas de caméra avant sur cet émulateur : photo non essayée"; fi
lire comportements.json | grep -q "Nguba utilise" && rate "ÉCHEC : Nguba signale sa propre photo"

# 8. Module SMS : message suspect signalé, message ordinaire ignoré, ordres secrets.
if [ -n "${4:-}" ]; then
  # Le bouton de Nguba ouvre bien l'installateur d'Android, avec le module joint.
  adb shell appops set $P REQUEST_INSTALL_PACKAGES allow
  # Android arrête Nguba quand ce droit change : on attend qu'il l'ait relancé.
  sleep 5
  installateur() {
    adb shell am start -W -n $P/.MainActivity --ez essai_module true
    for _ in $(seq 20); do adb shell dumpsys activity activities | grep -qiE "ResumedActivity.*packageinstaller" && return; sleep 1; done
    return 1
  }
  if ! installateur; then
    # Vu une fois sur Android 11 : la WebView de l'image s'arrête au démarrage. La cause est gardée dans le journal.
    note "Installateur absent au premier essai : $(adb logcat -d -v brief | grep -E 'System.err|F/chromium|AndroidRuntime' | tail -40 | cut -c1-220 | tr '\n' '|' || true)"
    installateur || rate "ÉCHEC : l'installateur du module ne s'ouvre pas"
  fi
  note "OK : Nguba propose d'installer le module"
  capture 6b-installer-module
  adb shell run-as $P sha256sum cache/nguba-sms.apk | cut -c1-64 | tr -d '\r\n' > /tmp/joint
  [ "$(cat /tmp/joint)" = "$(sha256sum "$4" | cut -c1-64)" ] || note "Module joint différent du module à part (deux constructions)"
  adb shell input keyevent KEYCODE_BACK
  # Refus d'Android (« paramètre restreint » simulé à partir d'Android 15) : le module doit guider.
  adb install "$4"
  [ "$API" -lt 35 ] || adb shell appops set $P.sms ACCESS_RESTRICTED_SETTINGS deny || true
  adb shell am start -W -n $P.sms/.SmsActivity
  sleep 2
  # Le module suit la langue du téléphone tant que Nguba ne lui a pas transmis la sienne.
  toucher "Allow" || toucher "Autoriser" || rate "ÉCHEC : bouton Autoriser absent du module"
  sleep 3
  note "Réponse d'Android : $(ecran | grep -o 'text="[^"]\+"' | head -5 | tr '\n' ' ' || true)"
  if [ "$API" -ge 35 ]; then adb shell input keyevent KEYCODE_BACK
  else toucher "Deny" || toucher "Don.t allow" || adb shell input keyevent KEYCODE_BACK; fi
  sleep 2
  if ecran | grep -qE "à débloquer|needs unlocking"; then note "OK : le module explique comment débloquer les SMS"
  elif [ "$API" -ge 35 ]; then rate "ÉCHEC : pas de guide après le refus d'Android"
  else note "Guide non relevé après un refus simple"; fi
  adb shell appops set $P.sms ACCESS_RESTRICTED_SETTINGS allow || true
  # Installé ici par adb pour accorder les droits sans toucher l'écran.
  adb install -r -g "$4"
  # Sur un émulateur, Android 10 et plus demande un accord séparé pour la position en arrière-plan.
  [ "$API" -lt 29 ] || adb shell pm grant $P.sms android.permission.ACCESS_BACKGROUND_LOCATION || true
  adb shell am start -W -n $P.sms/.SmsActivity
  capture 7-module-sms
  adb shell am start -W -n $P/.MainActivity --es essai_secret Baobab2047 --es essai_refus 5550199
  adb emu geo fix 9.70432 4.05123 || true
  sleep 3
  adb shell input keyevent KEYCODE_HOME
  adb emu sms send 5550101 "Bonsoir, je suis bien rentre, a demain"
  adb emu sms send 5550102 "Votre compte Orange Money est suspendu. Confirmez votre code secret sur http://orange-money-verif.xyz"
  attendre 40 journal.json "SMS suspect de.*5550102" "SMS d'arnaque signalé à son arrivée"
  lire journal.json | grep -q "SMS suspect de.*5550101" && rate "ÉCHEC : SMS ordinaire signalé"
  capture 8-alerte-sms
  adb emu sms send 5550103 "Mauvais2047 alarme"
  sleep 4
  lire journal.json | grep -q "Sirène déclenchée par SMS" && rate "ÉCHEC : sirène avec un mauvais mot secret"
  adb emu sms send 5550103 "baobab2047 alarme"
  attendre 30 journal.json "Sirène déclenchée par SMS" "sirène commandée par SMS"
  sleep 2
  adb shell dumpsys audio | grep -A3 "AudioPlaybackConfiguration" | grep -q "USAGE_ALARM.*state:started\|state:started.*USAGE_ALARM" && note "OK : la sirène à distance sonne" || note "Son de la sirène à distance non relevé"
  adb emu sms send 5550103 "baobab2047 stop"
  attendre 30 journal.json "Sirène à distance arrêtée" "sirène arrêtée par SMS"
  adb emu geo fix 9.70432 4.05123 || true
  adb emu sms send 5550103 "baobab2047 position"
  attendre 80 journal.json "Position envoyée par SMS" "réponse à une demande de position"
  note "Réponse : $(lire journal.json | grep -o 'Au [^"]*Batterie[^"]*' | tail -1)"
  adb shell dumpsys package $P.sms | grep -q "android.permission.INTERNET" && rate "ÉCHEC : le module SMS a accès à Internet"
  note "OK : le module SMS n'a pas accès à Internet"
fi

# 9. Appels : le numéro de la liste noire est refusé, un autre passe.
if [ "$API" -ge 29 ]; then
  adb shell cmd role add-role-holder android.app.role.CALL_SCREENING $P 2>&1 || true
  adb emu gsm call 5550199
  attendre 30 journal.json "Appel refusé" "appel de la liste noire refusé"
  adb emu gsm cancel 5550199 || true
  adb emu gsm call 5550104
  sleep 5
  SONNE=$(adb shell dumpsys telephony.registry | grep -m1 -o "mCallState=[0-9]")
  [ "$SONNE" = "mCallState=1" ] || rate "ÉCHEC : un appel ordinaire ne sonne pas ($SONNE)"
  note "OK : un autre numéro sonne normalement"
  adb emu gsm cancel 5550104 || true
fi
adb shell am force-stop $P

lire fichiers.json | grep -q nguba.apk && { lire fichiers.json | cut -c1-900; rate "ÉCHEC : Nguba se prend pour un virus"; }
note "OK : l'installateur de Nguba n'est pas signalé"

# 10. Analyses et applications.
# Analyse de nuit : les fichiers déjà vus et inchangés ne sont pas relus.
# Elle est demandée pendant une analyse rapide, et doit partir juste après elle.
AVANT=$(lire journal.json | grep -o "Analyse complète terminée" | wc -l)
adb shell am start -W -n $P/.MainActivity --ez essai_nuit true
for i in $(seq 120); do [ "$(lire journal.json | grep -o "Analyse complète terminée" | wc -l)" -gt "$AVANT" ] && break; sleep 1; [ "$i" -lt 120 ] || rate "ÉCHEC : analyse de nuit"; done
sleep 1
DERNIERE=$(adb shell run-as $P cat shared_prefs/reglages.xml | grep -o 'derniereAnalyse">[^<]*' | sed 's/&quot;/"/g')
note "Analyse de nuit : $DERNIERE"
echo "$DERNIERE" | grep -q '"complete":true.*"inchanges":[1-9]' || rate "ÉCHEC : aucun fichier inchangé sauté"
note "OK : fichiers inchangés sautés"
adb shell dumpsys jobscheduler $P 2>/dev/null | grep -q "TacheNuit" || rate "ÉCHEC : analyse de nuit non planifiée"
# APK reçue : avis avant l'installation, dans Téléchargements puis dans un dossier apparu ensuite.
adb push "$2" /sdcard/Download/recue.apk >/dev/null
attendre 90 journal.json "recue.apk\|APK vérifiée : WhatsApp" "APK reçue vérifiée avant l'installation"
adb shell dumpsys notification --noredact 2>/dev/null | grep -m1 -E "Avant d.installer|APK vérifiée|N.installez pas" | cut -c1-200 | while read -r t; do note "Notification : $t"; done || true
adb shell mkdir -p /sdcard/Xender/app
adb push /tmp/eicar.com /sdcard/Xender/app/partage.com >/dev/null
attendre 120 journal.json "partage.com" "fichier reçu par Xender vérifié"
adb shell am start -W -n $P/.MainActivity --es vue apk --es param /sdcard/Download/recue.apk
for i in $(seq 40); do [ "$(adb shell run-as $P sha256sum cache/apk-verifiee.apk 2>/dev/null | cut -c1-64)" = "$(sha256sum "$2" | cut -c1-64)" ] && break; sleep 1; [ "$i" -lt 40 ] || rate "ÉCHEC : rapport avant installation"; done
note "OK : rapport avant installation"
capture 10-avant-installation
adb shell am start -W -n $P/.MainActivity --es vue historique
attendre 20 historique.json '"package":"com.exemple.leurre","genre":"installee"' "historique des applications"
capture 11-historique
adb shell am start -W -n $P/.MainActivity --ez essai_rapport true
attendre 40 rapport.txt "rapport écrit" "rapport PDF"
adb exec-out run-as $P cat files/rapport.pdf > "$CAP/rapport.pdf"
[ "$(head -c 5 "$CAP/rapport.pdf")" = "%PDF-" ] || rate "ÉCHEC : rapport PDF illisible"
[ "$API" -lt 35 ] || [ "$(stat -c %s "$CAP/rapport.pdf")" -gt 300000 ] || { echo "DEBUT-PDF"; base64 -w 1000 "$CAP/rapport.pdf"; echo "FIN-PDF"; }
adb shell am start -W -n $P/.MainActivity --es vue telephone
attendre 20 notes.json '"score"' "note du jour gardée"
# Clé USB imitée par un disque virtuel, quand l'émulateur le permet.
if [ "$API" -ge 30 ]; then
  adb shell sm set-virtual-disk true || true
  sleep 5
  DISQUE=$(adb shell sm list-disks | tr -d '\r' | head -1)
  [ -z "$DISQUE" ] || adb shell sm partition "$DISQUE" public || true
  for _ in $(seq 40); do lire journal.json | grep -q "Clé USB ou carte" && break; sleep 1; done
  lire journal.json | grep -q 'Clé USB ou carte[^}]*[1-9][0-9]* fichier(s) à vérifier' && rate "ÉCHEC : le stockage interne est pris pour une clé USB"
  note "Clé USB imitée : $(lire journal.json | grep -o 'Clé USB ou carte[^}]*' | tail -1) ; volumes : $(adb shell sm list-volumes all | tr '\r\n' '  ' | cut -c1-200)"
fi

# 11. Mots de passe : coffres séparés, archive reprise comme sur un téléphone neuf, remplissage automatique.
adb shell am start -W -n $P/.MainActivity --ez essai_mots true
for _ in $(seq 60); do [ -n "$(lire mots.txt)" ] && break; sleep 1; done
note "Mots de passe et coffres : $(lire mots.txt | tr '\n' ' ')"
lire mots.txt | grep -q "^separes=true archive=5/5 gardes=2 versions=2 rendus=1 signature=64" || rate "ÉCHEC : coffres, mots de passe ou archive"
note "OK : archive chiffrée reprise"
devant() { for _ in $(seq "$2"); do adb shell dumpsys activity activities | grep -qE "ResumedActivity.*$1" && return; sleep 1; done; return 1; }
# milieu MOTIF : milieu et bas du premier élément dont la description répond au motif.
milieu() { ecran | grep -E "$1" | head -1 | sed -n 's/.*bounds="\[\([0-9]*\),\([0-9]*\)\]\[\([0-9]*\),\([0-9]*\)\]".*/\1 \2 \3 \4/p' | awk '{print int(($1+$3)/2), int(($2+$4)/2), $4, $1}'; }
DENSITE=$(adb shell wm density | tr -d '\r' | grep -o '[0-9]*$' | tail -1)
adb shell settings put secure autofill_service $P/$P.Remplissage
# proposition X Y BAS GAUCHE : touche le champ, puis la ligne « Remplir avec Nguba » qu'Android affiche dessous.
proposition() {
  adb shell input tap "$1" "$2"; sleep 4
  adb exec-out screencap -p > "$CAP/$5.png"
  # Android 8 propose dès l'ouverture, sous le premier champ : le premier appui a alors déjà choisi Nguba.
  ! devant MotsActivity 1 || return 0
  adb shell input tap $(($4 + 100 * DENSITE / 160)) $(($3 + 28 * DENSITE / 160))
  devant MotsActivity 10
}
ouvrir_mots() {
  sleep 2
  toucher "Mot de passe principal" || true
  sleep 2
  adb shell input text "essai%sde%smots%s42"; sleep 2
  [ -z "$(ecran | grep 'text="Mot de passe principal"')" ] || { echo "Rien n'a été écrit ; écran visé :"; adb shell dumpsys window | grep -E "mCurrentFocus|mInputMethodTarget"; }
  toucher "Ouvrir" || { adb shell input keyevent KEYCODE_BACK; sleep 1; toucher "Ouvrir"; } || true
  sleep 5
}
adb shell am start -W -n com.exemple.leurre/.Connexion; sleep 3
CHAMP=$(milieu 'content-desc="champ-mot"')
note "Champ du mot de passe : $CHAMP (densité $DENSITE)"
# shellcheck disable=SC2086
if ! proposition $CHAMP 7a-proposition; then
  adb shell dumpsys autofill | head -60 | cut -c1-200
  rate "ÉCHEC : Nguba n'est pas proposé pour remplir"
fi
note "OK : Nguba proposé dans l'écran de connexion"
ouvrir_mots
if ! toucher "Banque&#10;eric"; then
  ecran | grep -o 'text="[^"]\+"'
  rate "ÉCHEC : compte lié à l'application absent"
fi
devant "leurre/.Connexion" 10 || true
sleep 2
toucher "Entrer" || true
for _ in $(seq 10); do adb logcat -d -s leurre | grep -q "connexion " && break; sleep 1; done
adb logcat -d -s leurre | grep -q "connexion eric/Essai-Rempli-9" || rate "ÉCHEC : remplissage ($(adb logcat -d -s leurre | grep connexion))"
note "OK : identifiant et mot de passe remplis"
# Un compte tapé à la main : Android propose de l'enregistrer. Sa fenêtre n'est pas toujours lisible par l'essai.
adb shell am start -W -n com.exemple.leurre/.Connexion; sleep 3
NOM=$(milieu 'content-desc="champ-nom"'); MOT=$(milieu 'content-desc="champ-mot"')
adb shell input tap ${NOM% * *}; sleep 1; adb shell input text nouveau
adb shell input tap ${MOT% * *}; sleep 1; adb shell input text Tape-A-La-Main-7
sleep 1; toucher "Entrer" || true
sleep 4; adb exec-out screencap -p > "$CAP/7b-enregistrer.png"
# La fenêtre d'Android est hors de portée de l'essai : son image est écrite dans le journal.
if [ "$(stat -c %s "$CAP/7b-enregistrer.png")" -lt 300000 ]; then echo "DEBUT-7B"; base64 -w 1000 "$CAP/7b-enregistrer.png"; echo "FIN-7B"; fi
adb shell dumpsys autofill | grep -iE "save|session" | head -20 | cut -c1-200
# « Enregistrer » est en bas à droite, plus ou moins haut selon la barre de navigation.
read -r LARGE HAUTE < <(adb shell wm size | tr -d '\r' | tail -1 | grep -o '[0-9]*x[0-9]*' | tr x ' ')
for D in 40 64 88; do
  adb shell input tap $((LARGE - 60 * DENSITE / 160)) $((HAUTE - D * DENSITE / 160))
  ! devant MotsActivity 3 || break
done
if devant MotsActivity 2; then
  [ -z "$(ecran | grep 'Mot de passe principal')" ] || ouvrir_mots
  toucher "Enregistrer un nouveau compte" || true
  sleep 3
  adb shell am start -W -n $P/.MainActivity --ez essai_mots_liste true; sleep 3
  note "Comptes après l'enregistrement : $(lire mots-liste.txt | cut -c1-300)"
else note "Enregistrement d'un compte non essayé : bouton d'Android non trouvé par l'essai"; fi
# Même chose dans une page Web affichée par une application : elle est reconnue à sa signature, pas à l'adresse qu'elle annonce.
adb shell am start -W -n com.exemple.leurre/.Connexion --ez web true; sleep 5
D=$((DENSITE)); L=$(adb shell wm size | tr -d '\r' | grep -o '[0-9]*x' | tail -1 | tr -d x)
HAUT=$(milieu 'class="android.webkit.WebView"' | awk '{print 2*$2-$3}')
if proposition $((L / 2)) $((${HAUT:-0} + 190 * D / 160)) $((${HAUT:-0} + 220 * D / 160)) 0 7c-page; then
  [ -z "$(ecran | grep 'Mot de passe principal')" ] || ouvrir_mots
  toucher "Banque&#10;eric" || true
  sleep 4
  note "Page Web remplie : $(adb logcat -d -s leurre | grep 'page ' | tail -1 | grep -o 'page .*')"
else note "Page Web : proposition non ouverte par l'essai"; fi
adb shell settings delete secure autofill_service || true

# 12. Réseau et urgence : une fausse banque essaie de joindre des serveurs.
if [ -n "${5:-}" ]; then
  adb install "$5"
  TOUR=0
  # joindre NOMS : résultat de chaque nom, dans $JOINTS.
  joindre() {
    TOUR=$((TOUR + 1)); sleep 4
    adb shell am force-stop com.exemple.banque
    adb shell am start -W -n com.exemple.banque/.Accueil --es noms "$1" --es tour "$TOUR" >/dev/null
    for _ in $(seq 60); do adb logcat -d -s BanqueEssai | grep -q "fini $TOUR" && break; sleep 1; done
    JOINTS=$(adb logcat -d -s BanqueEssai | tr -d '\r' | sed -n "/fini $((TOUR - 1))\$/,/fini $TOUR\$/p" | grep -o '[a-z0-9.]*=[a-zé0-9.:]*' | tr '\n' ' ')
    note "Tour $TOUR : $JOINTS"
  }
  nguba --ez essai_reseau true
  adb shell log -t BanqueEssai -p i "fini 0"
  joindre example.com,ad.doubleclick.net,8.8.8.8
  [[ "$JOINTS" != *com=refusé* && "$JOINTS" != *net=refusé* ]] || rate "ÉCHEC : connexion ordinaire refusée"
  DIRECT=$([[ "$JOINTS" == *8.8.8.8=joint* ]] && echo oui || echo non)

  nguba --ez essai_maximale true
  attendre 20 journal.json "Sécurité maximale activée" "sécurité maximale demandée"
  joindre example.com,googleads.g.doubleclick.net,app-measurement.com
  [[ "$JOINTS" != *example.com=refusé* && "$JOINTS" == *doubleclick.net=refusé* && "$JOINTS" == *measurement.com=refusé* ]] || rate "ÉCHEC : publicités non bloquées"
  note "OK : publicités et traqueurs bloqués, le reste passe"
  nguba --ez essai_maximale_fin true; sleep 3
  adb shell run-as $P cat shared_prefs/reglages.xml | grep -q 'name="pubs" value="false"' || rate "ÉCHEC : les réglages d'avant ne sont pas revenus"

  nguba --es essai_acces com.exemple.banque=coupe
  joindre example.org
  if [ "$API" -ge 29 ]; then
    [[ "$JOINTS" == *example.org=refusé* ]] || rate "ÉCHEC : l'application coupée joint Internet"
    note "OK : Internet coupé pour une seule application"
  fi
  nguba --es essai_acces com.exemple.banque=libre
  joindre cp.spystealth.com,example.org
  [[ "$JOINTS" != *example.org=refusé* ]] || rate "ÉCHEC : l'application hors protection ne joint plus Internet"
  # Hors du tunnel, plus rien n'est relevé pour elle.
  nguba --es essai_acces com.exemple.banque=protege

  nguba --ez essai_urgence true
  attendre 20 journal.json "Urgence : Internet coupé" "bouton « Urgence »"
  joindre example.net,8.8.8.8
  [[ "$JOINTS" == *example.net=refusé* && "$JOINTS" == *8.8.8.8=refusé* ]] || rate "ÉCHEC : une application joint encore Internet pendant l'urgence"
  adb shell dumpsys notification --noredact | grep -q "Internet est coupé par Nguba" || rate "ÉCHEC : rappel de la coupure absent"
  nguba --es vue urgence; capture 8-urgence
  nguba --ez essai_urgence_fin true
  joindre example.net,8.8.8.8
  [[ "$JOINTS" != *example.net=refusé* ]] || rate "ÉCHEC : Internet n'est pas revenu"
  [ "$DIRECT" = non ] || [[ "$JOINTS" == *8.8.8.8=joint* ]] || rate "ÉCHEC : Internet n'est pas revenu"
  note "OK : Internet coupé puis rétabli par « Urgence » (adresse directe vérifiée : $DIRECT)"

  # La banque s'ouvre alors qu'une application douteuse peut s'afficher par-dessus.
  adb shell appops set com.exemple.leurre SYSTEM_ALERT_WINDOW allow
  nguba; sleep 6
  adb shell am force-stop com.exemple.banque; adb shell am start -W -n com.exemple.banque/.Accueil >/dev/null
  echo "Droits relevés : $(lire droits.json)"
  attendre 40 comportements.json "Attention avant d'utiliser Banque d'essai" "alerte à l'ouverture de la banque"

  if [ -n "${4:-}" ]; then
    adb shell pm grant $P.sms android.permission.SEND_SMS
    nguba --es essai_sos +15555215556
    attendre 90 journal.json "SOS envoyé à Essai" "SOS parti par SMS"
  fi
  nguba --es vue chiffres; capture 9-chiffres
  nguba --ez essai_controle true
  attendre 30 controle.txt "Version d'essai de Nguba" "contrôle de l'APK"
  lire controle.txt | grep -q '"publicite":' || rate "ÉCHEC : blocages absents des chiffres du jour"
fi

# 13. Widget, raccourcis, diagnostic, rapport sans données personnelles, anglais, grandes lettres et tablette.
adb shell dumpsys appwidget | grep -q "$P/.*Widget" || rate "ÉCHEC : widget absent"
adb shell dumpsys shortcut | grep -q "ShortcutInfo {id=urgence" || note "Raccourcis non listés par cette version d'Android"
nguba --ez essai_widget true
attendre 30 widget.txt "à vérifier.*Analyser.*Message.*Urgence" "widget dessiné"
nguba --ez essai_diagnostic true
attendre 60 diagnostic.txt "^fin" "diagnostic"
lire diagnostic.txt > /tmp/diagnostic.txt
grep -q "faux virus d'essai est bien reconnu" /tmp/diagnostic.txt || rate "ÉCHEC : essai de reconnaissance"
grep -q "\[masqué\] : application suspecte" /tmp/diagnostic.txt || rate "ÉCHEC : journal absent du rapport"
# Noms de l'application factice, du fichier, du site, du contact et du numéro.
! sed -n '/Rapport de Nguba/,$p' /tmp/diagnostic.txt | grep -niE "whatsapp|essai\.com|spystealth|5555|à Essai|leurre|banque d" || rate "ÉCHEC : donnée personnelle dans le rapport"
sed -n '/Rapport de Nguba/,$p' /tmp/diagnostic.txt
note "OK : rapport sans nom, ni numéro, ni site"
adb shell run-as $P rm files/diagnostic.txt files/widget.txt
nguba --es essai_langue en --ez essai_diagnostic true --ez essai_widget true
attendre 60 diagnostic.txt "The scan engine works" "rapport en anglais"
attendre 30 widget.txt "to check.*Scan.*Emergency" "widget en anglais"
RESTE=$(sed -n '/Nguba report/,$p' <(lire diagnostic.txt) | grep -E " (est|sont|vos|les|des|par|pour) " || true)
[ -z "$RESTE" ] || rate "ÉCHEC : français dans le rapport en anglais : $RESTE"
nguba --es vue accueil; capture 10-anglais
adb shell settings put system font_scale 1.3; nguba --es vue reglages; capture 11-grandes-lettres
adb shell settings put system font_scale 1.0
TAILLE=$(adb shell wm size | sed -n 's/Physical size: //p' | tr -d '\r'); DENSITE=$(adb shell wm density | sed -n 's/Physical density: //p' | tr -d '\r')
adb shell wm size 1280x800; adb shell wm density 160; nguba --es vue accueil; capture 12-tablette
adb shell wm size reset; adb shell wm density reset
note "OK : grandes lettres et tablette ($TAILLE, $DENSITE)"
nguba --es essai_langue fr

# Aucune application du système ne doit être signalée.
lire applications.json > /tmp/applications.json
python3 -I - <<'PY' || rate "ÉCHEC : fausses alertes"
import json, sys
a = [v['rapport'] for v in json.load(open('/tmp/applications.json')).values()]
f = [r for r in a if r['level'] != 'sain' and r['package'] not in ('com.exemple.leurre', 'com.exemple.banque')]
for r in f:
    print('::error::fausse alerte', r['package'], r['score'], r['level'], json.dumps(r['threats'] + r['reasons'], ensure_ascii=False))
print(f'::notice::{len(a)} applications analysées, {len(f)} fausse alerte')
sys.exit(bool(f))
PY
# Seuls nos plantages comptent : l'écran système de l'émulateur Android 8 plante parfois de lui-même.
adb logcat -d | grep -A12 "FATAL EXCEPTION" > /tmp/plantages || true
if grep -qE "Process: com\.(umutumlab|exemple)" /tmp/plantages; then cat /tmp/plantages; rate "ÉCHEC : plantage relevé"; fi
[ ! -s /tmp/plantages ] || note "Plantage d'Android, pas de Nguba : $(grep -o 'Process: [a-z.]*' /tmp/plantages | sort -u | tr '\n' ' ')"
note "OK : essai terminé"
