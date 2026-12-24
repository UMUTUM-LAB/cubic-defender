#!/usr/bin/env bash
# Renouvelle la liste des sites d'arnaque et la signe. Ne publie rien.
# Usage : RULES_SIGNING_KEY=... renouveler_sites.sh DEPOT_DES_MISES_A_JOUR
# Refuse une liste dont la taille change trop : source abîmée ou détournée.
set -euo pipefail
ICI=$(cd "$(dirname "$0")/../.." && pwd)
DEPOT=$(cd "$1" && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
curl -fsSL --retry 3 https://codeload.github.com/Phishing-Database/Phishing.Database/tar.gz/refs/heads/master -o "$T/liste.tgz" &
curl -fsSL --retry 3 https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip -o "$T/top.zip" &
wait %1; wait %2
mkdir "$T/liste"
tar -xzf "$T/liste.tgz" -C "$T/liste" --no-same-owner --strip-components=1 --wildcards '*/phishing-domains-ACTIVE*'
unzip -p "$T/top.zip" top-1m.csv > "$T/top.csv"
[ "$(wc -l < "$T/top.csv")" -gt 500000 ] || { echo "Liste des sites les plus demandés incomplète"; exit 1; }
mapfile -t LISTES < <(find "$T/liste" -type f -name 'phishing-domains-ACTIVE*.txt' | sort)
[ ${#LISTES[@]} -gt 0 ] || { echo "Aucune liste dans l'archive : son contenu a changé"; exit 1; }
AVANT=$DEPOT/sites-arnaque.bin
VERSION=$(python3 -I - "$AVANT" <<'PY'
import datetime, struct, sys
v = struct.unpack("<Q", open(sys.argv[1], "rb").read(16)[8:])[0]
print(max(v + 1, int(datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d")) * 100 + 1))
PY
)
python3 -I "$ICI/tools/mobile/build_sites.py" "$VERSION" "$T/top.csv" "$T/sites-arnaque.bin" "${LISTES[@]}"
python3 -I - "$AVANT" "$T/sites-arnaque.bin" <<'PY'
import sys
def lire(f):
    b = open(f, "rb").read()[16:]
    return {b[i:i + 5] for i in range(0, len(b), 5)}
a, n = map(lire, sys.argv[1:])
print(f"{len(a)} sites avant, {len(n)} maintenant : {len(n - a)} nouveaux, {len(a - n)} retirés")
if not 0.7 <= len(n) / len(a) <= 1.4 or len(a & n) < len(a) / 2:
    sys.exit("La liste change trop : à regarder avant de publier")
PY
cargo build -q --manifest-path "$ICI/Cargo.toml" -p nguba-update --bin nguba-rules-tool
"${CARGO_TARGET_DIR:-$ICI/target}/debug/nguba-rules-tool" sign "$T/sites-arnaque.bin"
cp "$T/sites-arnaque.bin" "$T/sites-arnaque.bin.sig" "$DEPOT/"
echo "Version $VERSION signée et copiée dans $DEPOT"
