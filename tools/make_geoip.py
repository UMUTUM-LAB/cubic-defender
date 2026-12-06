#!/usr/bin/env python3
"""Compacte la base « IP to Country Lite » de DB-IP (CC BY 4.0) pour CUBIC DEFENDER.

Source : https://github.com/sapics/ip-location-db (dossier dbip-country), fichiers
dbip-country-ipv4.csv et dbip-country-ipv6.csv (début,fin,pays).
Attribution obligatoire : « IP Geolocation by DB-IP » (https://db-ip.com).

Usage : make_geoip.py <ipv4.csv> <ipv6.csv> <AAAA-MM> <sortie.bin.z>

Format (avant compression zlib) :
  b"CDGEO1\\n" + édition (ligne ASCII) + nombre de pays (u16 LE) + codes (2 octets chacun)
  puis pour IPv4 puis IPv6 : nombre de plages (u32 LE), et pour chaque plage
  l'écart avec le début précédent (LEB128) + l'index du pays (u8, 0 = inconnu « -- »).
  Les plages sont contiguës : une plage court jusqu'au début de la suivante.
"""
import ipaddress, struct, sys, zlib

def leb(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)

def ranges(fn):
    out, prev_end = [], None
    for line in open(fn, encoding="ascii"):
        line = line.strip()
        if not line:
            continue
        a, b, c = line.split(",")
        s, e = int(ipaddress.ip_address(a)), int(ipaddress.ip_address(b))
        if prev_end is not None and s <= prev_end:
            continue  # chevauchement : on garde la première plage
        if out and out[-1][1] == c and prev_end + 1 == s:
            prev_end = e
            continue
        if prev_end is None and s > 0 or prev_end is not None and s > prev_end + 1:
            out.append(((prev_end + 1) if prev_end is not None else 0, "--"))
        out.append((s, c))
        prev_end = e
    out.append((prev_end + 1, "--"))
    return out

def main():
    v4, v6, edition, dst = sys.argv[1:5]
    r4, r6 = ranges(v4), ranges(v6)
    countries = ["--"] + sorted({c for _, c in r4 + r6} - {"--"})
    idx = {c: i for i, c in enumerate(countries)}
    assert len(countries) < 256
    buf = bytearray(b"CDGEO1\n" + edition.encode() + b"\n")
    buf += struct.pack("<H", len(countries)) + "".join(countries).encode()
    for rs, bits in ((r4, 32), (r6, 128)):
        rs = [(s, c) for s, c in rs if s < 2 ** bits]
        buf += struct.pack("<I", len(rs))
        prev = 0
        for s, c in rs:
            buf += leb(s - prev) + bytes([idx[c]])
            prev = s
    data = zlib.compress(bytes(buf), 9)
    open(dst, "wb").write(data)
    print(f"{len(r4)} plages IPv4, {len(r6)} plages IPv6, {len(countries)} pays, {len(data)} octets")

main()
