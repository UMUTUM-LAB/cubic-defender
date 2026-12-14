# Fichiers PE abîmés exprès (à partir des programmes sains) pour comparer
# l'extracteur Rust à LIEF 0.10.1 sur les cas limites.
import random, struct, os, sys
random.seed(int(sys.argv[2]) if len(sys.argv) > 2 else 1)
files = open("/data/benign/pe_list.txt").read().splitlines()
small = [f for f in files if os.path.getsize("/data/benign/files/" + f) < 3_000_000]
out = sys.argv[1]; n = int(sys.argv[3]) if len(sys.argv) > 3 else 1500
names = []
def u32(b, o): return struct.unpack_from("<I", b, o)[0] if o + 4 <= len(b) else 0
for k in range(n):
    src = random.choice(small)
    b = bytearray(open("/data/benign/files/" + src, "rb").read())
    lf = u32(b, 0x3c); oh = lf + 24
    pe64 = len(b) > oh + 2 and b[oh:oh+2] == b"\x0b\x02"
    dd = oh + (112 if pe64 else 96)
    nsec = struct.unpack_from("<H", b, lf + 6)[0] if lf + 8 <= len(b) else 0
    soh = struct.unpack_from("<H", b, lf + 20)[0] if lf + 22 <= len(b) else 0
    st = lf + 24 + soh
    for _ in range(random.randint(1, 4)):
        kind = random.randrange(12)
        try:
            if kind == 0:  # octets au hasard dans les en-têtes
                for _ in range(random.randint(1, 20)):
                    i = random.randrange(min(len(b), 1024)); b[i] = random.randrange(256)
            elif kind == 1:  # répertoire : rva/taille au hasard ou proches
                i = random.randrange(15); o = dd + 8 * i
                v = random.choice([0, random.randrange(1 << 32), u32(b, o) + random.randint(-64, 64), len(b) - random.randint(0, 64)])
                struct.pack_into("<I", b, o + random.choice([0, 4]), v & 0xffffffff)
            elif kind == 2:  # coupe le fichier
                b = b[:random.randint(64, len(b))]
            elif kind == 3:  # champ de section
                if nsec:
                    s = st + 40 * random.randrange(nsec) + random.choice([8, 12, 16, 20, 36, 0])
                    struct.pack_into("<I", b, s, random.choice([0, random.randrange(1 << 32), u32(b, s) + random.randint(-0x2000, 0x2000)]) & 0xffffffff)
            elif kind == 4:  # table des symboles
                struct.pack_into("<I", b, lf + 12, random.randrange(len(b)))
                struct.pack_into("<I", b, lf + 16, random.choice([1, 10, 1000, random.randrange(1 << 20)]))
            elif kind == 5:  # octets au hasard dans la table d'importation
                rva = u32(b, dd + 8)
                for _ in range(random.randint(1, 30)):
                    i = random.randrange(len(b)); b[i] = random.randrange(256)
            elif kind == 6:  # nombre de sections
                struct.pack_into("<H", b, lf + 6, random.choice([0, 1, nsec + 1, 96, 65535]))
            elif kind == 7:  # alignements
                struct.pack_into("<I", b, oh + random.choice([32, 36]), random.choice([0, 1, 0x200, 0x1000, 0x10000, random.randrange(1 << 32)]))
            elif kind == 8:  # zéros au hasard (chaînes non terminées impossibles, termine des tables)
                i = random.randrange(len(b)); b[i:i + 64] = bytes(min(64, len(b) - i))
            elif kind == 9:  # suppression des zéros d'une zone (chaînes sans fin)
                i = random.randrange(len(b)); seg = b[i:i + 512]; b[i:i + 512] = bytes((c or 0x41) for c in seg)
                if random.random() < 0.5: b = b[:i + 512]
            elif kind == 10:  # en-tête optionnel : magic, taille
                struct.pack_into("<H", b, lf + 20, random.choice([0, 0xe0, 0xf0, soh + 8, 0xffff]))
            elif kind == 11:  # point d'entrée
                struct.pack_into("<I", b, oh + 16, random.randrange(1 << 32))
        except struct.error:
            pass
    p = f"{out}/m{k:05d}"
    open(p, "wb").write(b); names.append(p)
open(out + "/list.txt", "w").write("\n".join(names) + "\n")
