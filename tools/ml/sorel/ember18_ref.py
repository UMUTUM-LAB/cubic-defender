# Référence EMBER v2 (format 2018/SOREL) avec LIEF 0.9, réécrite à la main (pas le code d'ember).
# Usage : python3.8 -I ember18_ref.py raw <fichiers...>   -> JSONL des caractéristiques brutes
#         python3.8 -I ember18_ref.py vec <raw.jsonl> <out.f32> -> vecteurs 2381 float32
import sys, json, re
import os; sys.path.insert(0, os.environ.get("LIEFPY", "/opt/lief010/lib/python3.8/site-packages"))
import numpy as np

def murmur3_32(data, seed=0):
    c1, c2 = 0xcc9e2d51, 0x1b873593
    h = seed
    n = len(data) & ~3
    for i in range(0, n, 4):
        k = int.from_bytes(data[i:i+4], "little")
        k = (k * c1) & 0xffffffff; k = ((k << 15) | (k >> 17)) & 0xffffffff; k = (k * c2) & 0xffffffff
        h ^= k; h = ((h << 13) | (h >> 19)) & 0xffffffff; h = (h * 5 + 0xe6546b64) & 0xffffffff
    k = 0; t = data[n:]
    if len(t) >= 3: k ^= t[2] << 16
    if len(t) >= 2: k ^= t[1] << 8
    if len(t) >= 1:
        k ^= t[0]; k = (k * c1) & 0xffffffff; k = ((k << 15) | (k >> 17)) & 0xffffffff; k = (k * c2) & 0xffffffff; h ^= k
    h ^= len(data)
    h ^= h >> 16; h = (h * 0x85ebca6b) & 0xffffffff; h ^= h >> 13; h = (h * 0xc2b2ae35) & 0xffffffff; h ^= h >> 16
    return h - (1 << 32) if h & 0x80000000 else h

def fh(n, items, pair=False):
    out = np.zeros(n, dtype=np.float64)
    for it in items:
        name, val = (it[0], it[1]) if pair else (it, 1.0)
        h = murmur3_32(name.encode("utf-8") if isinstance(name, str) else name)
        idx = (2147483647 - (n - 1)) % n if h == -2147483648 else abs(h) % n
        out[idx] += val if h >= 0 else -val
    return out

PRINT = re.compile(b"[\x20-\x7f]{5,}")
PATHS = re.compile(b"c:\\\\", re.IGNORECASE)
URLS = re.compile(b"https?://", re.IGNORECASE)
REG = re.compile(b"HKEY_")
MZ = re.compile(b"MZ")

def ent_bin(block, window):
    c = np.bincount(block >> 4, minlength=16)
    p = c.astype(np.float32) / window
    wh = np.where(c)[0]
    H = np.sum(-p[wh] * np.log2(p[wh])) * 2
    b = int(H * 2)
    return (15 if b == 16 else b), c

def raw_features(bytez):
    import lief
    a = np.frombuffer(bytez, dtype=np.uint8)
    hist = np.bincount(a, minlength=256).tolist()
    out = np.zeros((16, 16), dtype=np.int64)
    if a.shape[0] < 2048:
        b, c = ent_bin(a, 2048); out[b, :] += c
    else:
        shape = a.shape[:-1] + (a.shape[-1] - 2048 + 1, 2048)
        blocks = np.lib.stride_tricks.as_strided(a, shape=shape, strides=a.strides + (a.strides[-1],))[::1024, :]
        for blk in blocks:
            b, c = ent_bin(blk, 2048); out[b, :] += c
    allstr = PRINT.findall(bytez)
    if allstr:
        lens = [len(s) for s in allstr]
        av = sum(lens) / len(lens)
        c = np.bincount([x - 0x20 for x in b"".join(allstr)], minlength=96)
        cs = c.sum(); p = c.astype(np.float32) / cs; wh = np.where(c)[0]
        H = float(np.sum(-p[wh] * np.log2(p[wh])))
    else:
        av, c, cs, H = 0, np.zeros((96,), dtype=np.float32), 0, 0
    strings = dict(numstrings=len(allstr), avlength=av, printabledist=[int(x) for x in c.tolist()], printables=int(cs), entropy=H,
                   paths=len(PATHS.findall(bytez)), urls=len(URLS.findall(bytez)), registry=len(REG.findall(bytez)), MZ=len(MZ.findall(bytez)))
    lb = None
    try:
        lb = lief.PE.parse(list(bytez))
    except (lief.bad_format, lief.bad_file, lief.pe_error, lief.parser_error, lief.read_out_of_bound, RuntimeError):
        lb = None
    r = dict(histogram=hist, byteentropy=out.flatten().tolist(), strings=strings)
    if lb is None:
        r["general"] = dict(size=len(bytez), vsize=0, has_debug=0, exports=0, imports=0, has_relocations=0, has_resources=0, has_signature=0, has_tls=0, symbols=0)
        r["header"] = dict(coff=dict(timestamp=0, machine="", characteristics=[]), optional=dict(subsystem="", dll_characteristics=[], magic="",
            major_image_version=0, minor_image_version=0, major_linker_version=0, minor_linker_version=0, major_operating_system_version=0,
            minor_operating_system_version=0, major_subsystem_version=0, minor_subsystem_version=0, sizeof_code=0, sizeof_headers=0, sizeof_heap_commit=0))
        r["section"] = dict(entry="", sections=[]); r["imports"] = {}; r["exports"] = []; r["datadirectories"] = []
        return r
    r["general"] = dict(size=len(bytez), vsize=lb.virtual_size, has_debug=int(lb.has_debug), exports=len(lb.exported_functions),
        imports=len(lb.imported_functions), has_relocations=int(lb.has_relocations), has_resources=int(lb.has_resources),
        has_signature=int(lb.has_signature), has_tls=int(lb.has_tls), symbols=len(lb.symbols))
    h, o = lb.header, lb.optional_header
    s = lambda e: str(e).split(".")[-1]
    r["header"] = dict(coff=dict(timestamp=h.time_date_stamps, machine=s(h.machine), characteristics=[s(c) for c in h.characteristics_list]),
        optional=dict(subsystem=s(o.subsystem), dll_characteristics=[s(c) for c in o.dll_characteristics_lists], magic=s(o.magic),
            major_image_version=o.major_image_version, minor_image_version=o.minor_image_version,
            major_linker_version=o.major_linker_version, minor_linker_version=o.minor_linker_version,
            major_operating_system_version=o.major_operating_system_version, minor_operating_system_version=o.minor_operating_system_version,
            major_subsystem_version=o.major_subsystem_version, minor_subsystem_version=o.minor_subsystem_version,
            sizeof_code=o.sizeof_code, sizeof_headers=o.sizeof_headers, sizeof_heap_commit=o.sizeof_heap_commit))
    try:
        entry = lb.section_from_offset(lb.entrypoint).name
    except lief.not_found:
        entry = ""
        for sec in lb.sections:
            if lief.PE.SECTION_CHARACTERISTICS.MEM_EXECUTE in sec.characteristics_lists:
                entry = sec.name; break
    r["section"] = dict(entry=entry, sections=[dict(name=x.name, size=x.size, entropy=x.entropy, vsize=x.virtual_size,
        props=[s(c) for c in x.characteristics_lists]) for x in lb.sections])
    imps = {}
    for lib in lb.imports:
        imps.setdefault(lib.name, [])
        for e in lib.entries:
            imps[lib.name].append("ordinal" + str(e.ordinal) if e.is_ordinal else e.name[:10000])
    r["imports"] = imps
    r["exports"] = [str(x)[:10000] for x in lb.exported_functions]  # SOREL : LIEF 0.10.1, str(Function)
    r["datadirectories"] = [dict(name=str(d.type).replace("DATA_DIRECTORY.", ""), size=d.size, virtual_address=d.rva) for d in lb.data_directories]
    return r

DD = ["EXPORT_TABLE", "IMPORT_TABLE", "RESOURCE_TABLE", "EXCEPTION_TABLE", "CERTIFICATE_TABLE", "BASE_RELOCATION_TABLE", "DEBUG", "ARCHITECTURE",
      "GLOBAL_PTR", "TLS_TABLE", "LOAD_CONFIG_TABLE", "BOUND_IMPORT", "IAT", "DELAY_IMPORT_DESCRIPTOR", "CLR_RUNTIME_HEADER"]

def vectorize(r):
    v = []
    h = np.array(r["histogram"], dtype=np.float32); v.append(h / h.sum())
    b = np.array(r["byteentropy"], dtype=np.float32); v.append(b / b.sum())
    st = r["strings"]; d = float(st["printables"]) if st["printables"] > 0 else 1.0
    v.append(np.hstack([st["numstrings"], st["avlength"], st["printables"], np.asarray(st["printabledist"]) / d,
                        st["entropy"], st["paths"], st["urls"], st["registry"], st["MZ"]]).astype(np.float32))
    g = r["general"]
    v.append(np.asarray([g["size"], g["vsize"], g["has_debug"], g["exports"], g["imports"], g["has_relocations"], g["has_resources"],
                         g["has_signature"], g["has_tls"], g["symbols"]], dtype=np.float32))
    c, o = r["header"]["coff"], r["header"]["optional"]
    v.append(np.hstack([c["timestamp"], fh(10, [c["machine"]]), fh(10, c["characteristics"]), fh(10, [o["subsystem"]]),
        fh(10, o["dll_characteristics"]), fh(10, [o["magic"]]), o["major_image_version"], o["minor_image_version"],
        o["major_linker_version"], o["minor_linker_version"], o["major_operating_system_version"], o["minor_operating_system_version"],
        o["major_subsystem_version"], o["minor_subsystem_version"], o["sizeof_code"], o["sizeof_headers"], o["sizeof_heap_commit"]]).astype(np.float32))
    secs = r["section"]["sections"]; ent = r["section"]["entry"]
    gen = [len(secs), sum(1 for s in secs if s["size"] == 0), sum(1 for s in secs if s["name"] == ""),
           sum(1 for s in secs if "MEM_READ" in s["props"] and "MEM_EXECUTE" in s["props"]), sum(1 for s in secs if "MEM_WRITE" in s["props"])]
    v.append(np.hstack([gen, fh(50, [(s["name"], s["size"]) for s in secs], True), fh(50, [(s["name"], s["entropy"]) for s in secs], True),
        fh(50, [(s["name"], s["vsize"]) for s in secs], True), fh(50, list(ent)),
        fh(50, [p for s in secs for p in s["props"] if s["name"] == ent])]).astype(np.float32))
    imp = r["imports"]
    libs = list(set(l.lower() for l in imp.keys()))
    v.append(np.hstack([fh(256, libs), fh(1024, [l.lower() + ":" + e for l, es in imp.items() for e in es])]).astype(np.float32))
    v.append(fh(128, r["exports"]).astype(np.float32))
    f = np.zeros(30, dtype=np.float32)
    for i in range(15):
        if i < len(r["datadirectories"]):
            f[2 * i] = r["datadirectories"][i]["size"]; f[2 * i + 1] = r["datadirectories"][i]["virtual_address"]
    v.append(f)
    out = np.hstack(v).astype(np.float32)
    assert out.shape == (2381,), out.shape
    return out

if __name__ == "__main__":
    if sys.argv[1] == "raw":
        for p in sys.argv[2:]:
            b = open(p, "rb").read()
            try:
                r = raw_features(b)
            except Exception as e:
                r = {"error": repr(e)}
            r["path"] = p
            print(json.dumps(r))
    elif sys.argv[1] == "vec":
        with open(sys.argv[3], "wb") as w:
            for line in open(sys.argv[2]):
                w.write(vectorize(json.loads(line)).tobytes())
    elif sys.argv[1] == "vecfiles":
        # vecfiles <out.f32> <liste> : vecteurs dans l'ordre de la liste (NaN si exception Python)
        with open(sys.argv[2], "wb") as w:
            for p in open(sys.argv[3]).read().splitlines():
                try:
                    v = vectorize(raw_features(open(p, "rb").read()))
                except Exception as e:
                    sys.stderr.write(f"{p}\t{e!r}\n")
                    v = np.full(2381, np.nan, dtype=np.float32)
                w.write(v.tobytes())
    elif sys.argv[1] == "one":
        # one <fichier> <sortie.f32> : un seul fichier ; état écrit dans <sortie>.st
        p, o = sys.argv[2], sys.argv[3]
        try:
            v = vectorize(raw_features(open(p, "rb").read()))
            v.tofile(o); open(o + ".st", "w").write("ok")
        except Exception as e:
            open(o + ".st", "w").write("exc " + repr(e))
