# Référence écrite pour NGUBA : mêmes caractéristiques brutes qu'EMBER2024,
# calculées avec pefile (paquet PyPI), pour vérifier la lecture PE en Rust.
import sys, json, math, re
from collections import Counter
import pefile

def H(b):
    if not b: return 0.0
    n=len(b); e=0.0
    for x in Counter(bytearray(b)).values():
        p=x/n; e-=p*math.log(p,2)
    return e

def raw(b):
    try:
        pe = pefile.PE(data=b)
    except (pefile.PEFormatError, AttributeError):
        return {"is_pe": False}
    r = {"is_pe": True}
    # sections
    aoep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    entry = ""
    for s in pe.sections:
        if s.contains_rva(aoep):
            entry = s.Name.strip(b"\x00").decode(errors="ignore").lower()
    i = 0
    while entry == "" and i < len(pe.sections):
        if pe.sections[i].Characteristics & 0x20000000 > 0:
            entry = pe.sections[i].Name.strip(b"\x00").decode(errors="ignore").lower()
        i += 1
    r["entry"] = entry
    r["sections"] = [[s.Name.strip(b"\x00").decode(errors="ignore").lower(), s.SizeOfRawData, s.get_entropy(), s.Misc_VirtualSize,
                      [sc[10:] for sc, _ in pefile.section_characteristics if s.__dict__[sc]]] for s in pe.sections]
    ov = pe.get_overlay()
    r["overlay"] = [len(ov), H(ov)] if ov is not None else [0, 0]
    imports = {}
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for e in pe.DIRECTORY_ENTRY_IMPORT:
            d = e.dll.decode(); imports[d] = []
            for lib in e.imports:
                if lib.name is not None and len(lib.name):
                    imports[d].append(lib.name.decode()[:10000])
                elif lib.ordinal is not None:
                    imports[d].append(f"{d}:ordinal{lib.ordinal}")
    r["imports"] = imports
    exports = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for x in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if x.name is not None and len(x.name): exports.append(x.name.decode()[:10000])
            elif x.ordinal is not None: exports.append(f"ordinal{x.ordinal}")
    r["exports"] = exports
    r["rich"] = pe.RICH_HEADER.values if pe.RICH_HEADER is not None else []
    r["dd"] = [[d.Size, d.VirtualAddress] for d in pe.OPTIONAL_HEADER.DATA_DIRECTORY]
    o = pe.OPTIONAL_HEADER; f = pe.FILE_HEADER
    r["hdr"] = [f.TimeDateStamp, f.NumberOfSections, f.NumberOfSymbols, f.SizeOfOptionalHeader, f.PointerToSymbolTable, f.Machine, o.Subsystem, o.Magic,
                o.MajorImageVersion, o.MinorImageVersion, o.MajorLinkerVersion, o.MinorLinkerVersion, o.SizeOfCode, o.SizeOfHeaders, o.SizeOfImage,
                o.SizeOfStackReserve, o.SizeOfHeapCommit, o.AddressOfEntryPoint, o.BaseOfCode, o.ImageBase, o.SectionAlignment, o.CheckSum, o.NumberOfRvaAndSizes,
                f.Characteristics, o.DllCharacteristics, pe.DOS_HEADER.e_lfanew, pe.DOS_HEADER.e_oemid]
    return r

out = open(sys.argv[2], "w")
for p in open(sys.argv[1]):
    p = p.strip()
    b = open(p, "rb").read()
    try:
        r = raw(b)
    except Exception as e:
        r = {"error": repr(e)}
    r["path"] = p
    out.write(json.dumps(r) + "\n")
