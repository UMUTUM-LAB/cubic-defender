import struct, subprocess, sys, zlib, msgpack, numpy as np
URL = "https://sorel-20m.s3.amazonaws.com/09-DEC-2020/processed-data/ember_features/data.mdb"
PAGE = 4096
def page(n, count=1):
    r = subprocess.run(["curl", "-s", "--fail", "-r", f"{n*PAGE}-{(n+count)*PAGE-1}", URL], capture_output=True, check=True)
    return r.stdout
def get(key):
    pg = 12
    while True:
        p = page(pg)
        flags, lower = struct.unpack_from("<HH", p, 10)
        n = (lower - 16) // 2
        nodes = []
        for j in range(n):
            off = struct.unpack_from("<H", p, 16 + 2 * j)[0]
            lo, hi, fl, ks = struct.unpack_from("<HHHH", p, off)
            nodes.append((p[off + 8: off + 8 + ks], lo, hi, fl, off, ks))
        if flags & 0x01:
            child = None
            for j, (k, lo, hi, fl, off, ks) in enumerate(nodes):
                if j == 0 or k <= key: child = lo | (hi << 16) | (fl << 32)
                else: break
            pg = child
        elif flags & 0x02:
            for k, lo, hi, fl, off, ks in nodes:
                if k == key:
                    size = lo | (hi << 16)
                    if fl & 0x01:
                        op = struct.unpack_from("<Q", p, off + 8 + ks)[0]
                        raw = page(op, (size + 16) // PAGE + 1)[16:16 + size]
                    else:
                        raw = p[off + 8 + ks: off + 8 + ks + size]
                    x = msgpack.loads(zlib.decompress(raw), strict_map_key=False)
                    return np.asarray(x[0], dtype=np.float32)
            return None
for sha in sys.argv[1:]:
    v = get(sha.encode())
    print(sha, None if v is None else v.shape)
    if v is not None: v.tofile(f"/data/e18/sorel_{sha}.f32")
