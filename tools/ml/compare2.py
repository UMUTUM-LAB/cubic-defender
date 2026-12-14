import sys, json, subprocess, re, collections
import numpy as np
sys.path.insert(0, '/tmp/scripts')
from regs import REG

allre = re.compile(b"[\x20-\x7f]{5,}")


def strings(b):
    al = allre.findall(b)
    counts = {}
    for s in al:
        s = s.decode()
        for k, r in REG.items():
            if re.search(r, s):
                counts[k] = counts.get(k, 0) + 1
    if al:
        lens = [len(s) for s in al]
        c = np.bincount([x - 0x20 for x in b"".join(al)], minlength=96)
        p = c.astype(np.float32) / c.sum()
        wh = np.where(c)[0]
        H = float(np.sum(-p[wh] * np.log2(p[wh])))
        return len(al), sum(lens) / len(lens), H, counts
    return 0, 0, 0, counts


def be(bytez, step=1024, window=2048):
    out = np.zeros((16, 16), dtype=np.int32)
    a = np.frombuffer(bytez, dtype=np.uint8)

    def binc(block):
        c = np.bincount(block >> 4, minlength=16)
        p = c.astype(np.float32) / window
        wh = np.where(c)[0]
        H = np.sum(-p[wh] * np.log2(p[wh])) * 2
        Hb = int(H * 2)
        Hb = 15 if Hb == 16 else Hb
        return Hb, c

    if a.shape[0] < window:
        h, c = binc(a)
        out[h, :] += c
    else:
        shape = a.shape[:-1] + (a.shape[-1] - window + 1, window)
        strides = a.strides + (a.strides[-1],)
        for blk in np.lib.stride_tricks.as_strided(a, shape=shape, strides=strides)[::step, :]:
            h, c = binc(blk)
            out[h, :] += c
    return out.flatten()


tool = "/home/user/cubic-defender/target/release/nguba-ml-tool"
paths = [l.strip() for l in open(sys.argv[1])][::int(sys.argv[2])]
d = collections.Counter()
ex = {}
for p in paths:
    b = open('/data/benign/files/' + p, 'rb').read()
    x = json.loads(subprocess.run([tool, "extract", p], capture_output=True, text=True, cwd="/data/benign/files").stdout)
    n, av, H, counts = strings(b)
    xc = {k: int(v) for k, v in x["string_counts"].items()}
    if counts != xc:
        d["counts"] += 1
        ex.setdefault("counts", (p, {k: (counts.get(k), xc.get(k)) for k in set(counts) | set(xc) if counts.get(k) != xc.get(k)}))
    if n != x["strings"][0] or abs(av - x["strings"][1]) > 1e-9:
        d["nstr"] += 1
    if abs(H - x["strings"][2]) > 1e-5:
        d["H"] += 1
        ex.setdefault("H", (p, H, x["strings"][2]))
    v = np.array(x["vector"], dtype=np.float32)
    bev = be(b)
    ref = (bev / bev.sum()).astype(np.float32)
    if not np.allclose(v[262:518], ref, atol=1e-7):
        d["byteent"] += 1
        ex.setdefault("be", (p,))
print(len(paths), dict(d))
print(ex)
