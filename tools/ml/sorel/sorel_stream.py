# Lecture au fil de l'eau du LMDB « ember_features » de SOREL-20M (77 Go),
# sans le stocker : téléchargement par blocs en parallèle, analyse des pages.
#   pass1 : clés (sha256) -> page de débordement (ou valeur en ligne), pour un
#           échantillon de clés choisi d'après meta.db ;
#   pass2 : lecture des valeurs de ces pages, décompression, vecteurs .x/.y.
import sys, struct, subprocess, sqlite3, zlib, json, os, threading, queue, pickle, time
import numpy as np
import msgpack

URL = "https://sorel-20m.s3.amazonaws.com/09-DEC-2020/processed-data/ember_features/data.mdb"
PAGE = 4096
TOTAL_PAGES = 18765950 + 1
CHUNK_PAGES = 16384  # 64 Mo
WORKERS = 12
D = 2381
OUT = "/data/sorel"
TRAIN_SPLIT = 1543542570.0
TEST_SPLIT = 1547279640.0


def fetch(i):
    a = i * CHUNK_PAGES * PAGE
    b = min((i + 1) * CHUNK_PAGES, TOTAL_PAGES) * PAGE - 1
    for attempt in range(6):
        r = subprocess.run(["curl", "-s", "--fail", "-r", f"{a}-{b}", URL], capture_output=True)
        if r.returncode == 0 and len(r.stdout) == b - a + 1:
            return r.stdout
        time.sleep(2 + attempt * 3)
    raise RuntimeError(f"bloc {i} illisible")


def chunks():
    n = (TOTAL_PAGES + CHUNK_PAGES - 1) // CHUNK_PAGES
    q = {}
    lock = threading.Condition()
    nxt = [0]

    def worker():
        while True:
            with lock:
                i = nxt[0]
                if i >= n:
                    return
                nxt[0] += 1
                while len(q) > WORKERS * 2:
                    lock.wait()
            data = fetch(i)
            with lock:
                q[i] = data
                lock.notify_all()

    ts = [threading.Thread(target=worker, daemon=True) for _ in range(WORKERS)]
    for t in ts:
        t.start()
    for i in range(n):
        with lock:
            while i not in q:
                lock.wait()
            data = q.pop(i)
            lock.notify_all()
        yield i * CHUNK_PAGES, data
        if i % 20 == 0:
            print(f"bloc {i}/{n}", time.strftime("%H:%M:%S"), flush=True)


def sample_keys(rate_train, rate_test):
    c = sqlite3.connect(f"{OUT}/meta.db")
    keep = {}
    for sha, mal, t in c.execute("select sha256, is_malware, rl_fs_t from meta"):
        h = int(sha[:8], 16) / 0xFFFFFFFF
        if t <= TRAIN_SPLIT:
            split, rate = 0, rate_train
        elif t >= TEST_SPLIT:
            split, rate = 2, rate_test
        else:
            split, rate = 1, rate_test
        if h < rate:
            keep[sha.encode()] = (int(mal), split)
    return keep


def pass1(rate_train, rate_test):
    keep = sample_keys(rate_train, rate_test)
    print("clés retenues", len(keep), flush=True)
    found = {}  # sha -> ('o', pgno, size) ou ('i', bytes)
    for base, data in chunks():
        for k in range(len(data) // PAGE):
            p = data[k * PAGE:(k + 1) * PAGE]
            pgno, flags = struct.unpack_from("<QxxH", p, 0)
            if pgno != base + k or not flags & 0x02 or flags & 0x04:  # vraie feuille
                continue
            lower, upper = struct.unpack_from("<HH", p, 12)
            if not (16 <= lower <= upper <= PAGE):
                continue
            nkeys = (lower - 16) // 2
            for j in range(nkeys):
                off = struct.unpack_from("<H", p, 16 + 2 * j)[0]
                if off + 8 > PAGE:
                    continue
                lo, hi, fl, ks = struct.unpack_from("<HHHH", p, off)
                key = p[off + 8: off + 8 + ks]
                if key not in keep:
                    continue
                size = lo | (hi << 16)
                if fl & 0x01:
                    pg = struct.unpack_from("<Q", p, off + 8 + ks)[0]
                    found[key] = ("o", pg, size)
                else:
                    found[key] = ("i", p[off + 8 + ks: off + 8 + ks + size])
    pickle.dump((keep, found), open(f"{OUT}/pass1.pkl", "wb"))
    print("trouvées", len(found), flush=True)


def decode(raw):
    x = msgpack.loads(zlib.decompress(raw), strict_map_key=False)
    return np.asarray(x[0], dtype=np.float32)


def pass2():
    keep, found = pickle.load(open(f"{OUT}/pass1.pkl", "rb"))
    want = {}
    files = {s: (open(f"{OUT}/sorel_{n}.x", "wb"), open(f"{OUT}/sorel_{n}.y", "wb"), open(f"{OUT}/sorel_{n}.sha", "w")) for s, n in [(0, "train"), (1, "valid"), (2, "test")]}
    counts = [0, 0, 0]

    def emit(key, raw):
        mal, split = keep[key]
        try:
            v = decode(raw)
        except Exception:
            return
        if v.shape[0] != D:
            return
        fx, fy, fs = files[split]
        fx.write(v.tobytes())
        fy.write(bytes([mal]))
        fs.write(key.decode() + "\n")
        counts[split] += 1

    for key, v in found.items():
        if v[0] == "i":
            emit(key, v[1])
        else:
            want[v[1]] = (key, v[2])
    print("valeurs à lire", len(want), flush=True)
    pending = {}  # pgno de départ -> (clé, taille, octets déjà lus)
    for base, data in chunks():
        npg = len(data) // PAGE
        # suite des valeurs commencées dans le bloc précédent
        for start in list(pending):
            key, size, buf = pending[start]
            need = size - len(buf)
            buf += data[:need]
            if len(buf) >= size:
                emit(key, bytes(buf[:size]))
                del pending[start]
            else:
                pending[start] = (key, size, buf)
        for k in range(npg):
            pg = base + k
            if pg in want and struct.unpack_from("<Q", data, k * PAGE)[0] == pg:
                key, size = want.pop(pg)
                begin = k * PAGE + 16
                buf = bytearray(data[begin: begin + size])
                if len(buf) >= size:
                    emit(key, bytes(buf))
                else:
                    pending[pg] = (key, size, buf)
    print("écrits", counts, flush=True)
    for f in files.values():
        for x in f:
            x.close()


if __name__ == "__main__":
    if sys.argv[1] == "pass1":
        pass1(float(sys.argv[2]), float(sys.argv[3]))
    else:
        pass2()
