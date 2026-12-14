import sys, json, subprocess, math, collections
tool = "/home/user/cubic-defender/target/release/nguba-ml-tool"
refs = [json.loads(l) for l in open(sys.argv[1])]
diff = collections.Counter(); examples = {}
B = 200
for i in range(0, len(refs), B):
    chunk = refs[i:i+B]
    out = subprocess.run([tool, "extract"] + [r["path"] for r in chunk], capture_output=True, text=True, cwd="/data/benign/files").stdout.splitlines()
    for r, line in zip(chunk, out):
        x = json.loads(line)
        def chk(name, a, b):
            if a != b:
                diff[name] += 1
                examples.setdefault(name, (r["path"], str(a)[:300], str(b)[:300]))
        chk("is_pe", r["is_pe"], x["is_pe"])
        if not r["is_pe"] or not x["is_pe"]: continue
        chk("entry", r["entry"], x["entry"])
        rs = [[s[0], s[1], round(s[2], 9), s[3], s[4]] for s in r["sections"]]
        xs = [[s[0], s[1], round(s[2], 9), s[3], s[4]] for s in x["sections"]]
        chk("sections", rs, xs)
        chk("overlay", [r["overlay"][0], round(r["overlay"][1], 9)], [x["overlay"][0], round(x["overlay"][1], 9)])
        chk("imports", r["imports"], x["imports"])
        chk("exports", sorted(r["exports"]), sorted(x["exports"]))
        chk("rich", r["rich"], x["rich"])
print(len(refs), dict(diff))
for k, v in examples.items(): print(k, v)
