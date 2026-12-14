import numpy as np, os, collections, sys
D=2381; M="/data/e18/mut"
names=["hist"]*256+["ent"]*256+["str"]*104+["gen"]*10+["hdr"]*62+["sec"]*255+["imp"]*1280+["exp"]*128+["dd"]*30
gen=["size","vsize","has_debug","exports","imports","has_reloc","has_res","has_sig","has_tls","symbols"]
st=collections.Counter(); bad=collections.Counter(); nb=0; tot=0; ex=collections.defaultdict(list)
for p in open(M+"/list.txt").read().split():
    b=os.path.basename(p); s=open(f"{M}/ref/{b}.f32.st").read()
    st[s.split("(")[0][:40]]+=1
    if s!="ok": continue
    r=np.fromfile(f"{M}/ref/{b}.f32",dtype=np.float32); m=np.fromfile(f"{M}/rust/{b}.f32",dtype=np.float32)
    tot+=1
    d=np.where(np.abs(m-r)>1e-4*np.maximum(1,np.abs(r)))[0]
    if len(d): nb+=1
    keys=set()
    for j in d: keys.add(names[j] if names[j]!="gen" else "gen."+gen[j-616])
    for k in keys:
        bad[k]+=1
        if len(ex[k])<3: ex[k].append((b,[(int(j),float(m[j]),float(r[j])) for j in d if (names[j] if names[j]!="gen" else "gen."+gen[j-616])==k][:4]))
print("états LIEF", dict(st)); print("comparés", tot, "fichiers avec écart", nb); print(dict(bad))
for k,v in ex.items(): print(k, v)
