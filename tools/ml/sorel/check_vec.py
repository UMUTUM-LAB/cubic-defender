import json, sys, numpy as np
sys.argv=[sys.argv[0]]
exec(open("/tmp/scripts/ember18_ref.py").read().split("if __name__")[0])
D=2381
mm={s: np.memmap(f"/data/sorel/sorel_{s}.x", dtype=np.float32, mode="r").reshape(-1, D) for s in ("train","valid","test")}
names=["hist"]*256+["ent"]*256+["str"]*104+["gen"]*10+["hdr"]*62+["sec"]*255+["imp"]*1280+["exp"]*128+["dd"]*30
bad={}; n=0; worst=[]
for line in open("/data/e18/overlap.jsonl"):
    try: r=json.loads(line)
    except Exception: break
    s,i=r["_sorel"]; v=vectorize(r); ref=mm[s][i]
    d=np.abs(v-ref); tol=1e-4*np.maximum(1,np.abs(ref))
    idx=np.where(d>tol)[0]
    n+=1
    for j in idx: bad[names[j]]=bad.get(names[j],0)+1
    if len(idx) and len(worst)<5: worst.append((r["sha256"][:12], [(int(j),names[j],float(v[j]),float(ref[j])) for j in idx[:6]]))
    if n>=3000: break
print("comparés", n, "écarts par groupe", bad)
for w in worst: print(w)
