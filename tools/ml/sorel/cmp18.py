import numpy as np, sys
D=2381
names=["hist"]*256+["ent"]*256+["str"]*104+["gen"]*10+["hdr"]*62+["sec"]*255+["imp"]*1280+["exp"]*128+["dd"]*30
gen=["size","vsize","has_debug","exports","imports","has_reloc","has_res","has_sig","has_tls","symbols"]
tot=0; bad={}; files_bad=0; ex=[]
for i in range(4):
    lst=open(f"/data/e18/ref10/part0{i}").read().splitlines()
    r=np.fromfile(f"/data/e18/ref10/ref0{i}.f32",dtype=np.float32).reshape(-1,D)
    m=np.fromfile(f"/data/e18/ref10/rust0{i}.f32",dtype=np.float32).reshape(-1,D)
    n=min(len(r),len(m))
    for k in range(n):
        a,b=m[k],r[k]
        if np.isnan(b).any(): continue
        tot+=1
        d=np.where(np.abs(a-b)>1e-4*np.maximum(1,np.abs(b)))[0]
        if len(d): files_bad+=1
        for j in d:
            key=names[j] if names[j]!="gen" else "gen."+gen[j-616]
            bad[key]=bad.get(key,0)+1
        if len(d) and len(ex)<int(sys.argv[1] if len(sys.argv)>1 else 6): ex.append((lst[k],[(int(j),names[j],float(a[j]),float(b[j])) for j in d[:5]]))
print("fichiers comparés", tot, "avec écart", files_bad); print(bad)
for e in ex: print(e)
