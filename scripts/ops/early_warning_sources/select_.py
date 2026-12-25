"""Step 4: compare filters on the FIRST HALF only."""
from base import *
import numpy as np
Z=pickle.load(open(S/"scores.pkl","rb")); C=dict(zip(Z["names"],Z["clean"])); SH=dict(zip(Z["names"],Z["ship"]))
def rows_(src,half): return [(r,s) for r,v in fresh(src,HALF[half]).items() for s in v]
if __name__=="__main__":
    res=[]
    for src in D["src"]:
        R=rows_(src,"first"); print("\n##",src); print(line("all",R))
        print(line("shipped model, own thr (LEAKY)",[x for x in R if SH[x[1]]>=Z["ship_thr"]])); print(line("clean model, own thr",[x for x in R if C[x[1]]>=Z["clean_thr"]]))
        for cw in (0,1):
            for t in (0,2,4,6,8,Z["clean_thr"],12,14,16,20):
                q=[x for x in R if C[x[1]]>=t and (not cw or crypto(x[1]))]
                if q:
                    res.append((ew.hit_rate_floor(sum(hit(s,r) for r,s in q),len(q)),len(q),src,cw,t)); print(line(f"clean>={t:.1f} crypto={cw}",q))
    print("\nbest with >=20:",sorted([x for x in res if x[1]>=20],reverse=True)[:4])
