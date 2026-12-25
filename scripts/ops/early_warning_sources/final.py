"""Step 5: filter fixed on the first half (OpenPhish, crypto word, clean model logit >= 6). Second half, read once."""
from select_ import *
import csv,json,datetime
FILTERS={"all names":lambda s:True,"crypto brand or word":crypto,"clean model, 1% crypto FPR":lambda s:C[s]>=Z["clean_thr"],"shipped model 0.999971 (leaky)":lambda s:SH[s]>=Z["ship_thr"],"CHOSEN crypto word + clean logit>=6":lambda s:crypto(s) and C[s]>=6}
def replay(src,half,f):
    st=ew.Settler(L.get,D["real"]); out=[]; F=fresh(src,HALF[half])
    for r in HALF[half]:
        v=tuple(sorted(filter(f,F.get(r,[]))))[:ew.MAX_CLAIMS]; out.append(st.settle(r,[ew.Entry("a",len(v),v)] if v else []))
    t=ew.Tally(); [t.add(x["a"]) for x in out if "a" in x]
    sh=[min(1,sum(ew.credits(out[:e]).values())/(ew.FULL_POOL_HITS*ew.HIT_UNITS)) for e in range(ew.WINDOW_ROUNDS,len(out)+1)]
    n=t.hits+t.misses; return {"hits":t.hits,"misses":t.misses,"void":t.void,"net_hits":round(t.units/ew.HIT_UNITS,2),"rate":round(t.hits/n,4) if n else None,"low95":round(ew.hit_rate_floor(t.hits,n),4),"pool_share_mean":sum(sh)/len(sh),"pool_share_max":max(sh)}
rep=[]
for half in HALF:
    for src in D["src"]:
        for n,f in FILTERS.items():
            x={"half":half,"source":src,"filter":n,**replay(src,half,f)}; rep.append(x); print(*x.values(),sep=" | ")
with open(S/"per_day.csv","w",newline="") as fh:
    w=csv.writer(fh); w.writerow(["round","half","source","filter","names","hits"])
    for half in HALF:
        for src in D["src"]:
            F=fresh(src,HALF[half])
            for r in HALF[half]:
                for n,f in FILTERS.items():
                    v=[s for s in F.get(r,[]) if f(s)]; w.writerow([r,half,src,n,len(v),sum(hit(s,r) for s in v)])
print("\nshipped model after its 2026-12-13 cutoff, rounds 12-14..12-17:")
for src in D["src"]:
    R=[(r,s) for r,s in rows_(src,"second") if r>"2026-12-13"]; print(src,line("all",R),"\n ",line("shipped>=thr",[x for x in R if SH[x[1]]>=Z["ship_thr"]]))
late=[(r,s) for h in HALF for r,s in rows_("openphish",h)]
print("\nopenphish both halves, listed within 7/14/30 days (30: rounds to",(date.fromisoformat(days[-1])-timedelta(30)).isoformat()+")",[f"{sum(hit(s,r,k) for r,s in late if (date.fromisoformat(r)+timedelta(k)).isoformat()<=days[-1])}/{sum((date.fromisoformat(r)+timedelta(k)).isoformat()<=days[-1] for r,s in late)}" for k in (7,14,30)])
new=[s for s,d in L.items() if d>days[0]]; op=D["src"]["openphish"]["first"]
print("new listed sites",len(new),"seen on openphish before listing",sum(s in op and op[s]<L[s] for s in new),"ever",sum(s in op for s in new))
for s,v in D["src"].items():
    c=[t for t,_ in v["commits"] if t>="2026-07-26T06"]; g=[datetime.datetime.fromisoformat(x) for x in c]; print(s,"commits in window",len(c),"days with one",len({x[:10] for x in c}),"longest gap days",round(max((b-a).total_seconds() for a,b in zip(g,g[1:]))/86400,1))
json.dump(rep,open(S/"result.json","w"),indent=1)
