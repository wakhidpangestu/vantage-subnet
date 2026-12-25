"""Step 3: domain model as a scout could have trained it on the first day (lists of 2026-07-26 only),
plus scores of the shipped model, which saw the lists up to 2026-12-13 and so leaks the answers."""
import sys,pickle,pathlib,json,gzip,random,base64
import numpy as np
from multiprocessing import Pool
S=pathlib.Path(__file__).parent; sys.path[:0]=[str(S),str(S/"repo")]
import scripts.ml.train_domain_classifier as T
from sklearn.linear_model import SGDClassifier
def matrix(h):
    from scipy import sparse
    ch=[h[i:i+5000] for i in range(0,len(h),5000)]
    with Pool(5) as p: return sparse.vstack(p.map(T._csr,ch)).tocsr()
if __name__=="__main__":
    D=pickle.load(open(S/"cand.pkl","rb")); d0=D["days"][0]
    phish=T.listed_hosts(S/"snapshots"/n/f"{d0}.json" for n in ("metamask","scamsniffer"))
    cfg=json.loads((S/"snapshots/metamask"/f"{d0}.json").read_text(encoding="utf-8")); allow={T.normalize(d) for d in cfg["whitelist"]+cfg["fuzzylist"]}
    urls=[]
    for p in (S/"chains").glob("_data/chains/*.json"):
        c=json.loads(p.read_text(encoding="utf-8")); urls+=[c.get("infoURL"),*(e.get("url") for e in c.get("explorers",[]))]
    cr=sorted({h for h in (T.normalize(u) for u in urls if isinstance(u,str)) if "." in h}-phish)
    pop=[T.normalize(r.rsplit(",",1)[0]) for r in gzip.decompress((S/"crux.csv.gz").read_bytes()).decode().splitlines()[1:]]
    pop=sorted(set(pop)-phish-set(cr)); rng=random.Random(42); rng.shuffle(pop); rng.shuffle(cr); k=len(cr)*15//100; cal,ctr=cr[:k],cr[k:]
    pos=sorted(phish); neg=pop[:T.CRUX_TRAIN]+sorted(allow-phish); hosts=pos+neg+ctr
    y=np.r_[np.ones(len(pos)),np.zeros(len(neg)+len(ctr))]; w=np.r_[np.ones(len(pos)+len(neg)),np.full(len(ctr),T.CRYPTO_WEIGHT)]
    print("train",len(pos),len(neg),len(ctr),flush=True)
    clf=SGDClassifier(loss="log_loss",alpha=1e-7,max_iter=12,tol=None,average=True,random_state=42).fit(matrix(hosts),y,sample_weight=w)
    r=np.sort(clf.predict_proba(matrix(cal))[:,1])[::-1]; thr=float(np.nextafter(np.float32(r[int(len(r)*.01)]),np.float32(1)))
    names=sorted({s for v in D["src"].values() for s,rr in v["first"].items() if rr>d0}); X=matrix(names)
    W=json.loads((S/"repo/web/data/origin-model.json").read_text()); sw=np.frombuffer(base64.b64decode(W["weights_f32le_base64"]),"<f4")
    z=lambda c,b: X@c+b
    out={"names":names,"clean":z(clf.coef_[0],clf.intercept_[0]),"clean_thr":float(np.log(thr/(1-thr))),"ship":z(sw,W["intercept"]),"ship_thr":float(np.log(W["threshold_high_risk"]/(1-W["threshold_high_risk"])))}
    pickle.dump(out,open(S/"scores.pkl","wb")); print("cal",len(cal),"thr",thr,out["clean_thr"],out["ship_thr"],len(names))
