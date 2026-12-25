"""Materialise pinned list snapshots from partial git clones (same bytes as the raw URLs)."""
import json,subprocess,hashlib,pathlib,sys
S=pathlib.Path(__file__).parent; C={"metamask":"mm","scamsniffer":"ss"}
def git(r,*a,inp=None,text=True):
    p=subprocess.run(["git","-C",str(S/r),*a],input=inp.encode() if inp else None,capture_output=True)  # bytes: no CRLF
    if p.returncode: raise SystemExit(p.stderr.decode()[-500:])
    return p.stdout.decode() if text else p.stdout
def prefetch(r,oids):
    git(r,"-c","fetch.negotiationAlgorithm=noop","fetch","-q","origin","--no-tags","--no-write-fetch-head","--filter=blob:none","--stdin",inp="\n".join(sorted(set(oids)))+"\n")
if __name__=="__main__":
    m=json.load(open(S/"manifest.json")); old=json.load(open(S/"repo/artifacts/real_world/blocklist_manifest.json"))
    for n,e in m["lists"].items():
        known={s["date"]:s["sha256"] for s in old["lists"][n]["snapshots"]}
        oid={s["date"]:git(C[n],"rev-parse",f"{s['commit']}:{e['path']}").strip() for s in e["snapshots"]}
        prefetch(C[n],oid.values())
        for s in e["snapshots"]:
            b=git(C[n],"cat-file","blob",oid[s["date"]],text=False); h=hashlib.sha256(b).hexdigest()
            assert known.get(s["date"],h)==h,(n,s["date"]); s["sha256"]=h
            p=S/"snapshots"/n/f"{s['date']}.json"; p.parent.mkdir(parents=True,exist_ok=True); p.write_bytes(b)
        print(n,len(oid),"ok, matched",sum(d in oid for d in known))
    json.dump(m,open(S/"manifest.json","w"),indent=1)
