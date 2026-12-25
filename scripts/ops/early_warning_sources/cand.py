"""Step 1: listing history of MetaMask / Scam Sniffer, and first public sighting of each name per source."""
import sys,json,pickle,pathlib,time
from datetime import datetime,timedelta,timezone
S=pathlib.Path(__file__).parent; sys.path[:0]=[str(S),str(S/"repo")]
from fetch import git
from scripts.ops.early_warning import listing_history,known_real_sites
from subnet import early_warning as ew
t=time.time()
first,days=listing_history(json.load(open(S/"manifest.json")),S/"snapshots"); print("history",len(first),days[0],days[-1],round(time.time()-t),flush=True)
def commits(r,p=()):  # oldest first
    out=[l.split() for l in git(r,"log","--first-parent","--format=%H %cI","--",*p).splitlines()]
    return sorted((datetime.fromisoformat(d).astimezone(timezone.utc),h) for h,d in out)
def rnd(dt): return ew.open_round(dt)   # round whose 06:00 deadline is the next after publication
def added_lines(r,paths):
    """(publication time, lines added) per commit, oldest first, from one git log call."""
    import re
    txt=git(r,"log","--reverse","--first-parent","-m","-p","--unified=0","--no-color","--format=@@C %cI","--",*paths,text=False).decode("utf-8","replace")
    dt=None; new=set(); ok=False
    for l in txt.split("\n"):
        if l.startswith("@@C "):
            if dt: yield dt,new
            dt=datetime.fromisoformat(l[4:].strip()).astimezone(timezone.utc); new=set()
        elif l.startswith("+++ "): ok=l.rstrip().endswith((".txt",".list")) and "manifest" not in l and "ips" not in l.lower()
        elif ok and l.startswith("+"): new.add(l[1:].strip())
    if dt: yield dt,new
SRC={"openphish":("op_full",["feed.txt"]),
 "pd_active":("pd",["phishing-domains-ACTIVE","phishing-links-ACTIVE","phishing-domains-NEW-today","phishing-links-NEW-today"]),
 "pd_additions":("pdc",["additions"])}
res={}
for s,(r,p) in SRC.items():
    seen=set(); raw=set(); fs={}; n=0; hist=[]
    for dt,new in added_lines(r,p):
        new-=raw; raw|=new; n+=1
        sites={ew.owned_site(x) for x in new}-{""}
        add=[x for x in sites if x not in fs]
        for x in add: fs[x]=rnd(dt)
        hist.append((dt.isoformat(),len(add)))
    res[s]={"first":fs,"commits":hist}; print(s,"commits",n,"raw",len(raw),"sites",len(fs),round(time.time()-t),flush=True)
pickle.dump({"listed":first,"days":days,"src":res,"real":known_real_sites()},open(S/"cand.pkl","wb"))
