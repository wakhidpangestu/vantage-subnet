"""Step 2: base rates per source. First half only unless 'both' is passed."""
import sys,pickle,pathlib,collections
from datetime import date,timedelta
S=pathlib.Path(__file__).parent; sys.path[:0]=[str(S),str(S/"repo")]
from subnet import early_warning as ew
from subnet.detector import drainer_parser as dp
D=pickle.load(open(S/"cand.pkl","rb")); L=D["listed"]; days=D["days"]
ROUNDS=days[1:-ew.RESOLVE_DAYS]; H=len(ROUNDS)//2; HALF={"first":ROUNDS[:H],"second":ROUNDS[H:]}
import re
LONG=set(dp.PROTECTED_WEB3_BRANDS)|{"binance","okx","kraken","bybit","kucoin","rabby","solflare","bitcoin","ethereum","solana","crypto","wallet","airdrop","token","staking","defi","web3","usdt","usdc","swap","coin","dapp","mint","presale","ripple","xrp","tron","blockchain","hyperliquid","polymarket","seaport","claim"}
SHORT={"eth","btc","sol","bnb","nft","stake","ton","dex","sui","dao","ledger"}
def crypto(site):
    n=site.rsplit(".",1)[0]; p=set(re.split(r"[^a-z0-9]+|(?<=[a-z])(?=\d)",n))
    return any(w in n for w in LONG) or bool(p&SHORT)
def cands(src,rounds):
    rs=set(rounds); out=collections.defaultdict(list)
    for s,r in D["src"][src]["first"].items():
        if r in rs: out[r].append(s)
    return out
def fresh(src,rounds):
    """names on neither list at the deadline, popular real sites dropped"""
    return {r:[s for s in v if s not in D["real"] and not L.get(s,"9999")<=r] for r,v in cands(src,rounds).items()}
def hit(s,r,n=ew.RESOLVE_DAYS): return s in L and r<L[s]<=(date.fromisoformat(r)+timedelta(days=n)).isoformat()
def line(tag,rows):
    n=len(rows); h=sum(hit(s,r) for r,s in rows); return f"{tag:28s} names {n:6d}  hits {h:4d}  rate {100*h/n if n else 0:6.2f}%  low95 {100*ew.hit_rate_floor(h,n):5.2f}%"
if __name__=="__main__":
    print(len(ROUNDS),ROUNDS[0],ROUNDS[H-1],ROUNDS[H],ROUNDS[-1])
    for half in (["first"] if "both" not in sys.argv else ["first","second"]):
        for src in D["src"]:
            c=cands(src,HALF[half]); f=fresh(src,HALF[half]); tot=sum(map(len,c.values())); already=sum(L.get(s,"9999")<=r for r,v in c.items() for s in v)
            rows=[(r,s) for r,v in f.items() for s in v]
            print(f"\n{half} {src}: rounds with new names {len(c)}, new names {tot}, already listed {already}, popular dropped {tot-already-len(rows)}")
            print(line("all",rows)); cr=[x for x in rows if crypto(x[1])]; print(line("crypto word",cr))
            print(" ever listed by window end",sum(s in L for r,s in rows)); print(" crypto sample hits",[s.replace('.','[.]') for r,s in cr if hit(s,r)][:12]); print(" crypto sample misses",[s.replace('.','[.]') for r,s in cr if not hit(s,r)][:12])
