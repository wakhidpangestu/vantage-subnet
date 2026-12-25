import sys; sys.path.insert(0,'.')
from fetch import git,prefetch
o=set()
for r,paths in (("pd",["phishing-domains-ACTIVE","phishing-links-ACTIVE","phishing-domains-NEW-today","phishing-links-NEW-today"]),("pdc",["additions"])):
    o=set()
    for c in git(r,"log","--format=%H").split():
        for l in git(r,"ls-tree","-r","-l",c,*paths).splitlines() if False else git(r,"ls-tree","-r",c,*paths).splitlines():
            meta,p=l.split("\t")
            if p.endswith((".txt",".list")) and "manifest" not in p and "ips" not in p.lower(): o.add(meta.split()[2])
    print(r,len(o),flush=True); prefetch(r,o)
