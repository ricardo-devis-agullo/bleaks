import sys, collections, statistics
bl={}; go={}; api={}
for l in open(sys.argv[1]):
    f=l.split()
    if len(f)<7: continue
    p,kind,i,n,nm,new,old=int(f[0]),f[1],int(f[2]),int(f[3]),int(f[4]),int(f[5]),int(f[6])
    bl[(p,i)]=(n,nm,new,old,kind)
    if len(f) >= 9: api[(p,i)]=(int(f[7]),int(f[8]))
for l in open(sys.argv[2]):
    f=l.split()
    if len(f)<6: continue
    p,i,n,nm,std,re2=map(int,f)
    go[(p,i)]=(n,nm,std,re2)
ids=[l.strip() for l in open(sys.argv[3])]
inputs=['npm(js)','vscode(ts)','k8s(go)','minified']
def per100k(ns,n): return ns/n*100000/1e6  # ms per 100KB
rows=[]
for k,(n,nm,new,old,kind) in bl.items():
    g=go.get(k)
    if not g: continue
    rows.append((k[0],k[1],n,nm,g[1],per100k(new,n),per100k(old,n),per100k(g[2],n),per100k(g[3],n)))
def dist(vals):
    vals=sorted(vals); q=lambda f: vals[int(f*(len(vals)-1))]
    return "min %.2f p10 %.2f p25 %.2f median %.2f p75 %.2f p90 %.2f max %.2f" % (vals[0],q(.1),q(.25),q(.5),q(.75),q(.9),vals[-1])
print("pairs", len(rows), "match-count disagreements (blood vs go)", sum(1 for r in rows if r[3]!=r[4]))
print("speedup new vs old (x):", dist([r[6]/r[5] for r in rows]))
print("new vs go-re2 (re2_time/new_time, >1 = blood faster):", dist([r[8]/r[5] for r in rows]))
print("new vs go stdlib (std/new):", dist([r[7]/r[5] for r in rows]))
print("old vs go-re2 (re2/old):", dist([r[8]/r[6] for r in rows]))
tot=lambda j: sum(r[j] for r in rows)
print("sum over all pairs, ms per 100KB: new %.1f old %.1f stdlib %.1f re2 %.1f" % (tot(5),tot(6),tot(7),tot(8)))
for ii in range(4):
    rr=[r for r in rows if r[1]==ii]
    print("%-11s new %.2f old %.1f std %.1f re2 %.2f ms (sum of %d patterns); median new/re2 time %.2f" % (inputs[ii], sum(r[5] for r in rr), sum(r[6] for r in rr), sum(r[7] for r in rr), sum(r[8] for r in rr), len(rr), statistics.median(r[5]/r[8] for r in rr)))
# per-pattern (summed over inputs)
pp=collections.defaultdict(lambda:[0,0,0,0])
for r in rows:
    for j in range(4): pp[r[0]][j]+=r[5+j]
worst=sorted(pp.items(), key=lambda kv: kv[1][3]/kv[1][0])[:12]
print("patterns where blood new is slowest relative to re2 (sum over 4 inputs, ms):")
for p,v in worst: print("  %3d %-40s new %.3f old %.3f std %.3f re2 %.3f" % (p, ids[p][:40], v[0], v[1], v[2], v[3]))
best=sorted(pp.items(), key=lambda kv: kv[1][1]/kv[1][0])[-5:]
print("largest old/new:")
for p,v in best: print("  %3d %-40s new %.3f old %.3f std %.3f re2 %.3f" % (p, ids[p][:40], v[0], v[1], v[2], v[3]))
if api:
    a=[(api[k][0], api[k][1], bl[k][3]) for k in api]
    print("bleaks loop (find_bytes_at + captures_at per match), sum over all pairs, ms: allocating API %.1f, scratch API %.1f, PikeVM find_all %.1f" % (sum(x[0] for x in a)/1e6, sum(x[1] for x in a)/1e6, sum(x[2] for x in a)/1e6))
    print("allocating/scratch per pair:", dist([x[0]/x[1] for x in a]))
ctxp=[p for p in pp if pp[p][1] > 40]
print("patterns with old > 40 ms over 4 inputs:", len(ctxp), "new %.2f re2 %.2f std %.1f old %.1f ms" % (sum(pp[p][0] for p in ctxp), sum(pp[p][3] for p in ctxp), sum(pp[p][2] for p in ctxp), sum(pp[p][1] for p in ctxp)))
