import re, sys
r=[]
for l in open(sys.argv[1]):
    m=re.match(r"p=(\d+) lazy=(\w+) matches=(\d+) bad=(\d+) new_us=(\d+) old_us=(\d+)",l)
    if m: r.append((int(m[6])/max(1,int(m[5])), int(m[1]), int(m[5]), int(m[6]), int(m[3]), m[2]))
r.sort()
print("n", len(r), "lazy", sum(1 for x in r if x[5]=="true"))
print("worst", [(round(a,2),b,c,d) for a,b,c,d,e,f in r[:10]])
q=lambda f: r[int(f*(len(r)-1))][0]
print("p10 %.1f p25 %.1f median %.1f p75 %.1f p90 %.1f max %.1f" % (q(.1),q(.25),q(.5),q(.75),q(.9),r[-1][0]))
print("total new_ms", sum(x[2] for x in r)/1000, "old_ms", sum(x[3] for x in r)/1000)
