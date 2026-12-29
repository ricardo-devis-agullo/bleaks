import sys, collections
def load(path):
    d=collections.defaultdict(set)
    for l in open(path):
        f=l.split()
        if f[1]=='ERR': continue
        d[(int(f[0]),int(f[1]))].add((int(f[2]),int(f[3])))
    return d
go=load(sys.argv[1]); bl=load(sys.argv[2])
inputs=[l.strip() for l in open(sys.argv[3])]
bad={}
for i,p in enumerate(inputs):
    b=open(p,'rb').read(); pos=[]; j=0
    while j < len(b):
        try:
            b[j:j+4].decode('utf-8'); j+=1; continue
        except UnicodeDecodeError as e:
            if e.start==0 and not (len(b)-j<4 and _ok(b[j:]) if False else False):
                # find whether a valid char starts here
                ok=False
                for w in (1,2,3,4):
                    try: b[j:j+w].decode('utf-8'); ok=True; j+=w; break
                    except UnicodeDecodeError: pass
                if not ok: pos.append(j); j+=1
            else: j+=1
    if pos: bad[i]=pos
import bisect
explained=unexplained=0
for (p,i),gs in go.items():
    if i not in bad: continue
    bs=bl.get((p,i),set())
    for (lo,hi) in gs ^ bs:
        pos=bad[i]; k=bisect.bisect_left(pos, lo-4)
        near=any(lo-4 <= x <= hi+4 for x in pos[k:k+50])
        # a span whose neighbour differs because an earlier match moved: check the go/blood span list around
        if near: explained+=1
        else: unexplained+=1; print('UNEXPLAINED', p, i, lo, hi, 'go' if (lo,hi) in gs else 'blood')
for (p,i),bs in bl.items():
    if i in bad and (p,i) not in go:
        for (lo,hi) in bs: print('blood-only', p, i, lo, hi)
print('differing spans near an ill-formed byte:', explained, 'others:', unexplained)
