import sys, collections
def load(path):
    d=collections.defaultdict(list); err=set()
    for l in open(path):
        f=l.split()
        if f[1]=='ERR': err.add(int(f[0])); continue
        d[(int(f[0]),int(f[1]))].append(tuple(f[2:]))
    return d, err
go, goerr = load(sys.argv[1]); bl, blerr = load(sys.argv[2])
kinds=[l.strip() for l in open(sys.argv[3])]
inputs=[l.strip() for l in open(sys.argv[4])]
ids=[l.strip() for l in open(sys.argv[5])]
def valid(p):
    try: open(p,'rb').read().decode('utf-8'); return True
    except UnicodeDecodeError: return False
bad_inputs={i for i,p in enumerate(inputs) if not valid(p)}
print('inputs', len(inputs), 'ill-formed', len(bad_inputs))
npat=len(kinds)
stats=collections.Counter(); examples=collections.defaultdict(list)
for p in range(npat):
    k=kinds[p] if p < len(kinds) else '?'
    for i in range(len(inputs)):
        a=go.get((p,i),[]); b=bl.get((p,i),[])
        cat=('bad' if i in bad_inputs else 'valid')
        stats[(k,cat,'pairs')]+=1
        stats[(k,cat,'go_matches')]+=len(a)
        if cat=='bad':
            # Go reads each ill-formed byte as U+FFFD; Blood never matches one. Compare spans only.
            a=[x[:2] for x in a]; b=[x[:2] for x in b]
        else:
            a=[x[:2] if len(x)==2 else x for x in a]
        if a!=b:
            sa=[x[:2] for x in a]; sb=[x[:2] for x in b]
            kind='spans' if sa!=sb else 'groups'
            stats[(k,cat,'diff_'+kind)]+=1
            if len(examples[(k,cat)])<6:
                j=0
                while j<min(len(a),len(b)) and a[j]==b[j]: j+=1
                examples[(k,cat)].append((p, ids[p], i, len(a), len(b), a[j] if j<len(a) else None, b[j] if j<len(b) else None))
print('go ERR', sorted(goerr), 'blood ERR', sorted(blerr))
for key in sorted(stats): print(key, stats[key])
for key, ex in examples.items():
    print('EXAMPLES', key)
    for e in ex: print('  ', e)
