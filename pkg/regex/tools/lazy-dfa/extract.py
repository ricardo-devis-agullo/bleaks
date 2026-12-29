import sys, tomllib
d = tomllib.load(open(sys.argv[1], 'rb'))
seen = set(); ids = []; pats = []
for r in d['rules']:
    p = r.get('regex')
    if p is None or p in seen: continue
    seen.add(p); ids.append(r['id']); pats.append(p)
open('patterns.hex', 'w').write(''.join(p.encode().hex() + '\n' for p in pats))
open('patterns.ids', 'w').write(''.join(i + '\n' for i in ids))
print(len(pats))
