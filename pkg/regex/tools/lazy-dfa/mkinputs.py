import os, random, sys, glob
SEED=int(sys.argv[2]) if len(sys.argv)>2 else 7
random.seed(SEED)
SCALE=int(sys.argv[4]) if len(sys.argv)>4 else 1
C=os.environ.get('BLEAKS_CORPORA', '/tmp/bleak-benchmark-corpora.noindex')
out=sys.argv[3] if len(sys.argv)>3 else '/tmp/rxh/inputs'; os.makedirs(out, exist_ok=True)
def files(root, exts):
    r=[]
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if d != '.git']
        for f in fn:
            if os.path.splitext(f)[1] in exts: r.append(os.path.join(dp,f))
    r.sort(); return r
def sample(root, exts, n, size):
    fs=files(root, exts); random.shuffle(fs); res=[]; cur=b''
    for f in fs:
        try: b=open(f,'rb').read()
        except: continue
        if len(b) > size:
            s=random.randrange(0, len(b)-size); b=b[s:s+size]
        cur += b
        if len(cur) >= size:
            res.append(cur[:size]); cur=b''
            if len(res) >= n: break
    return res
blobs={}
blobs['npm']=sample(C+'/npm-packages', {'.js','.ts','.json','.md'}, 3, 100000)
blobs['vscode']=sample(C+'/vscode', {'.ts','.json','.md','.yml'}, 3, 100000)
blobs['k8s']=sample(C+'/kubernetes', {'.go','.yaml','.sh','.md'}, 3, 100000)
blobs['min']=sample(C+'/huge-minified', {'.js',''}, 2, 100000)
blobs['dense']=sample(C+'/dense-secrets', set(['.txt','.env','.json','.yaml','.yml','.py','.js','.go','.toml','.xml','.properties','']), 6, 100000)
# rule test strings from the reference rules
import re
tests=[]
for f in glob.glob(sys.argv[1]+'/rules/*.go'):
    s=open(f,encoding='utf-8').read()
    for m in re.finditer(r'rulebuilder\.(?:Match|NoMatch)\([^`"]*(`[^`]*`|"(?:[^"\\]|\\.)*")', s):
        t=m.group(1)
        tests.append(t[1:-1] if t[0]=='`' else bytes(t[1:-1],'utf-8').decode('unicode_escape','ignore'))
    for m in re.finditer(r'`([^`\n]{8,400})`', s):
        tests.append(m.group(1))
random.shuffle(tests)
def mix(n, crlf=False):
    parts=[]
    for i in range(n):
        t=random.choice(tests)
        parts.append(random.choice(['', '  ', '\t', 'x ', '"', "export ", "const a = ", "<key>"]) + t + random.choice(['\n', '\n\n', ' ', ';\n', '"\n', '\r\n', ',']))
    s=''.join(parts)
    if crlf: s=s.replace('\n','\r\n')
    return s.encode('utf-8','surrogatepass')
blobs['tests']=[mix(1500), mix(1500, True), mix(1500)]
if SCALE > 1:
    blobs['tests'] += [mix(1500, i % 3 == 0) for i in range(SCALE * 3)]
    for k in ['npm','vscode','k8s','min','dense']:
        blobs[k] = blobs[k] + sample(C+{'npm':'/npm-packages','vscode':'/vscode','k8s':'/kubernetes','min':'/huge-minified','dense':'/dense-secrets'}[k], {'.js','.ts','.json','.md','.go','.yaml','.yml','.sh','.txt','.env','.py','.toml','.xml',''}, SCALE, 100000)
def corrupt(b, rate):
    b=bytearray(b)
    for i in range(int(len(b)*rate)):
        p=random.randrange(len(b))
        b[p:p]=random.choice([b'\x80', b'\xff', b'\xc3', b'\xe2\x82', b'\xf0\x9f\x98', b'\xed\xa0\x80', b'\xc0\xaf'])
    return bytes(b)
blobs['bad']=[corrupt(blobs['tests'][0], 0.002), corrupt(blobs['npm'][0], 0.001), corrupt(blobs['dense'][0], 0.003)] + [corrupt(blobs['tests'][j % len(blobs['tests'])], 0.0005 * (j + 1)) for j in range(1, SCALE * 2)]
blobs['long']=[(b'x'*50000 + mix(50) + b'y'*50000).replace(b'\n', b' ')] + [mix(400).replace(b'\n', b' ') for _ in range(SCALE)]
with open(out+'.list','w') as L:
    for k, v in blobs.items():
        for i, b in enumerate(v):
            p=f'{out}/{k}{i}.txt'; open(p,'wb').write(b); L.write(p+'\n')
print({k: [len(x) for x in v] for k,v in blobs.items()}, len(tests))
