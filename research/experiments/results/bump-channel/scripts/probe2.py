# For same-name-version rebuild pairs (A path -> B path), compare files at same relative path.
import os,re,sys,json
S='/tmp/ekabuild-bump/store/nix/store/'
A=[l.strip() for l in open(sys.argv[1])]; B=[l.strip() for l in open(sys.argv[2])]
nm=lambda p:p.split('/')[-1][33:]
an={}
for p in A: an.setdefault(nm(p),[]).append(p)
bset=set(A)
pairs=[(an[nm(p)][0],p) for p in B if p not in bset and nm(p) in an and len(an[nm(p)])==1]
H=re.compile(rb'/nix/store/[0-9a-df-np-sv-z]{32}')
NOTE=b'\x04\x00\x00\x00\x14\x00\x00\x00\x03\x00\x00\x00GNU\x00'
def mask(d): return H.sub(b'/nix/store/'+b'e'*32,d)
def nobid(d):
    i=d.find(NOTE)
    while i>=0:
        d=d[:i+16]+b'\0'*20+d[i+36:]; i=d.find(NOTE,i+36)
    return d
top={'miss':[],'other':[]}
st=dict(files=0,bytes=0,same=0,same_b=0,mask=0,mask_b=0,bid=0,bid_b=0,diffsize_b=0,missing_b=0)
for a,b in pairs:
    ra,rb=S+a[11:],S+b[11:]
    for root,ds,fs in os.walk(rb):
        for f in fs:
            pb=os.path.join(root,f)
            if os.path.islink(pb): continue
            pa=ra+pb[len(rb):]
            db=open(pb,'rb').read(); n=len(db); st['files']+=1; st['bytes']+=n
            if not os.path.isfile(pa) or os.path.islink(pa): st['missing_b']+=n; top['miss'].append((n,pb)); continue
            da=open(pa,'rb').read()
            if da==db: st['same']+=1; st['same_b']+=n; continue
            ma,mb=mask(da),mask(db)
            if ma==mb: st['mask']+=1; st['mask_b']+=n; continue
            if len(da)==len(db) and nobid(ma)==nobid(mb): st['bid']+=1; st['bid_b']+=n; continue
            if len(da)!=len(db): st['diffsize_b']+=n
            else: top['other'].append((n,pb))
print('pairs',len(pairs)); M=1<<20
print({k:(round(v/M,1) if k.endswith('_b') or k=='bytes' else v) for k,v in st.items()}, '(byte fields in MiB)')

for k,v in top.items():
    v.sort(reverse=True); print(k, sum(x for x,_ in v)>>20, 'MiB'); [print('  ',x>>20,p[len(S):]) for x,p in v[:12]]
