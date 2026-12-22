import json,sys,re
a,b,new=sys.argv[1],sys.argv[2],sys.argv[3]
ca=json.load(open(a)); cb=json.load(open(b))
newp=[l.strip() for l in open(new) if l.strip()]
nm=lambda p:p.split('/')[-1][33:]
anames={nm(p) for p in ca}
# name without version: strip from first '-<digit>'
base=lambda n: re.split(r'-(?=\d)',n,1)[0]
abases={base(nm(p)) for p in ca}
rb=[p for p in newp if nm(p) in anames]
vc=[p for p in newp if nm(p) not in anames and base(nm(p)) in abases]
nw=[p for p in newp if nm(p) not in anames and base(nm(p)) not in abases]
M=1<<20
def s(ps,f): return sum(cb[p][f] for p in ps)/M
print(f"new paths {len(newp)}: same-name-version rebuilds {len(rb)}, version changes {len(vc)}, other/new names {len(nw)}")
for lab,ps in (("all",newp),("rebuilds",rb),("version",vc),("other",nw)):
    print(f"  {lab:9s} n={len(ps):4d} narSize={s(ps,'narSize'):9.1f} MiB  FileSize(download)={s(ps,'downloadSize'):8.1f} MiB")
print("  A closure: paths=%d nar=%.1f MiB dl=%.1f MiB"%(len(ca),sum(v['narSize'] for v in ca.values())/M,sum(v['downloadSize'] for v in ca.values())/M))
print("  B closure: paths=%d nar=%.1f MiB dl=%.1f MiB"%(len(cb),sum(v['narSize'] for v in cb.values())/M,sum(v['downloadSize'] for v in cb.values())/M))
print("  version changes:", ", ".join(sorted(nm(p) for p in vc)))
print("  other:", ", ".join(sorted(nm(p) for p in nw)))
