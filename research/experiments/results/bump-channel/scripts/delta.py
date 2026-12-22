import sys,re
txt=open(sys.argv[1]).read()
blocks={}
for b in txt.split('### ')[1:]:
    head=b.split('\n',1)[0]; n,s=head.split()[:2]
    rows={}
    for l in b.splitlines():
        m=re.match(r'^(file|file-mask|cdc16|cdc16-mask|cdc64|cdc64-mask)\s+\d+\s+\d+\s+([\d.]+)\s+[\d.]+\s+([\d.]+)',l)
        if m: rows[m[1]]=(float(m[2]),float(m[3]))
    lg=re.search(r'logical file bytes: ([\d.]+) GiB',b)
    blocks[(n,s)]=(rows,float(lg[1]) if lg else 0)
for n in dict.fromkeys(k[0] for k in blocks):
    A,_=blocks[(n,'A')]; U,_=blocks[(n,'AuB')]; N,lgn=blocks[(n,'new')]
    print(f"== {n}: new-paths logical {lgn*1024:.0f} MiB")
    print(f"{'strategy':11} {'delta raw':>10} {'delta zstd':>11} {'new-only raw':>13} {'new-only zstd':>14}")
    for s in A:
        print(f"{s:11} {U[s][0]-A[s][0]:10.1f} {U[s][1]-A[s][1]:11.1f} {N[s][0]:13.1f} {N[s][1]:14.1f}")
