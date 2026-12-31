"""Joint witness preparation and proof generation."""
from jsp_public import *
from linear import apply
from policy import N, unpack

V=Path.cwd()
def witness(vote):
    ec = bytes(vote["ecdsa_signature"])
    ml = bytes(vote["mldsa_signature"])
    need(len(ec)==64 and len(ml)==3309, "signature length")
    need(0<int.from_bytes(ec[:32],"big")<N and 0<int.from_bytes(ec[32:],"big")<=N//2,"scalar")
    z = [1048379-i for i in unpack(ml[48:3248],20,1280)]
    need(all(0<=v<=1048182 for v in z),"norm")
    tail=ml[3248:]
    hints=[0]*1536
    start=0
    for row,end in enumerate(tail[55:]):
        need(start<=end<=55,"hint end")
        indices=list(tail[start:end])
        need(indices==sorted(set(indices)),"hint order")
        for j in indices:
            hints[row*256+j]=1
        start=end
    need(not any(tail[start:55]),"hint padding")
    return ec[:32][::-1]+ec[32:][::-1]+struct.pack("<2816Q",*z,*hints)

def fixture(n):
    s=load(V/'statement.json')
    s['signers']=s['signers'][:n]
    r=load(V/'registry.json')
    p,h=bind(s,r)
    a=(V/'approvals.bin').read_bytes()
    need(len(a) in (3373*67,3373*n) and n==p.n,'length')
    votes=[a[j*3373:(j+1)*3373] for j in range(n)]
    body=bytearray(u(n,1)+u(len(p.msg),2)+p.msg)
    for i,sig in zip(p.ids,votes):
        ec,ml=p.keys[i]
        body+=ec+sig[:64]+ml+sig[64:]
    subprocess.run([str(Path(__file__).resolve().parent/'build/standard')],input=body,check=True)
    return p,h,votes
def derive(args):
    p,i,sig=args
    d,q=public_row((p,i,sig[64:112]))
    a=struct.unpack_from('<9216Q',d,208)
    x=witness(dict(ecdsa_signature=sig[:64],mldsa_signature=sig[64:]))
    z=struct.unpack_from('<1280Q',x,64)
    _,_,az=apply(a[:7680],[v-524091 for v in z])
    return (d,q),x+pack([(v-t)%Q for v,t in zip(az,a[7680:])])
def commitment(x):
    words=[]
    for part,bits in [(x[8:1288],20),(x[1288:2824],1),(x[2824:],23)]:
        size=64//bits
        words.extend(sum(t<<(bits*j) for j,t in enumerate(part[i:i+size])) for i in range(0,len(part),size))
    return hashlib.shake_256(b'JSPF-X01'+pack(x[:8]+words)).digest(64)
def proj_input(args):
    d,pre,j,x,invalid=args
    t=project((d,pre,j))
    val=x[8:1288]+x[2824:]+[1];ks=[]
    for row in t:
        k,rem=divmod(sum(map(int.__mul__,row,val)),Q)
        need((invalid or rem==0) and k<=BOUND,'projection')
        ks.append(k)
    return t,ks
def assemble(n,mutation=''):
    p,h,votes=fixture(n)
    if mutation in ('bad-ec','bad-ml','bad-pair'):
        alt=(V/'other-message.bin').read_bytes()
        votes[0]={'bad-ec':alt[:64]+votes[0][64:],'bad-ml':votes[0][:64]+alt[64:],'bad-pair':alt}[mutation]
    c=b''.join(sig[64:112] for sig in votes)
    a=time.monotonic()
    parts=parallel(derive,[(p,i,sig) for i,sig in zip(p.ids,votes)],workers())
    rows=[d for d,x in parts]
    print('derive_s',time.monotonic()-a,file=sys.stderr)
    xs=[list(struct.unpack('<4360Q',x)) for _,x in parts]
    if mutation=='swap-ec':xs[0][:8]=xs[1][:8]
    if mutation=='swap-ml':xs[0][8:]=xs[1][8:]
    if mutation=='swap-pair':xs[0]=xs[1][:]
    if mutation=='zero-r':xs[0][:4]=[0]*4
    if mutation=='zero-s':xs[0][4:8]=[0]*4
    if mutation=='high-s':xs[0][4:8]=[2**64-1]*4
    if mutation=='response':xs[0][8]^=1
    if mutation=='norm':xs[0][8]=1048183
    if mutation=='output':xs[0][2824]^=1
    if mutation=='noncanonical':xs[0][2824]=Q
    if mutation=='hint':xs[0][1288]=2
    if mutation=='hint-budget':xs[0][1288:1344]=[1]*56
    base=b'JSP1'+h[4:]+c
    start=time.monotonic()
    xc=b''.join(map(commitment,xs))
    mid=time.monotonic()
    pairs=parallel(proj_input,[(d,base+xc,j,x,bool(mutation)) for j,((d,q),x) in enumerate(zip(rows,xs))],workers())
    th=[t for t,k in pairs];ks=[k for t,k in pairs]
    if mutation=='quotient':ks[0][0]^=1
    if mutation=='overflow':ks[0][0]=BOUND+1
    kc=b''.join(hashlib.shake_256(b'JSPF-K01'+xc[64*j:64*j+64]+pack(k)).digest(64) for j,k in enumerate(ks))
    print('x_commit_s',mid-start,'projections_and_quotients_s',time.monotonic()-mid,file=sys.stderr)
    prefix,pub=assemble_public(p,base,rows,xc,kc,th)
    if mutation=='late-ec':xs[0][0]^=1
    if mutation=='late-response':xs[0][8]^=1
    if mutation=='late-quotient':ks[0][0]^=1
    return prefix,pub,b''.join(pack(x+k) for x,k in zip(xs,ks))
