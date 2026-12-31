import hashlib, struct
from policy import Q, need, u
from linear import ntt, blocks

F=2**255-19
BOUND=14213990240
def pack(a):return struct.pack('<%dQ'%len(a),*a)

def draw(label,seed,mod,n,off=False):
    width=(mod.bit_length()+7)//8
    mask=(1<<mod.bit_length())-1
    ar=[];counter=0
    while len(ar)<n:
        v=int.from_bytes(hashlib.shake_256(b'CLAPQ/SPFA/v1/'+label+b'\0'+seed+u(counter,4)).digest(width),'little')&mask
        counter+=1
        if v<mod and (not off or pow(v,256,Q)!=Q-1):ar.append(v)
    return ar
def challenges(prefix):
    for t in range(18):
        seed=prefix+bytes([t])
        yield draw(b'point',seed,Q,1,True)[0],draw(b'rows',seed,Q,6)
def project(a,t,r,rho):
    powers=[pow(r,i,Q) for i in range(256)]
    wrap=(powers[-1]*r+1)%Q
    need(wrap!=0,'off domain')
    z=[]
    for col in range(5):
        combined=[sum(v*w for v,w in zip(slot,rho))%Q for slot in zip(*a[col::5])]
        k=sum(x*y for x,y in zip(powers,combined))%Q
        z.append(k)
        for top in combined[:0:-1]:
            k=(r*k-wrap*top)%Q
            z.append(k)
    w=[-h*p%Q for h in rho for p in powers]
    return z+w+[(sum(x*y for x,y in zip(t,w))-524091*sum(z))%Q]
def projection_table(data,pre):
    raw=struct.unpack_from('<9216Q',data,112)
    a=[ntt(l,True) for l in blocks(raw[:7680])]
    return [project(a,raw[7680:],r,rho) for r,rho in challenges(pre)]
def fuse(table,prefix):
    lam=draw(b'fusion',prefix,F,18)
    coefs=[sum(a*b for a,b in zip(col,lam))%F for col in zip(*table)]
    coefs.extend(-Q*v%F for v in lam)
    need(len(coefs)==2835,'dimension')
    return b''.join(v.to_bytes(32,'little') for v in coefs)
