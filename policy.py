"""Canonical joint policy, key expansion and public arithmetic."""
import hashlib, json, struct
from pathlib import Path
from functools import lru_cache

sha=lambda b:hashlib.sha256(b).digest()
def need(ok,reason):
    if not ok:raise ValueError(reason)
def u(x,n):
    need(type(x) is int and 0<=x<(1<<(8*n)),'integer')
    return x.to_bytes(n,'big')
def octets(a,n=None):
    need(type(a) is list and (n is None or len(a)==n) and all(type(v) is int and 0<=v<=255 for v in a),'byte encoding')
    return bytes(a)

def load(p):
    def unique(pairs):
        d=dict(pairs);need(len(d)==len(pairs),'duplicate JSON key');return d
    return json.loads(Path(p).read_bytes(),object_pairs_hook=unique)
class Policy:
    def __init__(self,s,reg):
        need(set(s)=={'mode','signers','epoch','registry_digest','threshold','consensus_message'} and s['mode']=='joint','statement')
        need(type(reg) is list and len(reg)==100 and s['threshold']==67,'policy')
        entries=[];self.keys={}
        for j,item in enumerate(reg,1):
            need(set(item)=={'id','ecdsa_key','mldsa_key'} and item['id']==j,'ordered registry')
            q=octets(item['ecdsa_key'],33);pk=octets(item['mldsa_key'],1952)
            need(q[0] in (2,3),'SEC1')
            entries.append(u(item['id'],2)+q+pk);self.keys[j]=(q,pk)
        for k in (0,1):need(len({pair[k] for pair in self.keys.values()})==100,'reused key')
        rd=sha(b'CLAPQ/JRA-P/registry/v1\0'+u(len(entries),2)+b''.join(entries))
        need(rd==octets(s['registry_digest'],32),'registry binding')
        ids=s['signers'];need(type(ids) is list and 1<=len(ids)<=100 and all(type(j) is int and j in self.keys for j in ids)
                              and ids==sorted(set(ids)),'signers')
        m=octets(s['consensus_message'])
        self.msg=b'CLAPQ/JRA-P/v1\0'+u(s['epoch'],8)+u(s['threshold'],2)+rd+u(len(m),4)+m
        need(len(self.msg)<=65535,'harness message limit')
        self.ids=ids;self.n=len(ids);self.threshold=s['threshold']
        self.bitmap=u(sum(1<<(j-1) for j in ids),13)

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
Q = 8380417
HEADER = struct.Struct(">4sH13s32s")

def decode_key(key):
    x = int.from_bytes(key[1:], "big")
    y2 = (x**3 + 7) % P
    y = pow(y2, (P+1)//4, P)
    need(x < P and y*y % P == y2, "invalid public point")
    if y % 2 != key[0] % 2:
        y = P-y
    return x, y


def sample(seed, amount, matrix=False):
    # Extend the XOF prefix on demand. Never truncate rejection sampling.
    size = 1024
    while True:
        data = (hashlib.shake_128 if matrix else hashlib.shake_256)(seed).digest(size)
        if matrix:
            poly = []
            for j in range(0, size-2, 3):
                v = int.from_bytes(data[j:j+3], "little") & 0x7fffff
                if v < Q:
                    poly.append(v)
                    if len(poly) == amount:
                        return poly
        else:
            signs = int.from_bytes(data[:8], "little")
            pos = 8
            c = [0]*256
            for j in range(256-amount, 256):
                while pos < size and data[pos] > j:
                    pos += 1
                if pos == size:
                    break
                index = data[pos]
                pos += 1
                c[j] = c[index]
                c[index] = 1-2*(signs & 1)
                signs >>= 1
            else:
                return c
        size *= 2


def unpack(data, width, count):
    value = int.from_bytes(data, "little")
    return [(value >> (width*i)) & ((1 << width)-1) for i in range(count)]


def derived(policy, identity, challenge):
    key, pk = policy.keys[identity]
    x, y = decode_key(key)
    e = int.from_bytes(sha(policy.msg), "big") % N
    tr = hashlib.shake_256(pk).digest(64)
    mu = hashlib.shake_256(tr + bytes(2) + policy.msg).digest(64)
    a = []
    for row in range(6):
        for col in range(5):
            a.extend(sample(pk[:32]+bytes([col,row]), 256, True))
    c = sample(challenge, 49)
    terms = [(j, s) for j,s in enumerate(c) if s]
    t1 = unpack(pk[32:], 10, 1536)
    t = []
    for row in range(6):
        v = t1[256*row:256*(row+1)]
        # X^256 = -1. Negative Python indexes implement the wrapped location.
        for j in range(256):
            t.append(8192*sum(s*v[j-k]*(1 if j >= k else -1) for k,s in terms) % Q)
    return (b"".join(v.to_bytes(32,"little") for v in (x,y,e))
            + mu + challenge + struct.pack("<9216Q", *a, *t))


def statement(expected, registry):
    policy = Policy(expected, registry)
    need(type(expected["threshold"]) is int and 0 < len(expected["consensus_message"]) <= 4096, "statement")
    need(all(type(item["id"]) is int for item in registry), "registry ID")
    header = HEADER.pack(b"JSP1",policy.n,policy.bitmap,sha(policy.msg))
    return policy, header

G=(0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
   0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

def add(p,q):
    if p is None:return q
    if q is None:return p
    x,y=p
    a,b=q
    if a==x and (y+b)%P==0:return None
    slope=(3*x*x*pow(2*y,-1,P) if x==a else (b-y)*pow(a-x,-1,P))%P
    u=(slope*slope-x-a)%P
    return u,(slope*(x-u)-y)%P

@lru_cache(maxsize=102)
def table(point):
    x,y=point
    need(0<=x<P and 0<=y<P and (y*y-x**3-7)%P==0,'point')
    out=bytearray()
    for j in range(64):
        q=None
        for d in range(16):
            if not d:out+=bytes(64)+bytes([255])*8
            else:out+=q[0].to_bytes(32,'little')+q[1].to_bytes(32,'little')+bytes(8)
            q=add(q,point)
        point=q
    return bytes(out)

def parallel(f,arguments,threads):
    if threads<2 or len(arguments)<2:return list(map(f,arguments))
    import multiprocessing as mp
    with mp.get_context('fork').Pool(min(threads,len(arguments))) as pool:
        return pool.map(f,arguments,chunksize=1)

def public_row(args):
    p,i,c=args
    a=derived(p,i,c)
    return a,table(decode_key(p.keys[i][0]))


def bind(s,r):
    p,h=statement(s,r)
    need(1<=p.n<=67,"profile")
    return p,h
