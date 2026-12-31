"""Verifier. Never reads approval files."""
import sys,os,hashlib,time,struct,subprocess
from pathlib import Path

from policy import bind,load,need,u,parallel,public_row,table,G,Q
from projection import projection_table,fuse,pack,BOUND

def workers():return int(os.environ.get('WORKERS','1'))
def project(args):
    d,pre,j=args
    return projection_table(d[96:],pre+u(j,2))
def fused(args):
    th,prefix,j=args
    return fuse(th,prefix+u(j,2))
def assemble_public(p,base,rows,xc,kc,weights=None):
    prefix=base+xc+kc
    need(len(xc)==len(kc)==64*p.n,'commitments')
    start=time.monotonic()
    if weights is None:
        weights=parallel(project,[(d,base+xc,j) for j,(d,q) in enumerate(rows)],workers())
    checkpoint=time.monotonic()
    coeffs=parallel(fused,[(w,prefix,j) for j,w in enumerate(weights)],workers())
    end=time.monotonic()
    out=bytearray(hashlib.sha512(b'CLAPQ/JARA-SPFA/v1/119/'+prefix).digest())
    g=table(G)
    for j,(d,q) in enumerate(rows):
        out+=d[:208]+g+q+xc[64*j:64*j+64]+kc[64*j:64*j+64]+coeffs[j]
    need(len(out)==64+29814*p.n*8,'layout')
    print('projection_s',checkpoint-start,'fusion_s',end-checkpoint,'weight_s',end-start,file=sys.stderr)
    return prefix,bytes(out)
def parse(s,r,packet,policy):
    t=time.monotonic()
    p,h=bind(s,r)
    need(policy in ('quorum','partial-ok') and (policy=='partial-ok' or p.n>=p.threshold),'quorum')
    h=b'JSP1'+h[4:]
    a=len(h)+48*p.n;b=a+64*p.n;d=b+64*p.n
    need(packet.startswith(h) and 0<len(packet)-d-4==int.from_bytes(packet[d:d+4],'big'),'frame')
    c=packet[len(h):a]
    rows=parallel(public_row,[(p,i,c[j*48:j*48+48]) for j,i in enumerate(p.ids)],workers())
    _,pub=assemble_public(p,packet[:a],rows,packet[a:b],packet[b:d])
    print('public_s',time.monotonic()-t,file=sys.stderr)
    return p,pub,packet[d+4:]
def engine(mode,n,kind,public,tail):
    r=subprocess.run([os.environ.get('ENGINE',str(Path(__file__).resolve().parent/'build/engine')),mode,str(n),kind,'119'],input=public+tail,stdout=subprocess.PIPE)
    need(r.returncode==0,'engine '+mode)
    return r.stdout
