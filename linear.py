Q=8380417
def schedule(inverse):
    k=256 if inverse else 0
    for stage in range(8):
        d=1<<stage if inverse else 128>>stage
        for i in range(0,256,d*2):
            k+= -1 if inverse else 1
            z=pow(1753,int(f'{k:08b}'[::-1],2),Q)
            yield i,d,(-z%Q if inverse else z)
stages=[list(schedule(i)) for i in [False,True]]
def ntt(a,inverse=False,transpose=False):
    a=list(a)
    for i,d,z in (reversed(stages[inverse]) if transpose else stages[inverse]):
        for j in range(i,i+d):
            x,y=a[j],a[j+d]
            if inverse!=transpose:
                a[j],a[j+d]=(x+y)%Q,((x-y)*z)%Q
            else:
                a[j],a[j+d]=(x+z*y)%Q,(x-z*y)%Q
    return [v*8347681%Q for v in a] if inverse else a

def blocks(x):
    return [x[j:j+256] for j in range(0,len(x),256)]
def apply(matrix,z):
    f=sum([ntt(a) for a in blocks(z)],[])
    y=[sum(matrix[(5*i+l)*256+j]*f[l*256+j] for l in range(5))%Q for i in range(6) for j in range(256)]
    return f,y,sum([ntt(a,True) for a in blocks(y)],[])
