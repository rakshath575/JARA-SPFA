#define _GNU_SOURCE
#include <sys/mman.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <stdatomic.h>
#include <time.h>
#include <errno.h>
#include <string.h>

// Only global Rust requests >= 1 MiB and alignment <= 4096 arrive here.
// Use a separate Linux unnamed inode for each allocation. Last munmap frees it.
static _Atomic size_t live, peak;
static void event(char op, void *p, size_t n) {
    char line[192];
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC,&t);
    size_t bytes=(op=='+')?atomic_fetch_add(&live,n)+n:atomic_fetch_sub(&live,n)-n;
    size_t hi=atomic_load(&peak);
    while(hi<bytes && !atomic_compare_exchange_weak(&peak,&hi,bytes)) {}
    int l=snprintf(line,sizeof line,"map %ld.%09ld %c %p %zu %zu %zu\n",
        (long)t.tv_sec,t.tv_nsec,op,p,n,bytes,atomic_load(&peak));
    if(l>0 && (size_t)l<sizeof line) (void)write(2,line,l);
}
void *jsp_map(size_t n) {
    const char *dir=getenv("JSP_SCRATCH");
    int fd=-1, flags=MAP_PRIVATE|MAP_ANONYMOUS;
    if(dir && *dir && !(getenv("SMALL_RAM") && n<=33554432)) {
        fd=open(dir,O_TMPFILE|O_RDWR|O_CLOEXEC,0600);
        if(fd<0) {perror("open anonymous scratch");return NULL;}
        if(ftruncate(fd,(off_t)n)) {perror("size scratch");close(fd);return NULL;}
        flags=MAP_SHARED;
    }
    void *p=mmap(NULL,n,PROT_READ|PROT_WRITE,flags,fd,0);
    if(fd>=0)close(fd);
    if(p==MAP_FAILED) {perror("mmap");return NULL;}
    event('+',p,n);
    return p;
}
void jsp_unmap(void *p,size_t n) {
    event('-',p,n);
    if(munmap(p,n))_exit(121);
}
