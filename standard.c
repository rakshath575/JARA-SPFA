// Independent signature checks on the original encodings using OpenSSL 3.5.
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#define REQUIRE(expr) do { if (!(expr)) {fprintf(stderr,"standard verification failed line %d\n",__LINE__);exit(1);} } while(0)
static void read_exact(unsigned char *p,size_t n){ REQUIRE(fread(p,1,n,stdin)==n); }
int main(void){
    unsigned char head[3],m[65535],digest[32],q[33],sig[64],pk[1952],ml[3309];
    read_exact(head,3);
    size_t len=256*head[1]+head[2];
    read_exact(m,len);
    REQUIRE(SHA256(m,len,digest));
    for(int i=0;i<head[0];i++){
        read_exact(q,33);
        read_exact(sig,64);
        read_exact(pk,1952);
        read_exact(ml,3309);
        EC_KEY *key=EC_KEY_new_by_curve_name(NID_secp256k1);
        ECDSA_SIG *s=ECDSA_SIG_new();
        REQUIRE(key && s && EC_KEY_oct2key(key,q,33,NULL) && EC_KEY_check_key(key));
        REQUIRE(ECDSA_SIG_set0(s,BN_bin2bn(sig,32,NULL),BN_bin2bn(sig+32,32,NULL)));
        REQUIRE(ECDSA_do_verify(digest,32,s,key)==1);
        EC_KEY_free(key);
        ECDSA_SIG_free(s);
        EVP_MD_CTX *md=EVP_MD_CTX_new();
        EVP_PKEY *pub=EVP_PKEY_new_raw_public_key_ex(NULL,"ML-DSA-65",NULL,pk,1952);
        REQUIRE(md && pub && EVP_DigestVerifyInit(md,NULL,NULL,NULL,pub)==1);
        REQUIRE(EVP_DigestVerify(md,ml,3309,m,len)==1);
        EVP_PKEY_free(pub);
        EVP_MD_CTX_free(md);
    }
    REQUIRE(getchar()==EOF);
    fprintf(stderr,"OpenSSL verified %d pairs\n",head[0]);
}
