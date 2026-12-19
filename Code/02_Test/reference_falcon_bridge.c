/* Test-only native Falcon key generation/signing, independent of MX/HS. */
#define main reference_falcon_verify
#include "verify_falcon.c"
#undef main
#include <string.h>
#include <sys/stat.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>

static int write_bytes(const char *path,const unsigned char *data,size_t size,int secret) {
    FILE *f=fopen(path,"wb");if(!f)return 0;
    if(secret&&fchmod(fileno(f),0600)){fclose(f);return 0;}
    int ok=fwrite(data,1,size,f)==size;return fclose(f)==0&&ok;
}
int main(int argc,char **argv) {
    unsigned char seed[48],*work=NULL,*sk=NULL,*message=NULL,*nonce=NULL;
    unsigned char pk[FALCON_PUBKEY_SIZE(9)],sig[FALCON_SIG_PADDED_SIZE(9)];
    shake256_context rng,hash;size_t sk_len=0,message_len=0,nonce_len=0,sig_len=sizeof(sig);int ok=0;
    if(argc==4&&!strcmp(argv[1],"keygen")) {
        sk_len=FALCON_PRIVKEY_SIZE(9);sk=malloc(sk_len);work=malloc(FALCON_TMPSIZE_KEYGEN(9));
        if(!sk||!work||RAND_priv_bytes(seed,sizeof(seed))<=0)goto end;
        shake256_init_prng_from_seed(&rng,seed,sizeof(seed));
        if(falcon_keygen_make(&rng,9,sk,sk_len,pk,sizeof(pk),work,FALCON_TMPSIZE_KEYGEN(9)))goto end;
        ok=write_bytes(argv[2],pk,sizeof(pk),0)&&write_bytes(argv[3],sk,sk_len,1);
    } else if((argc==5||argc==6)&&!strcmp(argv[1],"sign")) {
        sk=read_file(argv[2],&sk_len);message=read_file(argv[3],&message_len);work=malloc(FALCON_TMPSIZE_SIGNDYN(9));
        if(!sk||sk_len!=FALCON_PRIVKEY_SIZE(9)||!message||!work||RAND_priv_bytes(seed,sizeof(seed))<=0)goto end;
        shake256_init_prng_from_seed(&rng,seed,sizeof(seed));
        if(argc==6) {
            nonce=read_file(argv[5],&nonce_len);if(!nonce||nonce_len!=40)goto end;
            shake256_init(&hash);shake256_inject(&hash,nonce,nonce_len);shake256_inject(&hash,message,message_len);
            if(falcon_sign_dyn_finish(&rng,sig,&sig_len,FALCON_SIG_PADDED,sk,sk_len,&hash,nonce,work,FALCON_TMPSIZE_SIGNDYN(9)))goto end;
        } else if(falcon_sign_dyn(&rng,sig,&sig_len,FALCON_SIG_PADDED,sk,sk_len,message,message_len,work,FALCON_TMPSIZE_SIGNDYN(9)))goto end;
        ok=sig_len==sizeof(sig)&&write_bytes(argv[4],sig,sig_len,0);
    } else if(argc==4)return reference_falcon_verify(argc,argv);
    else {fprintf(stderr,"usage: keygen PK SK | sign SK MESSAGE SIGNATURE [NONCE40] | PK SIGNATURE MESSAGE\n");return 2;}
end:
    if(sk)OPENSSL_cleanse(sk,sk_len);OPENSSL_cleanse(seed,sizeof(seed));OPENSSL_cleanse(&rng,sizeof(rng));OPENSSL_cleanse(&hash,sizeof(hash));
    free(work);free(sk);free(message);free(nonce);return ok?0:2;
}
