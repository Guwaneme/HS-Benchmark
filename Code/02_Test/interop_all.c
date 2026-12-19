/* Test-only public-vector bridge for every matrix position. */
#include "experiment_matrix.h"
#include "hybrid_support.h"
#include <sys/stat.h>
#include <errno.h>
#include <unistd.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

static void save(const char *dir,const char *name,HS_VIEW v) {
    char p[2048];int n=snprintf(p,sizeof(p),"%s/%s",dir,name);REQUIRE(n>0&&(size_t)n<sizeof(p));
    FILE *f=fopen(p,"wb");REQUIRE(f);REQUIRE(fwrite(v.data,1,v.len,f)==v.len);REQUIRE(!fclose(f));
}
static HS_BUFFER load(const char *dir,const char *name) {
    char p[2048];HS_BUFFER b={0};int n=snprintf(p,sizeof(p),"%s/%s",dir,name);REQUIRE(n>0&&(size_t)n<sizeof(p));
    FILE *f=fopen(p,"rb");REQUIRE(f);REQUIRE(!fseek(f,0,SEEK_END));long len=ftell(f);REQUIRE(len>=0&&len<20000000);rewind(f);
    b.data=OPENSSL_malloc(len?(size_t)len:1);b.len=(size_t)len;REQUIRE(b.data);REQUIRE(fread(b.data,1,b.len,f)==b.len);REQUIRE(!fclose(f));return b;
}
/* Explicit TEST-ONLY ACVP entry point. No deterministic/test-entropy option is
 * exposed by the production MX APIs or benchmark executable. Expected answers
 * are supplied by the pinned NIST sample repository, never generated here. */
static HS_BUFFER acvp_optional(const char *dir,const char *name) {
    char p[2048];int n=snprintf(p,sizeof(p),"%s/%s",dir,name);REQUIRE(n>0&&(size_t)n<sizeof(p));
    if(access(p,F_OK)==0)return load(dir,name);
    REQUIRE(errno==ENOENT);HS_BUFFER b={OPENSSL_zalloc(1),0};REQUIRE(b.data);return b;
}
static void acvp_clear(HS_BUFFER *b) {OPENSSL_clear_free(b->data,b->len?b->len:1);b->data=NULL;b->len=0;}
static int acvp(int argc,char **argv) {
    REQUIRE(argc==6);const char *alg=argv[2],*op=argv[3],*variant=argv[4],*dir=argv[5];
    int ml=!strcmp(alg,"ML-DSA-44"),rsa=!strcmp(alg,"RSA-PSS"),ec=!strcmp(alg,"ECDSA-P256");REQUIRE(ml||rsa||ec);
    int keygen=!strcmp(op,"keygen"),signing=!strcmp(op,"siggen"),verifying=!strcmp(op,"sigver"),keyver=!strcmp(op,"keyver");REQUIRE(keygen||signing||verifying||keyver);
    REQUIRE(ml?(!strcmp(variant,"pure")||!strcmp(variant,"raw")||!strcmp(variant,"mu")):!strcmp(variant,"pure"));
    if(keygen)REQUIRE(ml&&!strcmp(variant,"pure"));
    HS_BUFFER material=load(dir,"key.bin"),message=acvp_optional(dir,"message.bin"),context=acvp_optional(dir,"context.bin"),rnd=acvp_optional(dir,"rnd.bin"),sig=acvp_optional(dir,"signature.bin"),result={0};
    EVP_PKEY *key=NULL;EVP_PKEY_CTX *from=NULL,*pctx=NULL;EVP_MD_CTX *md=NULL;int accepted=0;
    if(ml){
        const char *param=keygen?OSSL_PKEY_PARAM_ML_DSA_SEED:signing?OSSL_PKEY_PARAM_PRIV_KEY:OSSL_PKEY_PARAM_PUB_KEY;
        OSSL_PARAM params[]={OSSL_PARAM_construct_octet_string(param,material.data,material.len),OSSL_PARAM_construct_end()};
        from=EVP_PKEY_CTX_new_from_name(NULL,alg,NULL);REQUIRE(from&&EVP_PKEY_fromdata_init(from)>0);
        accepted=EVP_PKEY_fromdata(from,&key,keygen||signing?EVP_PKEY_KEYPAIR:EVP_PKEY_PUBLIC_KEY,params)>0;
    }else{
        const unsigned char *p=material.data;key=d2i_PUBKEY(NULL,&p,(long)material.len);accepted=key&&p==material.data+material.len;
        if(accepted)REQUIRE(EVP_PKEY_is_a(key,rsa?"RSA":"EC"));
    }
    if(keygen){
        REQUIRE(ml&&accepted);unsigned char pk[1312],sk[2560];size_t pn=sizeof(pk),sn=sizeof(sk);
        REQUIRE(EVP_PKEY_get_octet_string_param(key,OSSL_PKEY_PARAM_PUB_KEY,pk,sizeof(pk),&pn)&&pn==sizeof(pk));
        REQUIRE(EVP_PKEY_get_octet_string_param(key,OSSL_PKEY_PARAM_PRIV_KEY,sk,sizeof(sk),&sn)&&sn==sizeof(sk));
        save(dir,"out.pk",hs_view(pk,pn));save(dir,"out.sk",hs_view(sk,sn));OPENSSL_cleanse(sk,sizeof(sk));
    }else if(keyver){
        REQUIRE(ec);if(accepted){pctx=EVP_PKEY_CTX_new_from_pkey(NULL,key,NULL);accepted=pctx&&EVP_PKEY_public_check(pctx)==1;}
    }else if(accepted){
        md=EVP_MD_CTX_new();REQUIRE(md);
        if(ml){
            int encode=!strcmp(variant,"pure"),mu=!strcmp(variant,"mu"),det=rnd.len==0;REQUIRE(encode||mu||!strcmp(variant,"raw"));
            REQUIRE(context.len<=255&&(!mu||message.len==64)&&(!rnd.len||rnd.len==32));
            OSSL_PARAM params[6];size_t at=0;
            params[at++]=OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_MESSAGE_ENCODING,&encode);
            params[at++]=OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_MU,&mu);
            params[at++]=OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,context.data,context.len);
            if(signing){params[at++]=OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC,&det);
                if(rnd.len)params[at++]=OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_TEST_ENTROPY,rnd.data,rnd.len);}
            params[at]=OSSL_PARAM_construct_end();
            REQUIRE((signing?EVP_DigestSignInit_ex(md,&pctx,NULL,NULL,NULL,key,params):EVP_DigestVerifyInit_ex(md,&pctx,NULL,NULL,NULL,key,params))>0);
        }else{
            REQUIRE(verifying);REQUIRE(EVP_DigestVerifyInit_ex(md,&pctx,"SHA256",NULL,NULL,key,NULL)>0);
            if(rsa)REQUIRE(EVP_PKEY_CTX_set_rsa_padding(pctx,RSA_PKCS1_PSS_PADDING)>0&&EVP_PKEY_CTX_set_rsa_mgf1_md(pctx,EVP_sha256())>0&&EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx,32)>0);
        }
        if(signing){result.len=2420;result.data=OPENSSL_malloc(result.len);REQUIRE(result.data);
            REQUIRE(EVP_DigestSign(md,result.data,&result.len,message.data,message.len)>0&&result.len==2420);save(dir,"out.signature",hs_buffer_view(&result));}
        else accepted=EVP_DigestVerify(md,sig.data,sig.len,message.data,message.len)==1;
    }else REQUIRE(!signing);
    unsigned char answer=(unsigned char)(accepted?'1':'0');save(dir,"out.accepted",hs_view(&answer,1));
    EVP_MD_CTX_free(md);EVP_PKEY_CTX_free(from);if(keyver)EVP_PKEY_CTX_free(pctx);EVP_PKEY_free(key);
    acvp_clear(&material);acvp_clear(&rnd);hs_buffer_free(&message);hs_buffer_free(&context);hs_buffer_free(&sig);hs_buffer_free(&result);ERR_clear_error();return 0;
}
int main(int argc,char **argv) {
    if(argc>1&&!strcmp(argv[1],"--acvp"))return acvp(argc,argv);
    REQUIRE(argc==5||argc==6);REQUIRE(strlen(argv[2])==1&&argv[2][0]>='A'&&argv[2][0]<='F');
    unsigned mode;
    if(!strcmp(argv[3],"concat"))mode=0;
    else if(!strcmp(argv[3],"nested"))mode=1;
    else if(!strcmp(argv[3],"fused"))mode=2;
    else if(!strcmp(argv[3],"weak"))mode=3;
    else{fprintf(stderr,"unknown matrix mode: %s\n",argv[3]);return 2;}
    const MX_CASE *s=mx_case((unsigned)(argv[2][0]-'A'),mode);REQUIRE(s&&s->available);
    const char *dir=argv[4];MX_KEY *key=NULL,*receiver=NULL;
    HS_BUFFER pk={0},sig={0},m={0},ctx={0},app={0},input={0},stored={0};
    if(!strcmp(argv[1],"generate")) {
        REQUIRE(argc==6);char *end=NULL;unsigned long size=strtoul(argv[5],&end,10);REQUIRE(end&&!*end&&size<=HS_MAX_MESSAGE_BYTES);
        REQUIRE(mkdir(dir,0700)==0||errno==EEXIST);m.data=OPENSSL_malloc(size?size:1);m.len=size;REQUIRE(m.data);
        for(size_t i=0;i<m.len;i++)m.data[i]=(unsigned char)(37*i+size);
        unsigned char c[]={0,255,1},a[]={105,0,100};
        REQUIRE(mx_keygen(s,&key)&&mx_public_encode(key,&pk));REQUIRE(mx_public_decode(s,hs_buffer_view(&pk),&receiver));
        REQUIRE(mx_sign(key,hs_buffer_view(&m),hs_view(c,sizeof(c)),hs_view(a,sizeof(a)),&sig));
        REQUIRE(mx_verify(receiver,hs_buffer_view(&m),hs_view(c,sizeof(c)),hs_view(a,sizeof(a)),hs_buffer_view(&sig)));
        REQUIRE(mx_input(receiver,hs_buffer_view(&m),hs_view(c,sizeof(c)),hs_view(a,sizeof(a)),&input));
        save(dir,"pk.bin",hs_buffer_view(&pk));save(dir,"sig.bin",hs_buffer_view(&sig));save(dir,"message.bin",hs_buffer_view(&m));
        save(dir,"context.bin",hs_view(c,sizeof(c)));save(dir,"app.bin",hs_view(a,sizeof(a)));save(dir,"input.bin",hs_buffer_view(&input));
    } else {
        REQUIRE(argc==5&&!strcmp(argv[1],"verify"));pk=load(dir,"pk.bin");sig=load(dir,"sig.bin");m=load(dir,"message.bin");ctx=load(dir,"context.bin");app=load(dir,"app.bin");stored=load(dir,"input.bin");
        if(!mx_public_decode(s,hs_buffer_view(&pk),&receiver)||!mx_input(receiver,hs_buffer_view(&m),hs_buffer_view(&ctx),hs_buffer_view(&app),&input)||
           input.len!=stored.len||memcmp(input.data,stored.data,input.len)||!mx_verify(receiver,hs_buffer_view(&m),hs_buffer_view(&ctx),hs_buffer_view(&app),hs_buffer_view(&sig)))return 1;
    }
    mx_key_free(receiver);mx_key_free(key);hs_buffer_free(&pk);hs_buffer_free(&sig);hs_buffer_free(&m);hs_buffer_free(&ctx);hs_buffer_free(&app);hs_buffer_free(&input);hs_buffer_free(&stored);
    return 0;
}
