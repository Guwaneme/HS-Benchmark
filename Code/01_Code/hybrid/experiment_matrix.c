#include "experiment_matrix.h"
#include "ec_internal.h"
#include "../vendor/falcon/falcon.h"
#include "../vendor/falcon/inner.h"
#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <unistd.h>
#include <sys/stat.h>
#include <signal.h>
#include <pthread.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/core_names.h>
#include <openssl/params.h>

#define FPK FALCON_PUBKEY_SIZE(9)
#define FSK FALCON_PRIVKEY_SIZE(9)
#define FSIG FALCON_SIG_PADDED_SIZE(9)
#define FWORK FALCON_TMPSIZE_SIGNDYN(9)
struct mx_key {
    const MX_CASE *spec;
    EVP_PKEY *t, *q;
    unsigned char fpk[FPK], *fsk;
    HS_BUFFER encoded;
    HS_PUBLIC_KEY hp;
    HS_SECRET_KEY hs;
    int has_secret;
};
struct mx_key_snapshot {
    const MX_CASE *spec;
    int has_secret;
    HS_BUFFER traditional, public_quantum, secret_quantum;
};
static _Thread_local const char *error_text = "no error";
static int fail(const char *s) { error_text=s; return 0; }
const char *mx_error(void) { return error_text; }
static MX_CASE cases[18];
/* Separate suite/domain from strong nesting; not a seventh algorithm pair. */
static const MX_CASE weak_a = {
    0, 3, 0x10000003u, "RSA-PSS-3072+ML-DSA-44", "weak",
    "weak-nesting", "https://www.douglas.stebila.ca/files/research/papers/PQCrypto-BHMS17-full.pdf",
    "appendix-B-local-profile", 1
};
/* Fixed immutable registry, constructed once by the caller before worker threads.
 * The experiment programs use one process/thread. */
const MX_CASE *mx_case(unsigned pair,unsigned mode) {
    static const char *pairs[]={"RSA-PSS-3072+ML-DSA-44","RSA-PSS-3072+Falcon-512","ECDSA-P256+ML-DSA-44","ECDSA-P256+Falcon-512","EC-Schnorr-P256+ML-DSA-44","EC-Schnorr-P256+Falcon-512"};
    static const char *modes[]={"concat","nested","fused"};
    static const char *fused[]={"Bird-of-Prey-3","Bird-of-Prey-3","Silithium-DGR/ECDSA-Theorem7","Kwon-2024-randomness-merge","Silithium-DGR/Schnorr-Corollary2","Bird-of-Prey-2/Figure6-direct"};
    static const char *sources[]={"https://eprint.iacr.org/2025/1844","https://eprint.iacr.org/2025/1844","https://eprint.iacr.org/2025/2059","https://doi.org/10.1109/ACCESS.2024.3374645","https://eprint.iacr.org/2025/2059","https://eprint.iacr.org/2025/1844"};
    MX_CASE *s;
    if(pair==0&&mode==3)return &weak_a;
    if(pair>=6||mode>=3)return NULL;
    s=&cases[pair*3+mode];
    if(!s->id) {
        s->pair=pair;s->mode=mode;s->id=0x10000000u+pair*16+mode;
        s->pair_name=pairs[pair];s->mode_name=modes[mode];s->available=1;
        s->construction=mode==2?fused[pair]:mode==1?"strong-nesting":"parallel-concatenation";
        s->source=mode==2?sources[pair]:"https://www.douglas.stebila.ca/files/research/papers/PQCrypto-BHMS17-full.pdf";
        s->status=pair==5&&mode==2?"figure6-direct-message-hash-local-profile":"published-construction-local-profile";
    }
    return s;
}
/* Figure 10 is the SAME hybrid algorithm in Theorem 7 (ECDSA components)
 * and Corollary 2 (EC-Schnorr components). The internal response is Schnorr-
 * type in both; C/fused does not call a standard ECDSA.Sign algorithm. */
static int silithium(const MX_CASE *s) {return s->mode==2&&(s->pair==2||s->pair==4);}
static int valid_spec(const MX_CASE *s) { return s&&s==mx_case(s->pair,s->mode)&&s->available; }
static int valid_view(HS_VIEW v) { return !v.len||v.data; }
static int alloc(HS_BUFFER *b,size_t n) {
    if(!b||b->data||b->len)return fail("output must be empty");
    b->data=OPENSSL_malloc(n?n:1);if(!b->data)return fail("allocation failed");b->len=n;return 1;
}
static void be32(unsigned char *p,uint32_t x) {p[0]=(unsigned char)(x>>24);p[1]=(unsigned char)(x>>16);p[2]=(unsigned char)(x>>8);p[3]=(unsigned char)x;}
static uint32_t read32(const unsigned char *p) {return (uint32_t)p[0]<<24|(uint32_t)p[1]<<16|(uint32_t)p[2]<<8|p[3];}
static void bytes(unsigned char **p,HS_VIEW v) {if(v.len)memcpy(*p,v.data,v.len);*p+=v.len;}
static void field(unsigned char **p,HS_VIEW v) {be32(*p,(uint32_t)v.len);*p+=4;bytes(p,v);}
static int take(HS_VIEW *v,size_t limit,HS_VIEW *out) {
    size_t n;if(v->len<4)return 0;n=read32(v->data);if(n>limit||n>v->len-4)return 0;
    *out=hs_view(v->data+4,n);v->data+=4+n;v->len-=4+n;return 1;
}
static size_t tsize(const MX_CASE *s) {return s->pair<2?384:s->mode==2?(s->pair==3?72:32):64;}
static size_t qsize(const MX_CASE *s) {return s->pair%2?(s->pair==3&&s->mode==2?FSIG-40:FSIG):2420;}
static int digest(HS_VIEW v,unsigned char out[32]) {return EVP_Q_digest(NULL,"SHA256",NULL,v.data,v.len,out,NULL)>0;}
static EVP_PKEY *generate(int rsa) {
    EVP_PKEY *k=NULL;EVP_PKEY_CTX *c=EVP_PKEY_CTX_new_from_name(NULL,rsa?"RSA":"EC",NULL);
    if(!c||EVP_PKEY_keygen_init(c)<=0)goto end;
    if(rsa?EVP_PKEY_CTX_set_rsa_keygen_bits(c,3072)<=0:EVP_PKEY_CTX_set_group_name(c,"prime256v1")<=0)goto end;
    if(EVP_PKEY_generate(c,&k)<=0){EVP_PKEY_free(k);k=NULL;}
end:EVP_PKEY_CTX_free(c);return k;
}
static int rng(shake256_context *r) {
    unsigned char seed[48];if(RAND_priv_bytes(seed,sizeof(seed))<=0)return 0;
    shake256_init_prng_from_seed(r,seed,sizeof(seed));OPENSSL_cleanse(seed,sizeof(seed));return 1;
}
static int cache_public(MX_KEY *k) {
    unsigned char *p;int tn=i2d_PUBKEY(k->t,NULL),qn=k->spec->pair%2?(int)FPK:i2d_PUBKEY(k->q,NULL);
    if(tn<=0||tn>1024||qn<=0||qn>4096||!alloc(&k->encoded,12+(size_t)tn+(size_t)qn))return 0;
    p=k->encoded.data;be32(p,k->spec->id);p+=4;be32(p,(uint32_t)tn);p+=4;
    if(i2d_PUBKEY(k->t,&p)!=tn)return 0;
    be32(p,(uint32_t)qn);p+=4;
    if(k->spec->pair%2)memcpy(p,k->fpk,FPK);else if(i2d_PUBKEY(k->q,&p)!=qn)return 0;
    k->hp.t=k->t;k->hp.q=k->q;k->hs.t=k->t;k->hs.q=k->q;
    k->hp.suite=k->hs.suite=silithium(k->spec)?&HS_FUSED:k->spec->pair/2==2?&HS_SCHNORR_CONCAT:&HS_CONCAT;
    return !(silithium(k->spec)||k->spec->pair/2==2)||hs_ec_prepare(&k->hp);
}
int mx_keygen(const MX_CASE *s,MX_KEY **out) {
    MX_KEY *k=NULL;void *work=NULL;shake256_context r;EVP_PKEY_CTX *ctx=NULL;
    if(!valid_spec(s)||!out||*out)return fail("unsupported case or nonempty output");
    k=OPENSSL_zalloc(sizeof(*k));if(!k)goto bad;k->spec=s;k->has_secret=1;k->t=generate(s->pair<2);if(!k->t)goto bad;
    if(s->pair%2){
        work=OPENSSL_malloc(FALCON_TMPSIZE_KEYGEN(9));k->fsk=OPENSSL_malloc(FSK);
        if(!work||!k->fsk||!rng(&r)||falcon_keygen_make(&r,9,k->fsk,FSK,k->fpk,FPK,work,FALCON_TMPSIZE_KEYGEN(9)))goto bad;
    }else{
        ctx=EVP_PKEY_CTX_new_from_name(NULL,"ML-DSA-44",NULL);
        if(!ctx||EVP_PKEY_keygen_init(ctx)<=0||EVP_PKEY_generate(ctx,&k->q)<=0)goto bad;
    }
    if(!cache_public(k))goto bad;
    EVP_PKEY_CTX_free(ctx);OPENSSL_clear_free(work,FALCON_TMPSIZE_KEYGEN(9));OPENSSL_cleanse(&r,sizeof(r));*out=k;return 1;
bad:EVP_PKEY_CTX_free(ctx);OPENSSL_clear_free(work,FALCON_TMPSIZE_KEYGEN(9));OPENSSL_cleanse(&r,sizeof(r));mx_key_free(k);return fail("matrix keygen failed");
}
void mx_key_free(MX_KEY *k){if(!k)return;EVP_PKEY_free(k->t);EVP_PKEY_free(k->q);OPENSSL_clear_free(k->fsk,FSK);hs_buffer_free(&k->encoded);OPENSSL_clear_free(k,sizeof(*k));}
int mx_key_clone_for_case(const MX_KEY *src,const MX_CASE *spec,MX_KEY **out){
    MX_KEY *k=NULL;
    if(!src||!valid_spec(src->spec)||!valid_spec(spec)||src->spec->pair!=spec->pair||!out||*out||!src->t||
       (!(spec->pair%2)&&!src->q)||(src->has_secret&&spec->pair%2&&!src->fsk))
        return fail("invalid same-pair clone source/case/output");
    k=OPENSSL_zalloc(sizeof(*k));if(!k)goto bad;
    k->spec=spec;k->has_secret=src->has_secret;
    if(EVP_PKEY_up_ref(src->t)<=0)goto bad;
    k->t=src->t;
    if(src->q){if(EVP_PKEY_up_ref(src->q)<=0)goto bad;k->q=src->q;}
    if(spec->pair%2){
        memcpy(k->fpk,src->fpk,FPK);
        if(src->has_secret){k->fsk=OPENSSL_memdup(src->fsk,FSK);if(!k->fsk)goto bad;}
    }
    if(!cache_public(k))goto bad;
    *out=k;return 1;
bad:mx_key_free(k);return fail("matrix same-pair clone failed");
}
void mx_key_snapshot_free(MX_KEY_SNAPSHOT *s){
    if(!s)return;
    OPENSSL_clear_free(s->traditional.data,s->traditional.len);
    OPENSSL_clear_free(s->public_quantum.data,s->public_quantum.len);
    OPENSSL_clear_free(s->secret_quantum.data,s->secret_quantum.len);
    OPENSSL_clear_free(s,sizeof(*s));
}
static int snapshot_get_octets(EVP_PKEY *key,const char *name,size_t expected,HS_BUFFER *out){
    size_t len=0,actual=0;
    return EVP_PKEY_get_octet_string_param(key,name,NULL,0,&len)>0&&len==expected&&alloc(out,len)&&
        EVP_PKEY_get_octet_string_param(key,name,out->data,out->len,&actual)>0&&actual==len;
}
static int snapshot_create(const MX_KEY *src,int public_only,MX_KEY_SNAPSHOT **out){
    MX_KEY_SNAPSHOT *s=NULL;unsigned char *cursor;int len;
    if(!src||!valid_spec(src->spec)||!out||*out||!src->t||
       (!(src->spec->pair%2)&&!src->q)||(!public_only&&src->has_secret&&src->spec->pair%2&&!src->fsk))
        return fail("invalid snapshot source/output");
    s=OPENSSL_zalloc(sizeof(*s));if(!s)goto bad;
    s->spec=src->spec;s->has_secret=!public_only&&src->has_secret;
    len=s->has_secret?i2d_PrivateKey(src->t,NULL):i2d_PUBKEY(src->t,NULL);
    if(len<=0||len>16384||!alloc(&s->traditional,(size_t)len))goto bad;
    cursor=s->traditional.data;
    if((s->has_secret?i2d_PrivateKey(src->t,&cursor):i2d_PUBKEY(src->t,&cursor))!=len||
       cursor!=s->traditional.data+s->traditional.len)goto bad;
    if(s->spec->pair%2){
        if(!alloc(&s->public_quantum,FPK))goto bad;
        memcpy(s->public_quantum.data,src->fpk,FPK);
        if(s->has_secret){if(!alloc(&s->secret_quantum,FSK))goto bad;memcpy(s->secret_quantum.data,src->fsk,FSK);}
    }else{
        if(!snapshot_get_octets(src->q,OSSL_PKEY_PARAM_PUB_KEY,1312,&s->public_quantum))goto bad;
        /* Do not serialize an ML-DSA seed or default seed-bearing PKCS#8:
         * importing those can regenerate a whole key instead of loading sk. */
        if(s->has_secret&&!snapshot_get_octets(src->q,OSSL_PKEY_PARAM_PRIV_KEY,2560,&s->secret_quantum))goto bad;
    }
    *out=s;return 1;
bad:mx_key_snapshot_free(s);return fail("matrix snapshot export failed");
}
int mx_key_snapshot_create(const MX_KEY *src,MX_KEY_SNAPSHOT **out){return snapshot_create(src,0,out);}
int mx_key_snapshot_create_public(const MX_KEY *src,MX_KEY_SNAPSHOT **out){return snapshot_create(src,1,out);}
static int snapshot_valid(const MX_KEY_SNAPSHOT *s){
    return s&&valid_spec(s->spec)&&(s->has_secret==0||s->has_secret==1)&&
        s->traditional.data&&s->traditional.len&&s->traditional.len<=(s->has_secret?16384:1024)&&
        s->public_quantum.data&&s->public_quantum.len==(s->spec->pair%2?FPK:1312)&&
        (s->has_secret?(s->secret_quantum.data&&s->secret_quantum.len==(s->spec->pair%2?FSK:2560)):
                       (!s->secret_quantum.data&&!s->secret_quantum.len));
}
static int snapshot_channel(int fd){
    struct stat st;
    return fd>=0&&fstat(fd,&st)==0&&(S_ISFIFO(st.st_mode)||S_ISSOCK(st.st_mode));
}
static int snapshot_read_all(int fd,unsigned char *p,size_t len){
    while(len){ssize_t n=read(fd,p,len);if(n<0&&errno==EINTR)continue;if(n<=0)return 0;p+=(size_t)n;len-=(size_t)n;}
    return 1;
}
static int snapshot_write_all(int fd,const unsigned char *p,size_t len){
    while(len){ssize_t n=write(fd,p,len);if(n<0&&errno==EINTR)continue;if(n<=0)return 0;p+=(size_t)n;len-=(size_t)n;}
    return 1;
}
int mx_key_snapshot_send(const MX_KEY_SNAPSHOT *s,int fd){
    unsigned char h[32];sigset_t mask,old,pending;int ok=0,was_pending=0,saved_errno;
    if(!snapshot_valid(s)||!snapshot_channel(fd))return fail("invalid snapshot/channel");
    memcpy(h,"MXKSNP01",8);be32(h+8,s->spec->pair);be32(h+12,s->spec->mode);be32(h+16,(uint32_t)s->has_secret);
    be32(h+20,(uint32_t)s->traditional.len);be32(h+24,(uint32_t)s->public_quantum.len);be32(h+28,(uint32_t)s->secret_quantum.len);
    /* Suppress only this thread's newly-generated SIGPIPE; do not alter the
     * process-wide handler or consume a signal already pending at entry. */
    sigemptyset(&mask);sigaddset(&mask,SIGPIPE);
    if(pthread_sigmask(SIG_BLOCK,&mask,&old)!=0)return fail("snapshot signal mask failed");
    if(sigpending(&pending)!=0){(void)pthread_sigmask(SIG_SETMASK,&old,NULL);return fail("snapshot pending signal query failed");}
    was_pending=sigismember(&pending,SIGPIPE);
    ok=snapshot_write_all(fd,h,sizeof(h))&&snapshot_write_all(fd,s->traditional.data,s->traditional.len)&&
       snapshot_write_all(fd,s->public_quantum.data,s->public_quantum.len)&&
       snapshot_write_all(fd,s->secret_quantum.data,s->secret_quantum.len);
    saved_errno=errno;
    if(!ok&&saved_errno==EPIPE&&!was_pending&&sigpending(&pending)==0&&sigismember(&pending,SIGPIPE)){
        int received;(void)sigwait(&mask,&received);
    }
    (void)pthread_sigmask(SIG_SETMASK,&old,NULL);errno=saved_errno;
    return ok?1:fail("snapshot send failed; discard stream");
}
int mx_key_snapshot_receive(int fd,MX_KEY_SNAPSHOT **out){
    unsigned char h[32];MX_KEY_SNAPSHOT *s=NULL;const MX_CASE *spec;uint32_t secret,tn,qn,sn;
    if(!out||*out||!snapshot_channel(fd))return fail("invalid snapshot receive channel/output");
    if(!snapshot_read_all(fd,h,sizeof(h))||memcmp(h,"MXKSNP01",8))return fail("invalid/truncated snapshot header");
    spec=mx_case(read32(h+8),read32(h+12));secret=read32(h+16);tn=read32(h+20);qn=read32(h+24);sn=read32(h+28);
    if(!valid_spec(spec)||secret>1||!tn||tn>(secret?16384u:1024u)||qn!=(spec->pair%2?FPK:1312)||
       sn!=(secret?(spec->pair%2?FSK:2560):0))return fail("unsupported snapshot header/lengths");
    s=OPENSSL_zalloc(sizeof(*s));if(!s)goto bad;s->spec=spec;s->has_secret=(int)secret;
    if(!alloc(&s->traditional,tn)||!alloc(&s->public_quantum,qn)||(sn&&!alloc(&s->secret_quantum,sn))||
       !snapshot_read_all(fd,s->traditional.data,tn)||!snapshot_read_all(fd,s->public_quantum.data,qn)||
       !snapshot_read_all(fd,s->secret_quantum.data,sn))goto bad;
    *out=s;return 1;
bad:mx_key_snapshot_free(s);return fail("snapshot receive failed; discard stream");
}
static EVP_PKEY *materialize_traditional(const MX_KEY_SNAPSHOT *s){
    const unsigned char *cursor=s->traditional.data;EVP_PKEY *key=NULL;
    key=s->has_secret?d2i_AutoPrivateKey(NULL,&cursor,(long)s->traditional.len):
        d2i_PUBKEY(NULL,&cursor,(long)s->traditional.len);
    if(!key||cursor!=s->traditional.data+s->traditional.len)goto bad;
    if(s->spec->pair<2){if(!EVP_PKEY_is_a(key,"RSA")||EVP_PKEY_get_bits(key)!=3072)goto bad;}
    else{
        char group[80];size_t len=0;
        if(!EVP_PKEY_is_a(key,"EC")||!EVP_PKEY_get_utf8_string_param(key,OSSL_PKEY_PARAM_GROUP_NAME,group,sizeof(group),&len)||strcmp(group,"prime256v1"))goto bad;
    }
    return key;
bad:EVP_PKEY_free(key);return NULL;
}
static int materialize_post_quantum(const MX_KEY_SNAPSHOT *s,MX_KEY *key){
    if(s->spec->pair%2){
        memcpy(key->fpk,s->public_quantum.data,FPK);
        if(s->has_secret){key->fsk=OPENSSL_memdup(s->secret_quantum.data,FSK);if(!key->fsk)return 0;}
        return 1;
    }
    EVP_PKEY_CTX *ctx=EVP_PKEY_CTX_new_from_name(NULL,"ML-DSA-44",NULL);OSSL_PARAM params[3];int ok=0;
    params[0]=OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,s->public_quantum.data,s->public_quantum.len);
    if(s->has_secret){
        params[1]=OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY,s->secret_quantum.data,s->secret_quantum.len);
        params[2]=OSSL_PARAM_construct_end();
    }else params[1]=OSSL_PARAM_construct_end();
    if(ctx&&EVP_PKEY_fromdata_init(ctx)>0)
        ok=EVP_PKEY_fromdata(ctx,&key->q,s->has_secret?EVP_PKEY_KEYPAIR:EVP_PKEY_PUBLIC_KEY,params)>0;
    EVP_PKEY_CTX_free(ctx);return ok;
}
int mx_key_materialize(const MX_KEY_SNAPSHOT *s,MX_KEY **out){
    MX_KEY *key=NULL;
    if(!snapshot_valid(s)||!out||*out)
        return fail("invalid snapshot materialization input/output");
    key=OPENSSL_zalloc(sizeof(*key));if(!key)goto bad;
    key->spec=s->spec;key->has_secret=s->has_secret;
    key->t=materialize_traditional(s);if(!key->t||!materialize_post_quantum(s,key)||!cache_public(key))goto bad;
    *out=key;return 1;
bad:mx_key_free(key);return fail("matrix snapshot materialization failed");
}
int mx_key_materialize_for_case(const MX_KEY_SNAPSHOT *s,const MX_CASE *spec,MX_KEY **out){
    MX_KEY_SNAPSHOT view;
    if(!snapshot_valid(s)||!valid_spec(spec)||s->spec->pair!=spec->pair||!out||*out)
        return fail("invalid same-pair snapshot/case/output");
    view=*s;view.spec=spec;return mx_key_materialize(&view,out);
}
int mx_public_encode(const MX_KEY *k,HS_BUFFER *out){if(!k||!alloc(out,k->encoded.len))return 0;memcpy(out->data,k->encoded.data,out->len);return 1;}
int mx_public_decode(const MX_CASE *s,HS_VIEW encoded,MX_KEY **out) {
    MX_KEY *k=NULL;HS_VIEW rest,t,q;const unsigned char *p;EVP_PKEY_CTX *ctx=NULL;int ok=0;
    if(!valid_spec(s)||!out||*out||!valid_view(encoded)||encoded.len<4||encoded.len>8192||read32(encoded.data)!=s->id)return fail("invalid public suite");
    rest=hs_view(encoded.data+4,encoded.len-4);if(!take(&rest,1024,&t)||!take(&rest,4096,&q)||rest.len)return fail("invalid public framing");
    k=OPENSSL_zalloc(sizeof(*k));if(!k)goto end;k->spec=s;p=t.data;k->t=d2i_PUBKEY(NULL,&p,(long)t.len);
    if(!k->t||p!=t.data+t.len)goto end;
    if(s->pair<2){if(!EVP_PKEY_is_a(k->t,"RSA")||EVP_PKEY_get_bits(k->t)!=3072)goto end;}
    else {char group[80];size_t n=0;if(!EVP_PKEY_is_a(k->t,"EC")||!EVP_PKEY_get_utf8_string_param(k->t,OSSL_PKEY_PARAM_GROUP_NAME,group,sizeof(group),&n)||strcmp(group,"prime256v1"))goto end;}
    ctx=EVP_PKEY_CTX_new_from_pkey(NULL,k->t,NULL);if(!ctx||EVP_PKEY_public_check(ctx)<=0)goto end;
    EVP_PKEY_CTX_free(ctx);ctx=NULL;
    if(s->pair%2){uint16_t coeff[512];if(q.len!=FPK||q.data[0]!=9||Zf(modq_decode)(coeff,9,q.data+1,q.len-1)!=q.len-1)goto end;memcpy(k->fpk,q.data,FPK);}
    else {p=q.data;k->q=d2i_PUBKEY(NULL,&p,(long)q.len);if(!k->q||p!=q.data+q.len||!EVP_PKEY_is_a(k->q,"ML-DSA-44"))goto end;
        ctx=EVP_PKEY_CTX_new_from_pkey(NULL,k->q,NULL);if(!ctx||EVP_PKEY_public_check(ctx)<=0)goto end;}
    if(!cache_public(k)||k->encoded.len!=encoded.len||CRYPTO_memcmp(k->encoded.data,encoded.data,encoded.len))goto end;
    *out=k;k=NULL;ok=1;
end:EVP_PKEY_CTX_free(ctx);mx_key_free(k);return ok?1:fail("invalid or noncanonical public key");
}
int mx_input(const MX_KEY *k,HS_VIEW m,HS_VIEW c,HS_VIEW a,HS_BUFFER *out) {
    unsigned char *p;
    if(!k||!valid_view(m)||!valid_view(c)||!valid_view(a)||m.len>HS_MAX_MESSAGE_BYTES||c.len>255||a.len>255)return fail("invalid message/context/appID");
    if(!alloc(out,30+a.len+c.len+k->encoded.len+m.len))return 0;
    p=out->data;memcpy(p,"HybridMatrix",12);p+=12;*p++=1;be32(p,k->spec->id);p+=4;*p++=1;
    field(&p,a);field(&p,c);field(&p,hs_buffer_view(&k->encoded));bytes(&p,m);return 1;
}
static int pack(const MX_CASE *s,HS_VIEW t,HS_VIEW q,HS_BUFFER *out){unsigned char *p;
    if(t.len!=tsize(s)||q.len!=qsize(s)||!alloc(out,12+t.len+q.len))return 0;
    p=out->data;be32(p,s->id);p+=4;field(&p,t);field(&p,q);return 1;}
int mx_decode_signature(const MX_CASE *s,HS_VIEW sig,HS_SIGNATURE_PARTS *parts){HS_VIEW r;HS_SIGNATURE_PARTS p;
    if(!valid_spec(s)||!parts||!valid_view(sig)||sig.len!=12+tsize(s)+qsize(s)||read32(sig.data)!=s->id)return 0;
    r=hs_view(sig.data+4,sig.len-4);if(!take(&r,tsize(s),&p.traditional)||!take(&r,qsize(s),&p.post_quantum)||r.len||p.traditional.len!=tsize(s)||p.post_quantum.len!=qsize(s))return 0;
    *parts=p;return 1;}
static int rsa_normal(const MX_KEY *k,HS_VIEW in,HS_BUFFER *out,HS_VIEW sig,int signing){
    EVP_MD_CTX *ctx=EVP_MD_CTX_new();EVP_PKEY_CTX *p=NULL;int ok=0;
    if(!ctx)goto end;
    if((signing?EVP_DigestSignInit_ex(ctx,&p,"SHA256",NULL,NULL,k->t,NULL):EVP_DigestVerifyInit_ex(ctx,&p,"SHA256",NULL,NULL,k->t,NULL))<=0||
        EVP_PKEY_CTX_set_rsa_padding(p,RSA_PKCS1_PSS_PADDING)<=0||EVP_PKEY_CTX_set_rsa_pss_saltlen(p,32)<=0)goto end;
    if(signing){if(!alloc(out,384))goto end;ok=EVP_DigestSign(ctx,out->data,&out->len,in.data,in.len)>0&&out->len==384;}
    else ok=EVP_DigestVerify(ctx,sig.data,sig.len,in.data,in.len)==1;
end:EVP_MD_CTX_free(ctx);if(!ok&&signing)hs_buffer_free(out);return ok;
}
/* Standard EMSA-PSS, SHA-256/MGF1-SHA256, emBits=3071, saltLen=32.
 * Exposing the existing salt choice is required by Bird-of-Prey-3. */
static int mgf(const unsigned char h[32],unsigned char *out,size_t n){unsigned char v[36],d[32];memcpy(v,h,32);
    for(uint32_t i=0;n;i++){size_t z=n<32?n:32;be32(v+32,i);if(!digest(hs_view(v,36),d))return 0;memcpy(out,d,z);out+=z;n-=z;}return 1;}
static int pss_salt(const MX_KEY *k,HS_VIEW sig,unsigned char salt[32]){
    EVP_PKEY_CTX *ctx=EVP_PKEY_CTX_new_from_pkey(NULL,k->t,NULL);unsigned char em[384],mask[351];size_t len=384;int ok=0;
    if(!ctx||sig.len!=384||EVP_PKEY_verify_recover_init(ctx)<=0||EVP_PKEY_CTX_set_rsa_padding(ctx,RSA_NO_PADDING)<=0||EVP_PKEY_verify_recover(ctx,em,&len,sig.data,sig.len)<=0||len!=384||em[383]!=0xbc||(em[0]&0x80)||!mgf(em+351,mask,351))goto end;
    for(size_t i=0;i<351;i++)mask[i]^=em[i];mask[0]&=0x7f;
    for(size_t i=0;i<318;i++)if(mask[i])goto end;
    if(mask[318]!=1)goto end;memcpy(salt,mask+319,32);ok=1;
end:EVP_PKEY_CTX_free(ctx);return ok;
}
static int pss_fixed(const MX_KEY *k,HS_VIEW input,const unsigned char salt[32],HS_BUFFER *out){
    unsigned char em[384],mask[351],m[72]={0};EVP_PKEY_CTX *ctx=NULL;int ok=0;
    if(!digest(input,m+8))goto end;memcpy(m+40,salt,32);if(!digest(hs_view(m,72),em+351)||!mgf(em+351,mask,351))goto end;
    memset(em,0,351);em[318]=1;memcpy(em+319,salt,32);for(size_t i=0;i<351;i++)em[i]^=mask[i];em[0]&=0x7f;em[383]=0xbc;
    ctx=EVP_PKEY_CTX_new_from_pkey(NULL,k->t,NULL);
    if(!ctx||EVP_PKEY_sign_init(ctx)<=0||EVP_PKEY_CTX_set_rsa_padding(ctx,RSA_NO_PADDING)<=0||!alloc(out,384))goto end;
    ok=EVP_PKEY_sign(ctx,out->data,&out->len,em,sizeof(em))>0&&out->len==384;
end:EVP_PKEY_CTX_free(ctx);if(!ok)hs_buffer_free(out);OPENSSL_cleanse(m,sizeof(m));return ok;
}
static int pq(const MX_KEY *k,HS_VIEW in,HS_BUFFER *out,HS_VIEW sig,int signing,const unsigned char *nonce){
    int ok=0;if(k->spec->pair%2){
        size_t wsz=signing?FWORK:FALCON_TMPSIZE_VERIFY(9);void *work=OPENSSL_malloc(wsz);shake256_context r,h;
        if(!work)goto fend;
        if(signing){
            if(!rng(&r)||!alloc(out,FSIG))goto fend;
            if(nonce){shake256_init(&h);shake256_inject(&h,nonce,40);shake256_inject(&h,in.data,in.len);
                ok=falcon_sign_dyn_finish(&r,out->data,&out->len,FALCON_SIG_PADDED,k->fsk,FSK,&h,nonce,work,FWORK)==0;}
            else ok=falcon_sign_dyn(&r,out->data,&out->len,FALCON_SIG_PADDED,k->fsk,FSK,in.data,in.len,work,FWORK)==0;
            ok=ok&&out->len==FSIG;
        }else ok=falcon_verify(sig.data,sig.len,FALCON_SIG_PADDED,k->fpk,FPK,in.data,in.len,work,wsz)==0;
    fend:OPENSSL_clear_free(work,wsz);OPENSSL_cleanse(&r,sizeof(r));OPENSSL_cleanse(&h,sizeof(h));
    }else{
        EVP_MD_CTX *ctx=EVP_MD_CTX_new();char context[32];OSSL_PARAM params[2];
        int n=snprintf(context,sizeof(context),"HybridMatrix/%c/%u",'A'+(int)k->spec->pair,k->spec->mode);
        params[0]=OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,context,(size_t)n);params[1]=OSSL_PARAM_construct_end();
        if(ctx){if(signing){if(EVP_DigestSignInit_ex(ctx,NULL,NULL,NULL,NULL,k->q,params)>0&&alloc(out,2420))ok=EVP_DigestSign(ctx,out->data,&out->len,in.data,in.len)>0&&out->len==2420;}
            else if(EVP_DigestVerifyInit_ex(ctx,NULL,NULL,NULL,NULL,k->q,params)>0)ok=EVP_DigestVerify(ctx,sig.data,sig.len,in.data,in.len)==1;}
        EVP_MD_CTX_free(ctx);
    }
    if(!ok&&signing)hs_buffer_free(out);return ok;
}
static int traditional(const MX_KEY *k,HS_VIEW in,HS_BUFFER *out,HS_VIEW sig,int signing){
    if(k->spec->pair<2)return rsa_normal(k,in,out,sig,signing);
    if(k->spec->pair<4)return signing?hs_ecdsa_sign(&k->hs,in,out):hs_ecdsa_verify(&k->hp,in,sig);
    return signing?hs_schnorr_sign(&k->hs,in,out):hs_schnorr_verify(&k->hp,in,sig);
}
static int append(HS_VIEW a,HS_VIEW b,HS_BUFFER *out,int lengths){unsigned char *p;
    if(!alloc(out,a.len+b.len+(lengths?8:0)))return 0;p=out->data;
    if(lengths){field(&p,a);field(&p,b);}else{bytes(&p,a);bytes(&p,b);}return 1;}
static int hash_parts(const char *tag,HS_VIEW a,HS_VIEW b,unsigned char *out,size_t n){HS_VIEW p[3]={hs_view(tag,strlen(tag)),a,b};return hs_shake(p,3,out,n);}
static int bop3_sign(const MX_KEY *k,HS_VIEW input,HS_BUFFER *t,HS_BUFFER *q){
    unsigned char m[64],h[64],salt[32];HS_BUFFER qi={0};int ok=0;
    if(RAND_priv_bytes(salt,32)<=0||!hash_parts("BoP3/H1",input,hs_view(NULL,0),m,64)||!append(hs_view(m,64),hs_view(salt,32),&qi,0)||!pq(k,hs_buffer_view(&qi),q,hs_view(NULL,0),1,NULL))goto end;
    {HS_VIEW p[3]={hs_view("BoP3/H2",7),hs_view(m,64),hs_buffer_view(q)};HS_BUFFER full={0};
        /* H2 includes sigma_Q and the exact salt, as Figure 7 requires. */
        if(!append(hs_buffer_view(q),hs_view(salt,32),&full,0))goto end;
        p[2]=hs_buffer_view(&full);ok=hs_shake(p,3,h,64);hs_buffer_free(&full);if(!ok)goto end;}
    ok=pss_fixed(k,hs_view(h,64),salt,t);
end:hs_buffer_free(&qi);OPENSSL_cleanse(salt,32);return ok;
}
static int bop3_verify(const MX_KEY *k,HS_VIEW input,HS_SIGNATURE_PARTS s){
    unsigned char m[64],h[64],salt[32];HS_BUFFER qi={0},full={0};int a=0,b=0;
    if(!pss_salt(k,s.traditional,salt)||!hash_parts("BoP3/H1",input,hs_view(NULL,0),m,64)||!append(hs_view(m,64),hs_view(salt,32),&qi,0)||!append(s.post_quantum,hs_view(salt,32),&full,0)||!hash_parts("BoP3/H2",hs_view(m,64),hs_buffer_view(&full),h,64))goto end;
    a=rsa_normal(k,hs_view(h,64),NULL,s.traditional,0);b=pq(k,hs_buffer_view(&qi),NULL,s.post_quantum,0,NULL);
end:hs_buffer_free(&qi);hs_buffer_free(&full);return a&&b;
}
static int bop2(const MX_KEY *k,HS_VIEW input,HS_BUFFER *t,HS_BUFFER *q,HS_SIGNATURE_PARTS s,int signing){
    HS_EC ec;unsigned char r[33],msg[64],challenge[32],response[32];int ok=0;
    if(!hs_ec_init(&ec,k->t,signing))return 0;
    /* Figure 6 has one message oracle over public keys, message and Com.
     * input=T already canonically binds both public keys and app/context.
     * Keep the existing independent message/challenge domain labels. */
    if(signing){if(!hs_ec_nonce(&ec,r)||!hash_parts("BoP2/H2",input,hs_view(r,33),msg,64)||!pq(k,hs_view(msg,64),q,hs_view(NULL,0),1,NULL)||!hash_parts("BoP2/H3",hs_buffer_view(q),hs_view(NULL,0),challenge,32)||!hs_ec_response(&ec,challenge,response)||!alloc(t,32))goto end;memcpy(t->data,response,32);ok=1;}
    else{if(!hash_parts("BoP2/H3",s.post_quantum,hs_view(NULL,0),challenge,32)||!hs_ec_recover(&ec,challenge,s.traditional,r)||!hash_parts("BoP2/H2",input,hs_view(r,33),msg,64))goto end;ok=pq(k,hs_view(msg,64),NULL,s.post_quantum,0,NULL);}
end:hs_ec_clear(&ec);return ok;
}
/* Kwon et al. 2024, Section IV-B: r = r_E || tau (40 bytes), r_F = f(r).
 * f is the public AES-CTR xor permutation described there; no secret AES key.
 */
static int kwon_salt(const unsigned char shared[40],unsigned char salt[40]){
    EVP_CIPHER_CTX *ctx=EVP_CIPHER_CTX_new();unsigned char key[32]={0},iv[16]={0};int len=0,ok=0;
    if(ctx&&EVP_EncryptInit_ex(ctx,EVP_aes_256_ctr(),NULL,key,iv)>0&&EVP_EncryptUpdate(ctx,salt,&len,shared,40)>0&&len==40)ok=1;
    EVP_CIPHER_CTX_free(ctx);return ok;
}
static int kwon_sign(const MX_KEY *k,HS_VIEW input,HS_BUFFER *t,HS_BUFFER *q){
    HS_EC ec;EC_POINT *rp=NULL;BIGNUM *x=NULL,*r=NULL,*e=NULL,*v=NULL,*s=NULL,*inv=NULL;
    unsigned char enc[33],shared[40],salt[40],h[32];HS_BUFFER fs={0};int ok=0;
    if(!hs_ec_init(&ec,k->t,1))return 0;
    rp=EC_POINT_new(ec.group);x=BN_new();r=BN_new();e=BN_new();v=BN_secure_new();s=BN_secure_new();
    if(!rp||!x||!r||!e||!v||!s||!digest(input,h)||!BN_bin2bn(h,32,e))goto end;
    do{
        if(!hs_ec_nonce(&ec,enc)||!EC_POINT_oct2point(ec.group,rp,enc,33,ec.ctx)||!EC_POINT_get_affine_coordinates(ec.group,rp,x,NULL,ec.ctx)||!BN_nnmod(r,x,ec.order,ec.ctx))goto end;
        if(BN_is_zero(r))continue;
        BN_clear_free(inv);inv=BN_mod_inverse(NULL,ec.nonce,ec.order,ec.ctx);
        if(!inv||!BN_mod_mul(v,r,ec.secret,ec.order,ec.ctx)||!BN_mod_add(v,v,e,ec.order,ec.ctx)||!BN_mod_mul(s,v,inv,ec.order,ec.ctx))goto end;
    }while(BN_is_zero(r)||BN_is_zero(s));
    if(BN_bn2binpad(r,shared,32)!=32||RAND_bytes(shared+32,8)<=0||!kwon_salt(shared,salt)||!pq(k,input,&fs,hs_view(NULL,0),1,salt)||!alloc(t,72)||!alloc(q,FSIG-40))goto end;
    memcpy(t->data,shared,40);if(BN_bn2binpad(s,t->data+40,32)!=32)goto end;
    q->data[0]=fs.data[0];memcpy(q->data+1,fs.data+41,FSIG-41);ok=1;
end:hs_ec_clear(&ec);EC_POINT_free(rp);BN_free(x);BN_free(r);BN_free(e);BN_clear_free(v);BN_clear_free(s);BN_clear_free(inv);hs_buffer_free(&fs);return ok;
}
static int kwon_verify(const MX_KEY *k,HS_VIEW input,HS_SIGNATURE_PARTS s){
    unsigned char esig[64],fsig[FSIG],salt[40];int a,b;
    if(!kwon_salt(s.traditional.data,salt))return 0;
    memcpy(esig,s.traditional.data,32);memcpy(esig+32,s.traditional.data+40,32);
    fsig[0]=s.post_quantum.data[0];memcpy(fsig+1,salt,40);memcpy(fsig+41,s.post_quantum.data+1,FSIG-41);
    a=hs_ecdsa_verify(&k->hp,input,hs_view(esig,64));b=pq(k,input,NULL,hs_view(fsig,FSIG),0,NULL);return a&&b;
}
int mx_sign(const MX_KEY *k,HS_VIEW m,HS_VIEW c,HS_VIEW a,HS_BUFFER *out){
    HS_BUFFER in={0},t={0},q={0},outer={0};int ok=0;
    if(!k||!k->has_secret||!valid_spec(k->spec)||!out||out->data||out->len)return fail("invalid signing key/output or unavailable case");
    if(!mx_input(k,m,c,a,&in))goto end;
    if(k->spec->mode==2){
        if(k->spec->pair<2)ok=bop3_sign(k,hs_buffer_view(&in),&t,&q);
        else if(k->spec->pair==3)ok=kwon_sign(k,hs_buffer_view(&in),&t,&q);
        else if(silithium(k->spec))ok=hs_fused_sign_input(&k->hs,&k->hp,hs_buffer_view(&in),&t,&q);
        else ok=bop2(k,hs_buffer_view(&in),&t,&q,(HS_SIGNATURE_PARTS){{0},{0}},1);
        if(!ok)goto end;
    }else{
        if(!traditional(k,hs_buffer_view(&in),&t,hs_view(NULL,0),1))goto end;
        if(k->spec->mode==1&&!append(hs_buffer_view(&in),hs_buffer_view(&t),&outer,1))goto end;
        /* Weak nesting: SignQ(sigT), rather than SignQ(lp(T)||lp(sigT)). */
        if(!pq(k,hs_buffer_view(k->spec->mode==3?&t:k->spec->mode==1?&outer:&in),&q,hs_view(NULL,0),1,NULL))goto end;
    }
    ok=pack(k->spec,hs_buffer_view(&t),hs_buffer_view(&q),out);
end:hs_buffer_free(&in);hs_buffer_free(&t);hs_buffer_free(&q);hs_buffer_free(&outer);return ok?1:fail("matrix sign failed");
}
int mx_verify(const MX_KEY *k,HS_VIEW m,HS_VIEW c,HS_VIEW a,HS_VIEW signature){
    HS_BUFFER in={0},outer={0};HS_SIGNATURE_PARTS s;int ok=0,t,q;
    if(!k||!mx_decode_signature(k->spec,signature,&s)||!mx_input(k,m,c,a,&in))goto end;
    if(k->spec->mode==2){
        if(k->spec->pair<2)ok=bop3_verify(k,hs_buffer_view(&in),s);
        else if(k->spec->pair==3)ok=kwon_verify(k,hs_buffer_view(&in),s);
        else if(silithium(k->spec))ok=hs_fused_verify_input(&k->hp,hs_buffer_view(&in),s);
        else ok=bop2(k,hs_buffer_view(&in),NULL,NULL,s,0);
    }else{
        if(k->spec->mode==1&&!append(hs_buffer_view(&in),s.traditional,&outer,1))goto end;
        t=traditional(k,hs_buffer_view(&in),NULL,s.traditional,0);
        q=pq(k,k->spec->mode==3?s.traditional:hs_buffer_view(k->spec->mode==1?&outer:&in),NULL,s.post_quantum,0,NULL);ok=t&&q;
    }
end:hs_buffer_free(&in);hs_buffer_free(&outer);return ok;
}
