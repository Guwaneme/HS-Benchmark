#include "alignment.h"
#include "ec_internal.h"
#include <stdio.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>

typedef struct { const unsigned char *p; size_t n; } READER;
static uint32_t get32(const unsigned char *p) { return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3]; }
static void put32(unsigned char *p, uint32_t n) { p[0]=(unsigned char)(n>>24); p[1]=(unsigned char)(n>>16); p[2]=(unsigned char)(n>>8); p[3]=(unsigned char)n; }
static int take(READER *r, size_t n, SA_VIEW *out) {
    if (r->n<n) return 0;
    *out=sa_view(r->p,n); r->p+=n; r->n-=n; return 1;
}
static int integer(READER *r,uint32_t *n) { SA_VIEW v; if(!take(r,4,&v)) return 0; *n=get32(v.data); return 1; }
static int field(READER *r, size_t limit, SA_VIEW *out) { uint32_t n; return integer(r,&n)&&n<=limit&&take(r,n,out); }
const char *sa_reference_mode(uint32_t id) {
    return id==0x10001||id==0x20001 ? "concat" : id==0x10002||id==0x20002 ? "nested" : id==0x20003 ? "fused" : "invalid";
}
const char *sa_reference_name(uint32_t id) {
    switch(id) {
    case 0x10001: return "HSC1-ECDSA-P256-SHA256-P1363-MLDSA44-DIRECT";
    case 0x10002: return "HSN1-ECDSA-P256-SHA256-P1363-MLDSA44-DIRECT";
    case 0x20001: return "HSC1-SCHNORR-P256-SHAKE256-MLDSA44-DIRECT";
    case 0x20002: return "HSN1-SCHNORR-P256-SHAKE256-MLDSA44-DIRECT";
    case 0x20003: return "HSF1-SILITHIUM-DGR-P256-MLDSA44-EXTMU";
    default: return "invalid";
    }
}
SA_ALGORITHM sa_reference_traditional(uint32_t id) { return id==0x10001||id==0x10002 ? SA_ECDSA : SA_EC_SCHNORR; }
void sa_reference_free(SA_REFERENCE *r) { if(r) { sa_buffer_free(&r->storage); OPENSSL_free(r->cases); memset(r,0,sizeof(*r)); } }
int sa_reference_load(const char *path, SA_REFERENCE *out) {
    FILE *f=fopen(path,"rb"); SA_REFERENCE result={0}; uint32_t count; int ok=0;
    if(!f||!out||out->storage.data||out->cases) { if(f) fclose(f); return sa_fail("invalid reference file/output"); }
    if(fseek(f,0,SEEK_END)) goto end;
    long n=ftell(f); if(n<8||n>2000000) goto end; rewind(f);
    result.storage.data=OPENSSL_malloc((size_t)n); if(!result.storage.data) goto end;
    result.storage.len=(size_t)n;
    if(fread(result.storage.data,1,result.storage.len,f)!=result.storage.len||memcmp(result.storage.data,"SAALIGN1",8)) goto end;
    READER r={result.storage.data+8,result.storage.len-8};
    if(!integer(&r,&count)||count!=30||!field(&r,255,&result.context)||!field(&r,255,&result.app_id)) goto end;
    result.cases=OPENSSL_zalloc(count*sizeof(*result.cases)); if(!result.cases) goto end;
    result.count=count;
    for(size_t i=0;i<count;++i) {
        SA_REFERENCE_CASE *c=&result.cases[i]; uint32_t size;
        if(!integer(&r,&c->suite_id)||!strcmp(sa_reference_mode(c->suite_id),"invalid")||!integer(&r,&size)||size>SA_MAX_MESSAGE_BYTES||
           !field(&r,255,&c->native_context)||!field(&r,8192,&c->public_bundle)||!field(&r,2496,&c->signature)||
           !take(&r,32,&c->expected_t_hash)||!take(&r,32,&c->expected_pq_hash)||!field(&r,64,&c->mu)) goto end;
        c->message_bytes=size;
        const char *name=sa_reference_name(c->suite_id);
        if(c->suite_id==0x20003) { if(c->native_context.len||c->mu.len!=64) goto end; }
        else if(c->mu.len||c->native_context.len!=strlen(name)||memcmp(c->native_context.data,name,strlen(name))) goto end;
    }
    if(r.n) goto end;
    *out=result; memset(&result,0,sizeof(result)); ok=1;
end:
    fclose(f); sa_reference_free(&result); return ok ? 1 : sa_fail("malformed alignment reference");
}
int sa_reference_parts(const SA_REFERENCE_CASE *c, SA_VIEW *ec, SA_VIEW *pqkey, SA_VIEW *t, SA_VIEW *pq) {
    uint32_t id; READER p={c->public_bundle.data,c->public_bundle.len},s={c->signature.data,c->signature.len};
    if(!integer(&p,&id)||id!=c->suite_id||!field(&p,1024,ec)||!field(&p,4096,pqkey)||p.n||
       !integer(&s,&id)||id!=c->suite_id||!field(&s,64,t)||!field(&s,2420,pq)||s.n||pq->len!=2420||
       t->len!=(c->suite_id==0x20003?32u:64u)) return sa_fail("invalid reference component layout");
    return 1;
}
static int hash_matches(SA_VIEW input, SA_VIEW expected) {
    unsigned char d[32]; return EVP_Q_digest(NULL,"SHA256",NULL,input.data,input.len,d,NULL)&&!CRYPTO_memcmp(d,expected.data,32);
}
static void append(unsigned char **p,SA_VIEW v) { put32(*p,(uint32_t)v.len); *p+=4; if(v.len) memcpy(*p,v.data,v.len); *p+=v.len; }
int sa_reference_inputs(const SA_REFERENCE *r,const SA_REFERENCE_CASE *c,SA_BUFFER *t,SA_BUFFER *pq) {
    SA_VIEW ec={0},pqkey={0},traditional={0},qsig={0};
    if(!t||!pq||t->data||t->len||pq->data||pq->len||!sa_reference_parts(c,&ec,&pqkey,&traditional,&qsig)) return sa_fail("invalid reference input output");
    t->len=30+r->context.len+r->app_id.len+c->public_bundle.len+c->message_bytes;
    t->data=OPENSSL_malloc(t->len); if(!t->data) goto error;
    unsigned char *cursor=t->data;
    const char *mode=sa_reference_mode(c->suite_id);
    memcpy(cursor,!strcmp(mode,"concat")?"HybridConcat":!strcmp(mode,"nested")?"HybridNested":"HybridFusion",12); cursor+=12;
    *cursor++=1; put32(cursor,c->suite_id); cursor+=4; *cursor++=1;
    append(&cursor,r->app_id); append(&cursor,r->context); append(&cursor,c->public_bundle);
    memset(cursor,0x5a,c->message_bytes);
    if(!hash_matches(sa_buffer_view(t),c->expected_t_hash)) goto error;
    pq->len=!strcmp(mode,"fused")?64:t->len+(!strcmp(mode,"nested")?72:0);
    pq->data=OPENSSL_malloc(pq->len); if(!pq->data) goto error;
    cursor=pq->data;
    if(!strcmp(mode,"fused")) memcpy(cursor,c->mu.data,64);
    else if(!strcmp(mode,"nested")) { append(&cursor,sa_buffer_view(t)); append(&cursor,traditional); }
    else memcpy(cursor,t->data,t->len);
    if(!hash_matches(sa_buffer_view(pq),c->expected_pq_hash)) goto error;
    return 1;
error:
    sa_buffer_free(t); sa_buffer_free(pq); return sa_fail("reference input/hash mismatch");
}
int sa_reference_check_mu(const SA_REFERENCE_CASE *c,SA_VIEW t) {
    SA_VIEW ecder={0},qder={0},response={0},qsig={0}; SA_PUBLIC_KEY *ec=NULL,*pq=NULL;
    unsigned char raw[1312],r[33],tr[64],mu[64]; size_t len; SA_EC state; int initialized=0,ok=0;
    if(c->suite_id!=0x20003||!sa_reference_parts(c,&ecder,&qder,&response,&qsig)||
       !sa_decode_public_key(SA_EC_SCHNORR,ecder,&ec)||!sa_decode_public_key(SA_ML_DSA_44,qder,&pq)) goto end;
    if(!sa_ec_init(&state,ec->key,0)) goto end;
    initialized=1;
    if(!sa_ec_recover(&state,qsig.data,response,r)||
       !EVP_PKEY_get_octet_string_param(pq->key,OSSL_PKEY_PARAM_PUB_KEY,raw,sizeof(raw),&len)||len!=sizeof(raw)) goto end;
    SA_VIEW keys[]={sa_view(ec->ec_point,33),sa_view(raw,sizeof(raw))};
    SA_VIEW pieces[]={sa_view(tr,64),sa_view(r,33),t};
    if(!sa_shake(keys,2,tr,64)||!sa_shake(pieces,3,mu,64)) goto end;
    ok=!CRYPTO_memcmp(mu,c->mu.data,64);
end:
    if(initialized) sa_ec_clear(&state);
    sa_public_key_free(ec); sa_public_key_free(pq); return ok ? 1 : sa_fail("fusion curve/coefficient/mu mismatch");
}
