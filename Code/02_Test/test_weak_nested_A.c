/* Appendix B weak nesting: independent OpenSSL component checks in both
 * directions. No production static helpers are used to assemble the reference. */
#include "experiment_matrix.h"
#include "hybrid_support.h"
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

static size_t checks;
#define CHECK(x) do { REQUIRE(x); ++checks; } while (0)
static const HS_VIEW ctx = {(const unsigned char *)"benchmark", 9};
static const HS_VIEW app = {(const unsigned char *)"hybrid-review", 13};
static uint32_t u32(const unsigned char *p) {
    return (uint32_t)p[0]<<24 | (uint32_t)p[1]<<16 | (uint32_t)p[2]<<8 | p[3];
}
static void field(unsigned char **p, HS_VIEW v) {
    write32(*p,(uint32_t)v.len); *p+=4;
    if(v.len)memcpy(*p,v.data,v.len); *p+=v.len;
}
static HS_BUFFER transcript(const MX_CASE *s, HS_VIEW pub, HS_VIEW m) {
    HS_BUFFER b={OPENSSL_malloc(30+app.len+ctx.len+pub.len+m.len),30+app.len+ctx.len+pub.len+m.len};
    CHECK(b.data); unsigned char *p=b.data;
    memcpy(p,"HybridMatrix",12);p+=12;*p++=1;write32(p,s->id);p+=4;*p++=1;
    field(&p,app);field(&p,ctx);field(&p,pub);
    if(m.len)memcpy(p,m.data,m.len);
    return b;
}
static EVP_PKEY *gen(const char *name) {
    EVP_PKEY_CTX *p=EVP_PKEY_CTX_new_from_name(NULL,name,NULL);EVP_PKEY *k=NULL;
    CHECK(p&&EVP_PKEY_keygen_init(p)>0);
    if(!strcmp(name,"RSA"))CHECK(EVP_PKEY_CTX_set_rsa_keygen_bits(p,3072)>0);
    CHECK(EVP_PKEY_generate(p,&k)>0);EVP_PKEY_CTX_free(p);return k;
}
static int native(EVP_PKEY *key,int rsa,int signing,HS_VIEW in,HS_BUFFER *out,HS_VIEW sig) {
    EVP_MD_CTX *md=EVP_MD_CTX_new();EVP_PKEY_CTX *p=NULL;int ok=0;
    char domain[]="HybridMatrix/A/3";
    OSSL_PARAM params[]={OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,domain,strlen(domain)),OSSL_PARAM_construct_end()};
    if(!md)goto done;
    if((signing?EVP_DigestSignInit_ex(md,&p,rsa?"SHA256":NULL,NULL,NULL,key,rsa?NULL:params):EVP_DigestVerifyInit_ex(md,&p,rsa?"SHA256":NULL,NULL,NULL,key,rsa?NULL:params))<=0)goto done;
    if(rsa&&(EVP_PKEY_CTX_set_rsa_padding(p,RSA_PKCS1_PSS_PADDING)<=0||EVP_PKEY_CTX_set_rsa_pss_saltlen(p,32)<=0))goto done;
    if(signing){out->len=rsa?384:2420;out->data=OPENSSL_malloc(out->len);if(!out->data)goto done;
        ok=EVP_DigestSign(md,out->data,&out->len,in.data,in.len)>0;
    }else ok=EVP_DigestVerify(md,sig.data,sig.len,in.data,in.len)==1;
done:EVP_MD_CTX_free(md);return ok;
}
int main(void) {
    const MX_CASE *s=mx_case(0,3);CHECK(s&&s->id==0x10000003u);
    for(unsigned p=1;p<6;p++)CHECK(mx_case(p,3)==NULL);
    CHECK(mx_case(0,4)==NULL);
    MX_KEY *secret=NULL,*receiver=NULL;HS_BUFFER pub={0};
    CHECK(mx_keygen(s,&secret)&&mx_public_encode(secret,&pub));
    CHECK(mx_public_decode(s,hs_buffer_view(&pub),&receiver));
    const unsigned char *p=pub.data+8;size_t tn=u32(pub.data+4);
    EVP_PKEY *rsa=d2i_PUBKEY(NULL,&p,(long)tn);CHECK(rsa&&p==pub.data+8+tn);
    size_t qn=u32(p);p+=4;EVP_PKEY *ml=d2i_PUBKEY(NULL,&p,(long)qn);CHECK(ml&&p==pub.data+pub.len);
    const size_t sizes[]={0,64,1024,16384,65536,1048576,HS_MAX_MESSAGE_BYTES};
    for(size_t z=0;z<sizeof(sizes)/sizeof(*sizes);z++) {
        unsigned char *m=OPENSSL_malloc(sizes[z]?sizes[z]:1);CHECK(m);memset(m,0x5a,sizes[z]);HS_VIEW msg=hs_view(m,sizes[z]);
        HS_BUFFER sig={0},t=transcript(s,hs_buffer_view(&pub),msg),expected={0},outer={0},sig2={0};HS_SIGNATURE_PARTS parts;
        CHECK(mx_input(receiver,msg,ctx,app,&expected));CHECK(expected.len==t.len&&!memcmp(t.data,expected.data,t.len));
        CHECK(mx_sign(secret,msg,ctx,app,&sig)&&mx_decode_signature(s,hs_buffer_view(&sig),&parts));
        CHECK(sig.len==2816&&parts.traditional.len==384&&parts.post_quantum.len==2420);
        CHECK(native(rsa,1,0,hs_buffer_view(&t),NULL,parts.traditional));
        CHECK(native(ml,0,0,parts.traditional,NULL,parts.post_quantum));
        /* A strong-nesting input must fail, proving T is absent in the outer signature. */
        outer.len=8+t.len+parts.traditional.len;outer.data=OPENSSL_malloc(outer.len);CHECK(outer.data);
        unsigned char *q=outer.data;field(&q,hs_buffer_view(&t));field(&q,parts.traditional);
        CHECK(!native(ml,0,0,hs_buffer_view(&outer),NULL,parts.post_quantum));
        CHECK(mx_verify(receiver,msg,ctx,app,hs_buffer_view(&sig)));
        CHECK(!mx_verify(receiver,TEXT("changed"),ctx,app,hs_buffer_view(&sig)));
        CHECK(!mx_verify(receiver,msg,TEXT("changed"),app,hs_buffer_view(&sig)));
        CHECK(!mx_verify(receiver,msg,ctx,TEXT("changed"),hs_buffer_view(&sig)));
        CHECK(mx_sign(secret,msg,ctx,app,&sig2));
        memcpy(sig2.data+8,sig.data+8,384);CHECK(!mx_verify(receiver,msg,ctx,app,hs_buffer_view(&sig2)));
        if(z==2){
            for(size_t n=0;n<sig.len;n++)CHECK(!mx_verify(receiver,msg,ctx,app,hs_view(sig.data,n)));
            for(size_t n=0;n<sig.len;n++){
                sig.data[n]^=1;CHECK(!mx_verify(receiver,msg,ctx,app,hs_buffer_view(&sig)));sig.data[n]^=1;
            }
        }
        hs_buffer_free(&sig);hs_buffer_free(&sig2);hs_buffer_free(&t);hs_buffer_free(&expected);hs_buffer_free(&outer);OPENSSL_free(m);
    }
    { unsigned char b[256]={0};HS_BUFFER sig={0};
      CHECK(mx_sign(secret,hs_view(NULL,0),hs_view(b,255),hs_view(b,255),&sig));
      CHECK(mx_verify(receiver,hs_view(NULL,0),hs_view(b,255),hs_view(b,255),hs_buffer_view(&sig)));hs_buffer_free(&sig);
      CHECK(!mx_sign(secret,hs_view(NULL,1),ctx,app,&sig));
      CHECK(!mx_sign(secret,hs_view(b,HS_MAX_MESSAGE_BYTES+1),ctx,app,&sig));
      CHECK(!mx_sign(secret,TEXT("m"),hs_view(b,256),app,&sig));
      CHECK(!mx_sign(secret,TEXT("m"),ctx,hs_view(b,256),&sig));
      CHECK(!mx_sign(receiver,TEXT("m"),ctx,app,&sig));
    }
    EVP_PKEY_free(rsa);EVP_PKEY_free(ml);mx_key_free(secret);mx_key_free(receiver);hs_buffer_free(&pub);
    /* Independently generated native signatures must be accepted by the core. */
    rsa=gen("RSA");ml=gen("ML-DSA-44");int rn=i2d_PUBKEY(rsa,NULL),mn=i2d_PUBKEY(ml,NULL);
    pub.len=12+(size_t)rn+(size_t)mn;pub.data=OPENSSL_malloc(pub.len);CHECK(rn>0&&mn>0&&pub.data);
    unsigned char *w=pub.data;write32(w,s->id);w+=4;write32(w,(uint32_t)rn);w+=4;CHECK(i2d_PUBKEY(rsa,&w)==rn);
    write32(w,(uint32_t)mn);w+=4;CHECK(i2d_PUBKEY(ml,&w)==mn);
    receiver=NULL;CHECK(mx_public_decode(s,hs_buffer_view(&pub),&receiver));
    HS_VIEW msg=TEXT("independent weak nesting reference");HS_BUFFER t=transcript(s,hs_buffer_view(&pub),msg),rt={0},mq={0},sig={0};
    CHECK(native(rsa,1,1,hs_buffer_view(&t),&rt,hs_view(NULL,0)));
    CHECK(native(ml,0,1,hs_buffer_view(&rt),&mq,hs_view(NULL,0)));
    sig.len=12+rt.len+mq.len;sig.data=OPENSSL_malloc(sig.len);CHECK(sig.data);w=sig.data;write32(w,s->id);w+=4;field(&w,hs_buffer_view(&rt));field(&w,hs_buffer_view(&mq));
    CHECK(mx_verify(receiver,msg,ctx,app,hs_buffer_view(&sig)));
    hs_buffer_free(&t);hs_buffer_free(&rt);hs_buffer_free(&mq);hs_buffer_free(&sig);hs_buffer_free(&pub);mx_key_free(receiver);EVP_PKEY_free(rsa);EVP_PKEY_free(ml);
    printf("PASS: %zu A/weak checks, native OpenSSL verification and independently generated signatures\n",checks);return 0;
}
