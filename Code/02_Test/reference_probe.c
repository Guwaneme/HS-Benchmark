/* TEST ADAPTER ONLY: compiled against a TEMPORARY COPY of the reference project.
 * Not part of libsingle.a or any standalone production algorithm.
 */
#include "internal.h"
#include "ec_internal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/crypto.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"reference probe failed at %d\n",__LINE__); exit(1); } } while(0)
static void bytes(FILE *f, const void *p, size_t n) { CHECK(fwrite(p,1,n,f)==n); }
static void u32(FILE *f, uint32_t x) { unsigned char b[4]={(unsigned char)(x>>24),(unsigned char)(x>>16),(unsigned char)(x>>8),(unsigned char)x}; bytes(f,b,4); }
static void field(FILE *f, HS_VIEW v) { u32(f,(uint32_t)v.len); bytes(f,v.data,v.len); }
static void digest(FILE *f, HS_VIEW v) { unsigned char d[32]; CHECK(EVP_Q_digest(NULL,"SHA256",NULL,v.data,v.len,d,NULL)); bytes(f,d,32); }
int main(int argc,char **argv) {
    const HS_SUITE *suites[]={&HS_CONCAT,&HS_NESTED,&HS_SCHNORR_CONCAT,&HS_SCHNORR_NESTED,&HS_FUSED};
    const size_t sizes[]={0,64,1024,16384,65536,1048576};
    HS_VIEW ctx=hs_view("benchmark",9),app=hs_view("hybrid-review",13);
    CHECK(argc==2); FILE *f=fopen(argv[1],"wb"); CHECK(f);
    bytes(f,"SAALIGN1",8); u32(f,30); field(f,ctx); field(f,app);
    for(size_t j=0;j<5;++j) {
        HS_PUBLIC_KEY *p=NULL; HS_SECRET_KEY *k=NULL; HS_BUFFER pk={0};
        CHECK(hs_keygen(suites[j],&p,&k)); CHECK(hs_encode_public_key(p,&pk));
        for(size_t i=0;i<6;++i) {
            unsigned char *m=OPENSSL_malloc(sizes[i]?sizes[i]:1); CHECK(m); memset(m,0x5a,sizes[i]);
            HS_BUFFER t={0},sig={0},pq={0}; HS_SIGNATURE_PARTS parts; unsigned char mu[64]={0};
            CHECK(hs_encode_signing_input(p,hs_view(m,sizes[i]),ctx,app,&t));
            CHECK(hs_sign(k,p,hs_view(m,sizes[i]),ctx,app,&sig));
            CHECK(hs_verify(p,hs_view(m,sizes[i]),ctx,app,hs_buffer_view(&sig)));
            CHECK(hs_decode_signature(suites[j],hs_buffer_view(&sig),&parts));
            if(j==4) {
                HS_EC ec; unsigned char r[33]; CHECK(hs_ec_init(&ec,p->t,0));
                CHECK(hs_ec_recover(&ec,parts.post_quantum.data,parts.traditional,r));
                HS_VIEW pieces[]={hs_view(p->fused_tr,64),hs_view(r,33),hs_buffer_view(&t)};
                CHECK(hs_shake(pieces,3,mu,64)); hs_ec_clear(&ec);
            } else CHECK(hs_encode_pq_input(suites[j],hs_buffer_view(&t),parts.traditional,&pq));
            u32(f,hs_suite_id(suites[j])); u32(f,(uint32_t)sizes[i]);
            field(f,j==4?hs_view(NULL,0):hs_view(hs_suite_name(suites[j]),strlen(hs_suite_name(suites[j]))));
            field(f,hs_buffer_view(&pk)); field(f,hs_buffer_view(&sig)); digest(f,hs_buffer_view(&t));
            digest(f,j==4?hs_view(mu,64):hs_buffer_view(&pq)); field(f,hs_view(mu,j==4?64:0));
            hs_buffer_free(&t); hs_buffer_free(&sig); hs_buffer_free(&pq); OPENSSL_free(m);
        }
        hs_buffer_free(&pk); hs_public_key_free(p); hs_secret_key_free(k);
    }
    CHECK(fclose(f)==0); puts("PASS: 30 public component vectors generated in isolated reference copy"); return 0;
}
