#include "experiment_matrix.h"
#include "hybrid_support.h"
#include <openssl/err.h>
static size_t checks;
#define CHECK(x) do {if(!(x)){fprintf(stderr,"Matrix check failed: %s:%d: %s (%s)\n",__FILE__,__LINE__,#x,mx_error());ERR_print_errors_fp(stderr);return 1;}++checks;}while(0)
int main(void){
    const unsigned char msg[]={0,1,255,128,0,67},context[]={0,255,3};
    HS_VIEW m=hs_view(msg,sizeof(msg)),c=hs_view(context,sizeof(context)),a=TEXT("matrix-test");
    size_t implemented=0,missing=0;
    for(unsigned p=0;p<6;p++)for(unsigned mode=0;mode<3;mode++){
        const MX_CASE *spec=mx_case(p,mode);MX_KEY *key=NULL,*receiver=NULL,*other=NULL;
        HS_BUFFER pub={0},sig={0},sig2={0},copy={0};HS_SIGNATURE_PARTS s;
        CHECK(spec!=NULL);
        if(!spec->available){CHECK(!mx_keygen(spec,&key));CHECK(!key);printf("MISSING: %c/%s (%s)\n",'A'+(int)p,spec->mode_name,spec->status);missing++;continue;}
        CHECK(mx_keygen(spec,&key));CHECK(mx_public_encode(key,&pub));
        CHECK(mx_public_decode(spec,hs_buffer_view(&pub),&receiver));
        CHECK(mx_sign(key,m,c,a,&sig));CHECK(mx_decode_signature(spec,hs_buffer_view(&sig),&s));
        CHECK(mx_verify(key,m,c,a,hs_buffer_view(&sig)));CHECK(mx_verify(receiver,m,c,a,hs_buffer_view(&sig)));
        CHECK(!mx_verify(receiver,TEXT("other"),c,a,hs_buffer_view(&sig)));
        CHECK(!mx_verify(receiver,m,TEXT("other"),a,hs_buffer_view(&sig)));
        CHECK(!mx_verify(receiver,m,c,TEXT("other"),hs_buffer_view(&sig)));
        CHECK(!mx_sign(receiver,m,c,a,&sig2));
        CHECK(mx_sign(key,hs_view(NULL,0),hs_view(NULL,0),hs_view(NULL,0),&sig2));
        CHECK(mx_verify(receiver,hs_view(NULL,0),hs_view(NULL,0),hs_view(NULL,0),hs_buffer_view(&sig2)));hs_buffer_free(&sig2);
        for(size_t i=0;i<sig.len;i++)CHECK(!mx_verify(receiver,m,c,a,hs_view(sig.data,i)));
        copy.data=OPENSSL_malloc(sig.len+1);CHECK(copy.data);copy.len=sig.len+1;memcpy(copy.data,sig.data,sig.len);copy.data[sig.len]=0;
        CHECK(!mx_verify(receiver,m,c,a,hs_buffer_view(&copy)));copy.len=sig.len;
        memcpy(copy.data,sig.data,sig.len);copy.data[8]^=1;CHECK(!mx_verify(receiver,m,c,a,hs_buffer_view(&copy)));
        memcpy(copy.data,sig.data,sig.len);copy.data[12+s.traditional.len]^=1;CHECK(!mx_verify(receiver,m,c,a,hs_buffer_view(&copy)));
        memcpy(copy.data,sig.data,sig.len);write32(copy.data+4,UINT32_MAX);CHECK(!mx_verify(receiver,m,c,a,hs_buffer_view(&copy)));
        memcpy(copy.data,sig.data,sig.len);write32(copy.data,spec->id+1);CHECK(!mx_verify(receiver,m,c,a,hs_buffer_view(&copy)));
        if((p==2&&mode!=2)||p==3){
            unsigned char ec_sig[64],reflected[64];
            memcpy(ec_sig,s.traditional.data,32);
            memcpy(ec_sig+32,s.traditional.data+(mode==2?40:32),32);
            CHECK(reflect_ecdsa(hs_view(ec_sig,64),reflected));
            memcpy(copy.data,sig.data,sig.len);
            memcpy(copy.data+8+(mode==2?40:32),reflected+32,32);
            CHECK(mx_verify(receiver,m,c,a,hs_buffer_view(&copy))==(mode!=1));
            printf("PROPERTY: %c/%s accepts ECDSA s->n-s: %s\n",'A'+(int)p,spec->mode_name,mode!=1?"yes":"no");
        }
        if(mode==2&&(p==2||p==4)){
            /* Relabel BOTH the public bundle and signature to the other
             * Silithium profile: parsing succeeds, transcript binding rejects. */
            const MX_CASE *alias=mx_case(p==2?4:2,2);HS_BUFFER changed={0};
            CHECK(s.traditional.len==32&&s.post_quantum.len==2420);
            CHECK(mx_public_encode(key,&changed));write32(changed.data,alias->id);
            CHECK(mx_public_decode(alias,hs_buffer_view(&changed),&other));
            memcpy(copy.data,sig.data,sig.len);write32(copy.data,alias->id);
            HS_SIGNATURE_PARTS decoded;CHECK(mx_decode_signature(alias,hs_buffer_view(&copy),&decoded));
            CHECK(!mx_verify(other,m,c,a,hs_buffer_view(&copy)));
            mx_key_free(other);other=NULL;hs_buffer_free(&changed);
            printf("PROPERTY: %c/fused shares Silithium Figure10 kernel; cross-profile relabel rejected\n",'A'+(int)p);
        }
        CHECK(mx_sign(key,m,c,a,&sig2));
        memcpy(copy.data,sig.data,sig.len);memcpy(copy.data+8,sig2.data+8,s.traditional.len);
        /* Parallel components may be mixed; binding constructions reject it.
         * Kwon explicitly permits selective component verification and is tested
         * via its shared random field rather than treated as Silithium. */
        CHECK(mx_verify(receiver,m,c,a,hs_buffer_view(&copy))==(mode==0));
        for(unsigned target=0;target<3;target++)if(target!=mode&&mx_case(p,target)->available){
            HS_BUFFER changed={0};CHECK(mx_public_encode(key,&changed));write32(changed.data,mx_case(p,target)->id);
            CHECK(mx_public_decode(mx_case(p,target),hs_buffer_view(&changed),&other));
            CHECK(!mx_verify(other,m,c,a,hs_buffer_view(&sig)));mx_key_free(other);other=NULL;hs_buffer_free(&changed);
        }
        {unsigned char boundary[256]={0};HS_BUFFER tmp={0};
            CHECK(!mx_sign(key,m,hs_view(boundary,256),a,&tmp));
            CHECK(!mx_sign(key,m,c,hs_view(boundary,256),&tmp));
            CHECK(!mx_sign(key,hs_view(NULL,1),c,a,&tmp));
            CHECK(mx_sign(key,hs_view(NULL,0),hs_view(boundary,255),hs_view(boundary,255),&tmp));
            CHECK(mx_verify(receiver,hs_view(NULL,0),hs_view(boundary,255),hs_view(boundary,255),hs_buffer_view(&tmp)));hs_buffer_free(&tmp);
        }
        CHECK(!mx_public_decode(spec,hs_view(pub.data,pub.len-1),&other));CHECK(other==NULL);
        CHECK(mx_keygen(spec,&other));CHECK(!mx_verify(other,m,c,a,hs_buffer_view(&sig)));mx_key_free(other);other=NULL;
        printf("PASS: %c/%s %s; pk=%zu, signature=%zu\n",'A'+(int)p,spec->mode_name,spec->construction,pub.len,sig.len);
        implemented++;hs_buffer_free(&pub);hs_buffer_free(&sig);hs_buffer_free(&sig2);hs_buffer_free(&copy);mx_key_free(receiver);mx_key_free(key);ERR_clear_error();
    }
    CHECK(implemented==18&&missing==0);printf("PASS: %zu matrix checks; %zu implemented cells; %zu explicit missing cells\n",checks,implemented,missing);return 0;
}
