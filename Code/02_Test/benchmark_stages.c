/* Same-operation component profiling for all six pairs and three modes. */
#include "experiment_matrix.h"
#include "hybrid_support.h"
#include "stage_profile.h"
#include <sys/resource.h>

/* Defaults preserve the historical runner; remeasurement sets these at build. */
#ifndef SP_KEYS
#define SP_KEYS 3
#endif
#ifndef SP_KEYGEN_KEYS
#define SP_KEYGEN_KEYS SP_KEYS
#endif
_Static_assert(SP_KEYGEN_KEYS >= SP_KEYS && SP_KEYS > 0, "invalid sample counts");

static const size_t sizes[] = {0,64,1024,16384,65536,1048576};
static const HS_VIEW context = {(const unsigned char *)"benchmark",9};
static const HS_VIEW app = {(const unsigned char *)"hybrid-review",13};
static size_t checks;
static void check(int ok) { REQUIRE(ok); ++checks; }
static FILE *open_suffix(const char *prefix,const char *suffix,const char *mode) {
    char p[2048]; int n=snprintf(p,sizeof(p),"%s.%s",prefix,suffix);
    REQUIRE(n>0&&(size_t)n<sizeof(p)); FILE *f=fopen(p,mode); REQUIRE(f); return f;
}
static void save(const char *prefix,const char *suffix,HS_VIEW value) {
    FILE *f=open_suffix(prefix,suffix,"wb"); REQUIRE(fwrite(value.data,1,value.len,f)==value.len); REQUIRE(!fclose(f));
}
static HS_BUFFER load(const char *prefix,const char *suffix) {
    HS_BUFFER b={0}; FILE *f=open_suffix(prefix,suffix,"rb");
    REQUIRE(!fseek(f,0,SEEK_END)); long n=ftell(f); REQUIRE(n>=0&&n<20000000); rewind(f);
    b.data=OPENSSL_malloc(n?(size_t)n:1); b.len=(size_t)n; REQUIRE(b.data);
    REQUIRE(fread(b.data,1,b.len,f)==b.len); REQUIRE(!fclose(f)); return b;
}
static void functional(const MX_CASE *s,const MX_KEY *key,const MX_KEY *receiver,HS_VIEW m,const HS_BUFFER *sig) {
    HS_SIGNATURE_PARTS parts; HS_BUFFER second={0},copy={0};
    check(mx_decode_signature(s,hs_buffer_view(sig),&parts));
    check(mx_verify(receiver,m,context,app,hs_buffer_view(sig)));
    check(!mx_verify(receiver,TEXT("changed"),context,app,hs_buffer_view(sig)));
    check(!mx_verify(receiver,m,TEXT("changed"),app,hs_buffer_view(sig)));
    check(!mx_verify(receiver,m,context,TEXT("changed"),hs_buffer_view(sig)));
    check(!mx_verify(receiver,m,context,app,hs_view(sig->data,sig->len-1)));
    copy.data=OPENSSL_memdup(sig->data,sig->len); copy.len=sig->len; REQUIRE(copy.data);
    copy.data[8]^=1; check(!mx_verify(receiver,m,context,app,hs_buffer_view(&copy)));
    memcpy(copy.data,sig->data,sig->len); copy.data[12+parts.traditional.len]^=1;
    check(!mx_verify(receiver,m,context,app,hs_buffer_view(&copy)));
    REQUIRE(mx_sign(key,m,context,app,&second)); memcpy(copy.data,sig->data,sig->len);
    memcpy(copy.data+8,second.data+8,parts.traditional.len);
    check(mx_verify(receiver,m,context,app,hs_buffer_view(&copy))==(s->mode==0));
    hs_buffer_free(&copy); hs_buffer_free(&second);
}
static void record(FILE *f,const MX_CASE *s,const char *op,size_t bytes,size_t key,size_t round,size_t batch,const SP_STATE *v) {
    fprintf(f,"{\"type\":\"sample\",\"pair\":\"%c\",\"mode\":\"%s\",\"operation\":\"%s\",\"message_bytes\":%zu,\"key_index\":%zu,\"round\":%zu,\"batch_size\":%zu,\"wall_us\":[%.9f,%.9f,%.9f],\"cpu_us\":[%.9f,%.9f,%.9f],\"total_wall_us\":%.9f,\"total_cpu_us\":%.9f}\n",
        'A'+(int)s->pair,s->mode_name,op,bytes,key,round,batch,
        v->wall[0]/batch,v->wall[1]/batch,v->wall[2]/batch,
        v->cpu[0]/batch,v->cpu[1]/batch,v->cpu[2]/batch,v->total_wall/batch,v->total_cpu/batch);
}
static void accumulate(SP_STATE *sum,const SP_STATE *v) {
    for(size_t i=0;i<SP_STAGES;i++){sum->wall[i]+=v->wall[i];sum->cpu[i]+=v->cpu[i];}
    sum->total_wall+=v->total_wall;sum->total_cpu+=v->total_cpu;
}
static void timestamp(char text[32]) {
    time_t t=time(NULL);struct tm utc;REQUIRE(gmtime_r(&t,&utc));
    REQUIRE(strftime(text,32,"%Y-%m-%dT%H:%M:%SZ",&utc));
}
int main(int argc,char **argv) {
    int verifying=argc==5&&!strcmp(argv[1],"--verify");
    REQUIRE((verifying||argc==4));
    const char *pair=argv[verifying?2:1],*mode=argv[verifying?3:2],*prefix=argv[verifying?4:3];
    REQUIRE(strlen(pair)==1&&pair[0]>='A'&&pair[0]<='F');
    unsigned mode_id=!strcmp(mode,"concat")?0:!strcmp(mode,"nested")?1:!strcmp(mode,"fused")?2:!strcmp(mode,"weak")?3:4;
    const MX_CASE *s=mx_case((unsigned)(pair[0]-'A'),mode_id); REQUIRE(s&&s->available);
    if(verifying){
        MX_KEY *receiver=NULL; HS_BUFFER pk=load(prefix,"public_key.bin"),sig=load(prefix,"signature.bin"),msg=load(prefix,"message.bin"),t=load(prefix,"transcript.bin"),expected={0};
        REQUIRE(mx_public_decode(s,hs_buffer_view(&pk),&receiver));
        REQUIRE(mx_verify(receiver,hs_buffer_view(&msg),context,app,hs_buffer_view(&sig)));
        REQUIRE(mx_input(receiver,hs_buffer_view(&msg),context,app,&expected));
        REQUIRE(t.len==expected.len&&!memcmp(t.data,expected.data,t.len));
        mx_key_free(receiver);hs_buffer_free(&pk);hs_buffer_free(&sig);hs_buffer_free(&msg);hs_buffer_free(&t);hs_buffer_free(&expected);
        printf("PASS: original core verified profiled %s/%s public vector\n",pair,mode);return 0;
    }
    FILE *out=open_suffix(prefix,"samples.ndjson","w");char time_text[32];timestamp(time_text);
    fprintf(out,"{\"type\":\"start\",\"pair\":\"%c\",\"mode\":\"%s\",\"started_utc\":\"%s\"}\n",pair[0],mode,time_text);
    for(size_t key=0;key<SP_KEYGEN_KEYS;key++){
        MX_KEY *secret=NULL,*receiver=NULL;HS_BUFFER public={0};SP_STATE gen={0};SP_GUARD root;
        sp_active=&gen;sp_enter(&root,SP_OTHER);REQUIRE(mx_keygen(s,&secret));sp_leave(&root);sp_active=NULL;
        record(out,s,"keygen",0,key,0,1,&gen);
        if(key>=SP_KEYS){mx_key_free(secret);continue;}
        REQUIRE(mx_public_encode(secret,&public)&&mx_public_decode(s,hs_buffer_view(&public),&receiver));
        for(size_t z=0;z<sizeof(sizes)/sizeof(*sizes);z++){
            unsigned char *message=OPENSSL_malloc(sizes[z]?sizes[z]:1);REQUIRE(message);memset(message,0x5a,sizes[z]);HS_VIEW m=hs_view(message,sizes[z]);
            HS_BUFFER sig={0};REQUIRE(mx_sign(secret,m,context,app,&sig));functional(s,secret,receiver,m,&sig);
            if(z==2&&key==0){HS_BUFFER t={0};REQUIRE(mx_input(receiver,m,context,app,&t));save(prefix,"public_key.bin",hs_buffer_view(&public));save(prefix,"signature.bin",hs_buffer_view(&sig));save(prefix,"message.bin",m);save(prefix,"transcript.bin",hs_buffer_view(&t));hs_buffer_free(&t);}
            for(size_t round=0;round<30;round++)for(size_t j=0;j<2;j++){
                size_t op=(round+key+j)%2;SP_STATE batch={0};
                for(size_t b=0;b<(round<5?1:10);b++){
                    SP_STATE v={0};HS_BUFFER result={0};sp_active=round<5?NULL:&v;sp_enter(&root,SP_OTHER);
                    if(!op){REQUIRE(mx_sign(secret,m,context,app,&result));hs_buffer_free(&result);}
                    else REQUIRE(mx_verify(receiver,m,context,app,hs_buffer_view(&sig)));
                    sp_leave(&root);sp_active=NULL;accumulate(&batch,&v);
                }
                if(round>=5)record(out,s,op?"verify":"sign",sizes[z],key,round-5,10,&batch);
            }
            hs_buffer_free(&sig);OPENSSL_free(message);
        }
        hs_buffer_free(&public);mx_key_free(receiver);mx_key_free(secret);
    }
    struct rusage usage;REQUIRE(!getrusage(RUSAGE_SELF,&usage));timestamp(time_text);
    fprintf(out,"{\"type\":\"complete\",\"checks_passed\":%zu,\"completed_utc\":\"%s\",\"peak_rss_bytes\":%llu}\n",checks,time_text,(unsigned long long)usage.ru_maxrss);
    REQUIRE(!fclose(out));printf("PASS: %s/%s; %zu functional checks; %d keygens, %d signing keys, 25 batches x 10 operations, six message lengths\n",pair,mode,checks,SP_KEYGEN_KEYS,SP_KEYS);return 0;
}
