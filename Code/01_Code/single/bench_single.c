#include "single_support.h"
#include "alignment.h"
#include "experiment.h"
#include <errno.h>
#include <math.h>
#include <stdint.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>
#ifdef __APPLE__
#include <sys/sysctl.h>
#endif
#include <openssl/evp.h>
#include <openssl/opensslv.h>
typedef struct { size_t key,round; double us; } RECORD;
typedef struct { RECORD *records; size_t len,cap; } SERIES;
typedef struct {
    char name[96]; SA_ALGORITHM algorithm; uint32_t suite;
    SA_VIEW input,context; int mu; size_t source_t_bytes;
} PROFILE;
typedef struct {
    PROFILE *profile; SA_PUBLIC_KEY *pub; SA_SECRET_KEY *sec; SA_BUFFER sig,bad; size_t pk_bytes;
} CASE;
typedef struct { CASE *item; size_t profile,key; int operation; } JOB;
enum { SIGN,VERIFY,INVALID,OP_COUNT };
static const char *operation_names[]={"sign","verify","verify_invalid"};
static uint32_t shuffle_state=20261127;
static volatile size_t sink;
static double now_us(void) { struct timespec t; REQUIRE(!clock_gettime(CLOCK_MONOTONIC,&t)); return (double)t.tv_sec*1000000.0+(double)t.tv_nsec/1000.0; }
static void timestamp(char out[32]) { time_t t=time(NULL); struct tm utc; REQUIRE(gmtime_r(&t,&utc)); REQUIRE(strftime(out,32,"%Y-%m-%dT%H:%M:%SZ",&utc)); }
static size_t setting(const char *name,size_t value,size_t min,size_t max) {
    const char *s=getenv(name); if(!s) return value;
    for(const char *p=s;*p;++p) if(*p<'0'||*p>'9') goto bad;
    char *end; errno=0; unsigned long n=strtoul(s,&end,10);
    if(*s&&!errno&&!*end&&n>=min&&n<=max) return (size_t)n;
bad: fprintf(stderr,"%s must be an integer in [%zu,%zu]\n",name,min,max); exit(1);
}
static void shuffle(JOB *jobs,size_t n) { for(size_t i=n;i>1;--i) { shuffle_state=shuffle_state*UINT32_C(1664525)+UINT32_C(1013904223); size_t j=shuffle_state%i; JOB tmp=jobs[i-1]; jobs[i-1]=jobs[j]; jobs[j]=tmp; } }
static void add(SERIES *s,size_t key,size_t round,double us) {
    if(s->len==s->cap) { s->cap=s->cap?s->cap*2:32; RECORD *p=realloc(s->records,s->cap*sizeof(*p)); REQUIRE(p); s->records=p; }
    s->records[s->len++]=(RECORD){key,round,us};
}
static int compare(const void *a,const void *b) { double x=*(const double *)a,y=*(const double *)b; return (x>y)-(x<y); }
static void statistics(const SERIES *s,double *mean,double *median,double *p95) {
    double *sorted=malloc(s->len*sizeof(*sorted)); REQUIRE(sorted&&s->len); *mean=0;
    for(size_t i=0;i<s->len;++i) { sorted[i]=s->records[i].us; *mean+=sorted[i]; }
    *mean/=(double)s->len; qsort(sorted,s->len,sizeof(*sorted),compare);
    *median=sorted[(size_t)ceil(s->len*.5)-1]; *p95=sorted[(size_t)ceil(s->len*.95)-1]; free(sorted);
}
static double median(const SERIES *s) { double a,b,c; statistics(s,&a,&b,&c); return b; }
static void string(FILE *f,const char *s) { fputc('"',f); for(const unsigned char *p=(const unsigned char *)s;*p;++p) { if(*p=='"'||*p=='\\') { fputc('\\',f); fputc(*p,f); } else if(*p<32) fprintf(f,"\\u%04x",*p); else fputc(*p,f); } fputc('"',f); }
static void digest(FILE *f,SA_VIEW v) { unsigned char d[32]; REQUIRE(EVP_Q_digest(NULL,"SHA256",NULL,v.data,v.len,d,NULL)); fputc('"',f); for(size_t i=0;i<32;++i) fprintf(f,"%02x",d[i]); fputc('"',f); }
static void series(FILE *f,const SERIES *s) {
    double a,b,c; statistics(s,&a,&b,&c);
    fprintf(f,"{\"mean_us\":%.6f,\"median_batch_mean_us\":%.6f,\"p95_batch_mean_us\":%.6f,\"samples\":[",a,b,c);
    for(size_t i=0;i<s->len;++i) fprintf(f,"%s{\"key_index\":%zu,\"round\":%zu,\"mean_us\":%.6f}",i?",":"",s->records[i].key,s->records[i].round,s->records[i].us);
    fputs("]}",f);
}
static void file_contents(FILE *out,const char *path,int hash) {
    FILE *f=fopen(path,"rb"); REQUIRE(f); EVP_MD_CTX *ctx=hash?EVP_MD_CTX_new():NULL; unsigned char buf[8192],d[32]; size_t n; unsigned int len;
    if(hash) REQUIRE(ctx&&EVP_DigestInit_ex(ctx,EVP_sha256(),NULL)>0);
    while((n=fread(buf,1,sizeof(buf),f))) { if(hash) REQUIRE(EVP_DigestUpdate(ctx,buf,n)>0); else REQUIRE(fwrite(buf,1,n,out)==n); }
    REQUIRE(!ferror(f)); REQUIRE(!fclose(f));
    if(hash) { REQUIRE(EVP_DigestFinal_ex(ctx,d,&len)>0&&len==32); fputc('"',out); for(size_t i=0;i<32;++i) fprintf(out,"%02x",d[i]); fputc('"',out); }
    EVP_MD_CTX_free(ctx);
}
static void source_hashes(FILE *out) {
    const char *paths[]={"01_实现代码/single/common.c","01_实现代码/single/ecdsa.c","01_实现代码/single/ec_schnorr.c","01_实现代码/single/mldsa.c","01_实现代码/single/internal.h","01_实现代码/single/ec_internal.h","01_实现代码/single/single.h",
        "01_实现代码/single/bench_single.c","01_实现代码/single/alignment.c","01_实现代码/single/alignment.h","01_实现代码/single/experiment.h","01_实现代码/single/single_support.h","01_实现代码/single/parameters.c","01_实现代码/apps/benchmark_single.c","Makefile","02_测试验证/vectors/single/reference.bin","02_测试验证/vectors/single/reference_manifest.json"};
    fputs("\"source_sha256\":{",out);
    for(size_t i=0;i<sizeof(paths)/sizeof(*paths);++i) { if(i) fputc(',',out); string(out,paths[i]); fputc(':',out); file_contents(out,paths[i],1); }
    fputs("},\n",out);
}
static int sign_case(CASE *x,SA_BUFFER *out) { return x->profile->mu ? sa_mldsa_sign_mu(x->sec,x->pub,x->profile->input,out) : sa_sign(x->sec,x->pub,x->profile->input,x->profile->context,out); }
static int verify_case(CASE *x,SA_VIEW sig) { return x->profile->mu ? sa_mldsa_verify_mu(x->pub,x->profile->input,sig) : sa_verify(x->pub,x->profile->input,x->profile->context,sig); }
static void setup(CASE *x,PROFILE *profile) {
    SA_BUFFER pk={0}; memset(x,0,sizeof(*x)); x->profile=profile;
    REQUIRE(sa_keygen(profile->algorithm,&x->pub,&x->sec)); REQUIRE(sa_encode_public_key(x->pub,&pk)); x->pk_bytes=pk.len; sa_buffer_free(&pk);
    REQUIRE(sign_case(x,&x->sig)); REQUIRE(verify_case(x,sa_buffer_view(&x->sig)));
    x->bad.data=OPENSSL_memdup(x->sig.data,x->sig.len); REQUIRE(x->bad.data); x->bad.len=x->sig.len; x->bad.data[0]^=1;
    REQUIRE(!verify_case(x,sa_buffer_view(&x->bad))); ERR_clear_error();
}
static void cleanup(CASE *x) { sa_public_key_free(x->pub); sa_secret_key_free(x->sec); sa_buffer_free(&x->sig); sa_buffer_free(&x->bad); }
static double batch(CASE *x,int operation,size_t count) {
    double start=now_us();
    for(size_t i=0;i<count;++i) {
        SA_BUFFER b={0}; int ok;
        if(operation==SIGN) ok=sign_case(x,&b);
        else if(operation==VERIFY) ok=verify_case(x,sa_buffer_view(&x->sig));
        else ok=!verify_case(x,sa_buffer_view(&x->bad));
        REQUIRE(ok); sink=b.len+(size_t)ok; sa_buffer_free(&b);
        if(operation==INVALID) ERR_clear_error();
    }
    return (now_us()-start)/(double)count;
}
static double keygen_batch(SA_ALGORITHM algorithm,size_t count) {
    double start=now_us(); for(size_t i=0;i<count;++i) { SA_PUBLIC_KEY *p=NULL; SA_SECRET_KEY *k=NULL; REQUIRE(sa_keygen(algorithm,&p,&k)); sa_public_key_free(p); sa_secret_key_free(k); }
    return (now_us()-start)/(double)count;
}
int sa_run_benchmark(void) {
    size_t samples=setting("HYBRID_BENCH_SAMPLES",25,5,10000),batch_size=setting("HYBRID_BENCH_BATCH",10,1,10000),keys=setting("HYBRID_BENCH_KEYS",3,1,100);
    SA_REFERENCE reference={0}; REQUIRE(sa_reference_load("02_测试验证/vectors/single/reference.bin",&reference));
    REQUIRE(!mkdir("03_实验结果/single",0755)||errno==EEXIST);
    FILE *json=fopen("03_实验结果/single/single_benchmark.json","w"),*md=fopen("03_实验结果/single/单算法基准结果.md","w"); REQUIRE(json&&md);
    char start[32],finish[32],cpu[256]="unknown"; struct utsname sys; REQUIRE(!uname(&sys)); timestamp(start);
#ifdef __APPLE__
    size_t cpu_len=sizeof(cpu); if(sysctlbyname("machdep.cpu.brand_string",cpu,&cpu_len,NULL,0)) strcpy(cpu,"unknown");
#endif
    fprintf(json,"{\n\"timestamp_utc\":\"%s\",\"environment\":{\"openssl\":",start); string(json,OpenSSL_version(OPENSSL_VERSION));
    fputs(",\"compiler\":",json); string(json,__VERSION__); fputs(",\"cpu\":",json); string(json,cpu); fputs(",\"arch\":",json); string(json,sys.machine); fputs("},\n",json);
    fprintf(json,"\"methodology\":{\"keys_per_profile_per_size\":%zu,\"samples_per_key\":%zu,\"batch_size\":%zu,\"warmup\":15,\"keygen_batch_size\":2,\"seed\":20261127,"
        "\"ordering\":\"all single-algorithm profiles, keys and operations shuffled and interleaved each round\",\"timing\":\"CLOCK_MONOTONIC; API calls, output allocation and free included; keys prepared before timing\","
        "\"inputs\":\"raw M and byte-exact public reference component inputs are reported separately\",\"key_usage\":\"fresh independent single-algorithm keys; no reference or production secret keys imported\","
        "\"external_mu\":\"ML-DSA core only; fusion mu preparation is outside this component timing\",\"quantiles\":\"nearest rank over batch means, not single-operation tail latency\"},\n",keys,samples,batch_size);
    fputs("\"parameters\":",json); file_contents(json,"03_实验结果/single/parameters.json",0); fputs(",\n",json); source_hashes(json);
    SERIES keygens[3]={{0}};
    for(int a=1;a<=3;++a) (void)keygen_batch((SA_ALGORITHM)a,5);
    for(size_t round=0;round<samples;++round) {
        JOB order[3]={{0}}; for(size_t j=0;j<3;++j) order[j].profile=j; shuffle(order,3);
        for(size_t j=0;j<3;++j) { size_t k=order[j].profile; add(&keygens[k],0,round,keygen_batch((SA_ALGORITHM)(k+1),2)); }
    }
    fputs("\"key_generation\":{",json);
    for(size_t j=0;j<3;++j) { if(j) fputc(',',json); string(json,sa_algorithm_name((SA_ALGORITHM)(j+1))); fputc(':',json); series(json,&keygens[j]); }
    fputs("},\n\"results\":[\n",json);
    fprintf(md,"# 独立单算法基准结果\n\n开始：%s。环境：%s / %s，%s。\n\n每个尺寸、每个配置 %zu 组独立单算法密钥；每项 %zu 批，每批 %zu 次，预热 15 次。单位为微秒，值为批均单次耗时中位数。\n\n",start,cpu,sys.machine,OpenSSL_version(OPENSSL_VERSION),keys,samples,batch_size);
    fputs("## 原消息 M\n\nML-DSA 原生 context 与同组件拼接套件一致；EC 算法无原生 context。三个单算法均处理相同的 M（0x5a 重复）。\n\n| M 字节 | ECDSA 签名 | EC-Schnorr 签名 | ML-DSA 签名 | ECDSA 验签 | EC-Schnorr 验签 | ML-DSA 验签 |\n| --- | --- | --- | --- | --- | --- | --- |\n",md);
    double raw[6][3][OP_COUNT]={{{0}}};
    FILE *detail=tmpfile(); REQUIRE(detail);
    fputs("\n## 对齐混合组件实际输入\n\n配置前八位为对应混合套件号；输入字节与原工程公开参考样本逐字节一致。密钥独立生成，用于组件成本剖析，不构造新的混合认证。融合 external_mu 项只测已准备 μ 的 ML-DSA 运算，不含组合公钥哈希、R 恢复或 μ 构造。\n\n| M 字节 | 配置 | 实际组件输入字节 | 签名 | 验签 | 拒绝坏签名 |\n| --- | --- | --- | --- | --- | --- |\n",detail);
    for(size_t size_index=0;size_index<SA_MESSAGE_COUNT;++size_index) {
        size_t size=SA_MESSAGE_SIZES[size_index],count=0; unsigned char *message=OPENSSL_malloc(size?size:1); REQUIRE(message); memset(message,0x5a,size);
        PROFILE profiles[12]={{0}}; SA_BUFFER inputs[5]={{0}},pq_inputs[5]={{0}}; size_t ref_index=0;
        for(int a=1;a<=3;++a) { PROFILE *p=&profiles[count++]; snprintf(p->name,sizeof(p->name),"%s.message",a==1?"ecdsa":a==2?"ec_schnorr":"mldsa44"); p->algorithm=(SA_ALGORITHM)a; p->input=sa_view(message,size); p->context=a==3?TEXT(SA_RAW_MLDSA_CONTEXT):sa_view(NULL,0); }
        for(size_t i=0;i<reference.count;++i) {
            SA_REFERENCE_CASE *r=&reference.cases[i]; if(r->message_bytes!=size) continue;
            REQUIRE(ref_index<5); REQUIRE(sa_reference_inputs(&reference,r,&inputs[ref_index],&pq_inputs[ref_index]));
            if(r->suite_id!=0x20003) {
                PROFILE *p=&profiles[count++]; p->algorithm=sa_reference_traditional(r->suite_id); p->suite=r->suite_id; p->input=sa_buffer_view(&inputs[ref_index]); p->source_t_bytes=p->input.len;
                snprintf(p->name,sizeof(p->name),"%08x.%s.input",r->suite_id,p->algorithm==SA_ECDSA?"ecdsa":"ec_schnorr");
            } else REQUIRE(sa_reference_check_mu(r,sa_buffer_view(&inputs[ref_index])));
            PROFILE *p=&profiles[count++]; p->algorithm=SA_ML_DSA_44; p->suite=r->suite_id; p->input=sa_buffer_view(&pq_inputs[ref_index]); p->context=r->native_context; p->mu=r->suite_id==0x20003; p->source_t_bytes=inputs[ref_index].len;
            snprintf(p->name,sizeof(p->name),"%08x.mldsa44.%s",r->suite_id,p->mu?"external_mu":"input"); ++ref_index;
        }
        REQUIRE(count==12&&ref_index==5);
        CASE *cases=calloc(count*keys,sizeof(*cases)); JOB *jobs=calloc(count*keys*OP_COUNT,sizeof(*jobs)); SERIES timings[12][OP_COUNT]={{{0}}}; REQUIRE(cases&&jobs);
        size_t job_count=0;
        for(size_t i=0;i<count;++i) for(size_t k=0;k<keys;++k) {
            CASE *x=&cases[i*keys+k]; setup(x,&profiles[i]);
            for(int op=0;op<OP_COUNT;++op) { (void)batch(x,op,15); jobs[job_count++]=(JOB){x,i,k,op}; }
        }
        for(size_t round=0;round<samples;++round) { shuffle(jobs,job_count); for(size_t i=0;i<job_count;++i) { JOB *j=&jobs[i]; add(&timings[j->profile][j->operation],j->key,round,batch(j->item,j->operation,batch_size)); } }
        fprintf(json,"%s{\"message_bytes\":%zu,\"profiles\":[",size_index?",\n":"",size);
        for(size_t i=0;i<count;++i) {
            PROFILE *p=&profiles[i]; if(i) fputc(',',json);
            fputs("{\"id\":",json); string(json,p->name); fputs(",\"algorithm\":",json); string(json,sa_algorithm_name(p->algorithm));
            fprintf(json,",\"reference_suite_id\":%u,\"input_kind\":\"%s\",\"input_bytes\":%zu,\"source_t_bytes\":%zu,\"native_context\":",p->suite,!p->suite?"M":p->mu?"external_mu":p->algorithm==SA_ML_DSA_44&&!strcmp(sa_reference_mode(p->suite),"nested")?"nested_outer":"T",p->input.len,p->source_t_bytes);
            char context[256]={0}; if(p->context.len) memcpy(context,p->context.data,p->context.len); string(json,context);
            fprintf(json,",\"signature_bytes\":%zu,\"public_key_spki_bytes\":%zu,\"input_sha256\":",cases[i*keys].sig.len,cases[i*keys].pk_bytes); digest(json,p->input);
            fputs(",\"timings\":{",json);
            for(int op=0;op<OP_COUNT;++op) { if(op) fputc(',',json); string(json,operation_names[op]); fputc(':',json); series(json,&timings[i][op]); if(i<3) raw[size_index][i][op]=median(&timings[i][op]); }
            fputs("}}",json);
            if(i>=3) fprintf(detail,"| %zu | %s | %zu | %.2f | %.2f | %.2f |\n",size,p->name,p->input.len,median(&timings[i][SIGN]),median(&timings[i][VERIFY]),median(&timings[i][INVALID]));
            for(int op=0;op<OP_COUNT;++op) free(timings[i][op].records);
        }
        fputs("]}",json);
        fprintf(md,"| %zu | %.2f | %.2f | %.2f | %.2f | %.2f | %.2f |\n",size,raw[size_index][0][SIGN],raw[size_index][1][SIGN],raw[size_index][2][SIGN],raw[size_index][0][VERIFY],raw[size_index][1][VERIFY],raw[size_index][2][VERIFY]);
        for(size_t i=0;i<count*keys;++i) cleanup(&cases[i]);
        for(size_t i=0;i<5;++i) { sa_buffer_free(&inputs[i]); sa_buffer_free(&pq_inputs[i]); }
        free(cases); free(jobs); OPENSSL_free(message); printf("Completed M=%zu, 12 independent profiles\n",size); fflush(stdout);
    }
    timestamp(finish); fprintf(json,"\n],\"completed_utc\":\"%s\"\n}\n",finish);
    rewind(detail); char buf[8192]; size_t bytes; while((bytes=fread(buf,1,sizeof(buf),detail))) REQUIRE(fwrite(buf,1,bytes,md)==bytes); REQUIRE(!ferror(detail)); fclose(detail);
    fputs("\n## 密钥生成与范围\n\n",md);
    for(size_t i=0;i<3;++i) { fprintf(md,"%s KeyGen：%.2f 微秒（每次只生成该算法的一对密钥，含公钥准备和对象释放）。\n\n",sa_algorithm_name((SA_ALGORITHM)(i+1)),median(&keygens[i])); free(keygens[i].records); }
    fprintf(md,"结束：%s。\n\n",finish);
    fputs("单算法原始签名为 64、64、2420 字节，没有混合封装。SPKI 分别为 91、91、1334 字节。消息长度、填充字节、曲线、哈希、ML-DSA-44 参数、随机模式、原生 context 和参考输入均已对齐。\n\n"
        "这是独立单算法及组件成本测量。原混合工程没有被修改；不与旧轮次的混合耗时直接拼接作精确模式排名。完整混合接口另含 T 构造、封装、关联检查及融合处理。单机串行结果、批均值 P95 不等于普遍性能或单次操作尾延迟。\n",md);
    REQUIRE(!ferror(json)&&!ferror(md)); REQUIRE(!fclose(json)); REQUIRE(!fclose(md)); sa_reference_free(&reference);
    puts("Saved results/single_benchmark.json and results/单算法基准结果.md"); return 0;
}
