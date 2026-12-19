#if defined(BENCH_MANAGER)
/* HYBRID_KEY100_MANAGER_BEGIN */
#include "experiment_matrix.h"
#include "stage_profile.h"
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <signal.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <pthread.h>
#include <sys/qos.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#define NEED(x) do{if(!(x)){fprintf(stderr,"MANAGER FAIL line %d: %s: %s / %s\n",__LINE__,#x,strerror(errno),mx_error());exit(2);}}while(0)
static pid_t child_pid=0;
static unsigned key_count=100;
static unsigned global_warm_calls=1000,warm_min_cpu_seconds=0;
static int global_warm_override=0;
static unsigned warm_number(const char*v,unsigned lo,unsigned hi){char*end=NULL;errno=0;unsigned long n=strtoul(v,&end,10);NEED(!errno&&*v&&end&&!*end&&n>=lo&&n<=hi);return(unsigned)n;}
static int target_pair=-1;
static int pair_enabled(unsigned p){return target_pair<0||p==(unsigned)target_pair;}
static const char *selected_pair_name(void){return target_pair<0?"all":target_pair==0?"A":"C";}
static unsigned active_pair_count(void){return target_pair<0?6u:1u;}
static uint64_t schedule_state=202612050600ull;
static unsigned schedule_next(void){schedule_state^=schedule_state>>12;schedule_state^=schedule_state<<25;schedule_state^=schedule_state>>27;return(unsigned)(schedule_state*2685821657736338717ull>>32);}
static void cancel(int sig){if(child_pid>0){if(kill(-child_pid,sig)<0&&errno==ESRCH)kill(child_pid,sig);while(waitpid(child_pid,NULL,0)<0&&errno==EINTR){}}_exit(128+sig);}
static uint64_t ns(clockid_t c){struct timespec t;NEED(!clock_gettime(c,&t));return(uint64_t)t.tv_sec*1000000000ull+t.tv_nsec;}
static void digest(HS_VIEW v,char out[65]){unsigned char d[32];size_t n=0;NEED(EVP_Q_digest(NULL,"SHA256",NULL,v.data,v.len,d,&n)&&n==32);for(int i=0;i<32;i++)snprintf(out+2*i,3,"%02x",d[i]);}
static int start_child(const char*exe,const char*out,const char*kind,const char*binsha,const char*archive_sha,int*write_fd){int data[2],ready[2];NEED(!pipe(data)&&!pipe(ready));pid_t p=fork();NEED(p>=0);if(!p){NEED(!setpgid(0,0));close(data[1]);close(ready[0]);char kfd[32],rfd[32];snprintf(kfd,sizeof(kfd),"%d",data[0]);snprintf(rfd,sizeof(rfd),"%d",ready[1]);const char*keystr=!strcmp(kind,"formal")?"100":!strcmp(kind,"smoke")?"2":"5";const char*batches=!strcmp(kind,"smoke")?"2":"20";const char*batch=!strcmp(kind,"smoke")?"1":"5";char warm[32],mincpu[32];snprintf(warm,sizeof(warm),"%u",global_warm_override?global_warm_calls:!strcmp(kind,"smoke")?10u:1000u);snprintf(mincpu,sizeof(mincpu),"%u",warm_min_cpu_seconds);const char*keywarm=!strcmp(kind,"smoke")?"10":"100";
 char logname[4096];NEED(snprintf(logname,sizeof(logname),"%s/child_stderr.log",out)>0);int log=open(logname,O_WRONLY|O_CREAT|O_EXCL,0600);NEED(log>=0);NEED(dup2(log,STDERR_FILENO)>=0);close(log);execl(exe,exe,"--kind",kind,"--out",out,"--key-fd",kfd,"--ready-fd",rfd,"--warm-calls",warm,"--warm-min-cpu-seconds",mincpu,"--keys",keystr,"--key-warm-calls",keywarm,"--batches",batches,"--batch",batch,"--seed","202612050019","--binary-sha",binsha,"--archive-sha",archive_sha,"--pair",selected_pair_name(),(char*)NULL);_exit(127);}
 child_pid=p;(void)setpgid(p,p);close(data[0]);close(ready[1]);char r=0;ssize_t n;do{n=read(ready[0],&r,1);}while(n<0&&errno==EINTR);close(ready[0]);NEED(n==1&&r=='R');*write_fd=data[1];return(int)p;}
static void finish_child(int p,int fd,MX_KEY_SNAPSHOT*s[100][6],MX_KEY_SNAPSHOT*u[100][6]){for(unsigned k=0;k<key_count;k++)for(int i=0;i<6;i++)if(pair_enabled((unsigned)i)){NEED(mx_key_snapshot_send(s[k][i],fd));NEED(mx_key_snapshot_send(u[k][i],fd));}NEED(!close(fd));int status;NEED(waitpid(p,&status,0)==p);child_pid=0;NEED(WIFEXITED(status)&&WEXITSTATUS(status)==0);}
int main(int argc,char**argv){NEED(argc>=9);for(int i=9;i<argc;i++){if(!strcmp(argv[i],"all")||!strcmp(argv[i],"A")||!strcmp(argv[i],"C")){target_pair=!strcmp(argv[i],"A")?0:!strcmp(argv[i],"C")?2:-1;}else{NEED(i+1<argc);if(!strcmp(argv[i],"--global-warm-calls")){global_warm_calls=warm_number(argv[++i],1,1000000);global_warm_override=1;}else if(!strcmp(argv[i],"--warm-min-cpu-seconds")){warm_min_cpu_seconds=warm_number(argv[++i],0,86400);}else NEED(0);}}const char*primary=argv[1],*profile=argv[2],*out=argv[3],*kind=argv[4];NEED(!strcmp(kind,"smoke")||!strcmp(kind,"diagnostic")||!strcmp(kind,"formal"));key_count=!strcmp(kind,"formal")?100u:!strcmp(kind,"smoke")?2u:5u;unsigned native_batch=!strcmp(kind,"smoke")?1u:5u,effective_warm=global_warm_override?global_warm_calls:!strcmp(kind,"smoke")?10u:1000u;NEED(effective_warm%native_batch==0&&(!warm_min_cpu_seconds||(effective_warm>=100u*native_batch&&effective_warm%(100u*native_batch)==0)));signal(SIGPIPE,SIG_IGN);signal(SIGTERM,cancel);signal(SIGINT,cancel);NEED(!pthread_set_qos_class_self_np(QOS_CLASS_USER_INITIATED,0));const char*lock_path=getenv("HYBRID_BENCH_LOCK_FILE");if(!lock_path||!*lock_path)lock_path="/private/tmp/hybrid_key100_cpu_timing.lock";int lock=open(lock_path,O_CREAT|O_RDWR,0600);NEED(lock>=0&&!flock(lock,LOCK_EX|LOCK_NB));char pdir[4096],qdir[4096],name[4096];NEED(snprintf(pdir,sizeof(pdir),"%s/primary",out)>0&&snprintf(qdir,sizeof(qdir),"%s/profile",out)>0);NEED(!mkdir(out,0700)&&!mkdir(pdir,0700)&&!mkdir(qdir,0700));
 snprintf(name,sizeof(name),"%s/keygen_warmup.csv",out);FILE*warm=fopen(name,"wx");NEED(warm);fputs("pair,warmup_keygen_calls,warmup_cpu_elapsed_ns\n",warm);
 for(unsigned pair=0;pair<6;pair++)if(pair_enabled(pair)){unsigned count=0;uint64_t start=ns(CLOCK_THREAD_CPUTIME_ID);do{MX_KEY*k=NULL;NEED(mx_keygen(mx_case(pair,0),&k));mx_key_free(k);count++;NEED(count<200000);}while(count<(!strcmp(kind,"smoke")?2u:32u)||(strcmp(kind,"smoke")&&ns(CLOCK_THREAD_CPUTIME_ID)-start<2000000000ull));fprintf(warm,"%c,%u,%llu\n",'A'+pair,count,(unsigned long long)(ns(CLOCK_THREAD_CPUTIME_ID)-start));}NEED(!fclose(warm));fprintf(stderr,"MANAGER keygen backend warmup complete; starting primary warmup\n");fflush(stderr);
 int fd=0,p=start_child(primary,pdir,kind,argv[5],argv[6],&fd);fprintf(stderr,"MANAGER primary ready; generating shared formal keypairs\n");fflush(stderr);
 MX_KEY*keys[100][6]={{0}};MX_KEY_SNAPSHOT*sec[100][6]={{0}},*pub[100][6]={{0}};snprintf(name,sizeof(name),"%s/keygen.csv",out);FILE*kg=fopen(name,"wx");NEED(kg);fputs("key_index,pair,wall_us,cpu_us,traditional_wall_us,pq_wall_us,other_wall_us,traditional_cpu_us,pq_cpu_us,other_cpu_us,component_sha256,public_key_bytes,measured_keygen_calls\n",kg);
 for(unsigned k=0;k<key_count;k++){unsigned order[6]={0,1,2,3,4,5};for(unsigned n=6;n>1;n--){unsigned j=schedule_next()%n,t=order[n-1];order[n-1]=order[j];order[j]=t;}for(unsigned rank=0;rank<6;rank++){unsigned pair=order[rank];if(!pair_enabled(pair))continue;SP_STATE v={0};sp_active=&v;{SP_SCOPE(SP_OTHER);NEED(mx_keygen(mx_case(pair,0),&keys[k][pair]));}sp_active=NULL;NEED(!v.top);HS_BUFFER encoded={0};NEED(mx_public_encode(keys[k][pair],&encoded));char sha[65];digest(hs_view(encoded.data+4,encoded.len-4),sha);fprintf(kg,"%u,%c,%.9f,%.9f,%.9f,%.9f,%.9f,%.9f,%.9f,%.9f,%s,%zu,1\n",k,'A'+pair,v.total_wall,v.total_cpu,v.wall[0],v.wall[1],v.wall[2],v.cpu[0],v.cpu[1],v.cpu[2],sha,encoded.len);hs_buffer_free(&encoded);NEED(mx_key_snapshot_create(keys[k][pair],&sec[k][pair]));NEED(mx_key_snapshot_create_public(keys[k][pair],&pub[k][pair]));}}NEED(!fclose(kg));
 finish_child(p,fd,sec,pub);fprintf(stderr,"MANAGER primary complete; starting profile warmup\n");fflush(stderr);p=start_child(profile,qdir,kind,argv[7],argv[8],&fd);finish_child(p,fd,sec,pub);
 for(unsigned k=0;k<key_count;k++)for(int i=0;i<6;i++)if(pair_enabled((unsigned)i)){mx_key_snapshot_free(sec[k][i]);mx_key_snapshot_free(pub[k][i]);mx_key_free(keys[k][i]);}snprintf(name,sizeof(name),"%s/manager_complete.json",out);FILE*f=fopen(name,"wx");NEED(f);fprintf(f,"{\"status\":\"PASS\",\"kind\":\"%s\",\"formal_keygen_calls\":%u,\"keypairs_per_combination\":%u,\"selected_pair\":\"%s\",\"active_pair_count\":%u,\"same_formal_key_material_in_both_domains\":true,\"keygen_scope\":\"same-call profiled root after backend warmup; one real generation per pair-key index, 100-key arithmetic mean per pair\",\"private_material_storage\":\"RAM and anonymous pipes only\"}\n",kind,key_count*active_pair_count(),key_count,selected_pair_name(),active_pair_count());NEED(!fclose(f));NEED(!flock(lock,LOCK_UN)&&!close(lock));fprintf(stderr,"MANAGER all phases complete\n");return 0;}
/* HYBRID_KEY100_MANAGER_END */
#elif defined(BENCH_WORKER)
/* HYBRID_KEY100_WORKER_BEGIN */
/* One domain, 100 formal component keys per pair received through a pipe.
 * Warm keys are generated here, discarded, and never used for measurement.
 * Formal operation states are prepared on their first call and freed on their
 * last call, both INSIDE the timer. No production source is included here. */
#include "experiment_matrix.h"
#ifdef BENCH_PROFILE
#include "stage_profile.h"
#endif
#include <errno.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#ifdef __APPLE__
#include <pthread.h>
#include <sys/qos.h>
#endif
#ifndef BENCH_SOURCE_SHA256
#define BENCH_SOURCE_SHA256 "unset"
#endif
#ifdef BENCH_PROFILE
#define BENCH_DOMAIN "profile"
#else
#define BENCH_DOMAIN "primary"
#endif
#define CHECK(x) do {if(!(x)){fprintf(stderr,"FAIL %s:%d: %s; %s\n",__FILE__,__LINE__,#x,mx_error());exit(1);}}while(0)
#define PAIRS 6
#define SZ 5
#define MODES 4
#define GROUPS (PAIRS*SZ*2)
static int target_pair=-1;
static int pair_enabled(int p){return target_pair<0||p==target_pair;}
static const char *selected_pair_name(void){return target_pair<0?"all":target_pair==0?"A":"C";}
static int active_pair_count(void){return target_pair<0?PAIRS:1;}
#define MAX_KEYS 100
static const size_t sizes[SZ]={64,1024,16384,65536,1048576};
static const char *mode_names[MODES]={"concat","nested","fused","weak"};
static const char *op_names[2]={"sign","verify"};
static const HS_VIEW context={(const unsigned char *)"benchmark",9};
static const HS_VIEW app={(const unsigned char *)"hybrid-review",13};
typedef struct {HS_BUFFER sig;size_t public_bytes;char signature_sha[65],input_sha[65],public_sha[65];} FIXTURE;
typedef struct {int table[24][4],n,residual_order[24],cursor,*plan;unsigned count[24],total[24];} ORDERS;
static MX_KEY_SNAPSHOT *private_snapshot[PAIRS],*public_snapshot[PAIRS];
static MX_KEY_SNAPSHOT *private_bank[MAX_KEYS][PAIRS],*public_bank[MAX_KEYS][PAIRS];
static MX_KEY *working[PAIRS][SZ][2][MODES];
static FIXTURE fixtures[PAIRS][SZ][MODES];
static unsigned char *messages[SZ];
static char component_sha[PAIRS][65],warm_component_sha[PAIRS][65],message_sha[SZ][65];
static char formal_component_sha[MAX_KEYS][PAIRS][65];
static int key_order[MAX_KEYS],key_count=100,current_key=-1,current_rank=-1,current_epoch=-1;
static uint64_t completed[PAIRS][SZ][2][MODES];
static uint64_t calls[3][2],preparations[3][2],frees[3][2],random_state,process_start;
static unsigned warm_min_cpu_seconds=0;
static uint64_t global_window_cpu_ns[100];
static int batches=20,batch_size=5,warm_calls=1000,key_warm_calls=100,ready_fd=-1,key_fd=-1,qos_rc;
static const char *kind="formal",*outdir,*binary_sha="unset",*archive_sha="unset";
static FILE *samples,*orders_output,*fixtures_output,*runtime_output;
static uint64_t ns(clockid_t c){struct timespec t;CHECK(clock_gettime(c,&t)==0);return (uint64_t)t.tv_sec*UINT64_C(1000000000)+(uint64_t)t.tv_nsec;}
static void stamp(char s[32]){time_t t=time(NULL);struct tm u;CHECK(gmtime_r(&t,&u));CHECK(strftime(s,32,"%Y-%m-%dT%H:%M:%SZ",&u));}
static int mode_count(int pair){return pair?3:4;}
static int active_configurations(void){return target_pair<0?95:mode_count(target_pair)*SZ;}
static uint64_t rand_schedule(void){random_state^=random_state>>12;random_state^=random_state<<25;random_state^=random_state>>27;return random_state*UINT64_C(2685821657736338717);}
static void shuffle(int *v,int n){for(int i=n;i>1;i--){int j=(int)(rand_schedule()%(unsigned)i),t=v[i-1];v[i-1]=v[j];v[j]=t;}}
static void hash(HS_VIEW v,char text[65]){unsigned char d[32];size_t n=0;CHECK(EVP_Q_digest(NULL,"SHA256",NULL,v.data,v.len,d,&n)>0&&n==32);for(size_t i=0;i<32;i++)snprintf(text+2*i,3,"%02x",d[i]);}
static FILE *open_output(const char *name){char path[4096];int n=snprintf(path,sizeof(path),"%s/%s",outdir,name);CHECK(n>0&&(size_t)n<sizeof(path));FILE *f=fopen(path,"w");CHECK(f);CHECK(setvbuf(f,NULL,_IOFBF,1<<20)==0);return f;}
/* Observes the thread's requested QoS, not effective overrides or CPU binding. */
static void record_runtime_conditions(const char *phase){
    char utc[32];stamp(utc);int get_rc=ENOTSUP,relative=0;unsigned requested=0;
#ifdef __APPLE__
    qos_class_t q=QOS_CLASS_UNSPECIFIED;
    get_rc=pthread_get_qos_class_np(pthread_self(),&q,&relative);requested=(unsigned)q;
#endif
    fprintf(runtime_output,"{\"phase\":\"%s\",\"utc\":\"%s\",\"elapsed_ns\":%" PRIu64 ",\"key_index\":%d,\"order_index\":%d,\"qos_set_rc\":%d,\"qos_get_api\":\"pthread_get_qos_class_np\",\"qos_get_rc\":%d,\"observed_requested_qos_class\":",phase,utc,ns(CLOCK_MONOTONIC)-process_start,current_key,current_rank,qos_rc,get_rc);
    if(get_rc)fputs("null",runtime_output);else fprintf(runtime_output,"%u",requested);
    fputs(",\"observed_requested_relative_priority\":",runtime_output);if(get_rc)fputs("null",runtime_output);else fprintf(runtime_output,"%d",relative);
    fputs(",\"effective_override_observed\":false,\"core_id\":null,\"frequency_hz\":null,\"scope\":\"Requested thread QoS only; API does not expose effective overrides, core placement, frequency or temperature. Recorded outside sample timers.\"}\n",runtime_output);CHECK(!fflush(runtime_output));
}
static void permute(ORDERS *o,int count,int depth,int used,int v[4]){if(depth==count){memcpy(o->table[o->n++],v,(size_t)count*sizeof(int));return;}for(int m=0;m<count;m++)if(!(used&(1<<m))){v[depth]=m;permute(o,count,depth+1,used|(1<<m),v);}}
static void orders_init(ORDERS order[PAIRS][SZ][2]){for(int p=0;p<PAIRS;p++)if(pair_enabled(p))for(int z=0;z<SZ;z++)for(int op=0;op<2;op++){ORDERS *o=&order[p][z][op];memset(o,0,sizeof(*o));int v[4]={0};permute(o,mode_count(p),0,0,v);for(int i=0;i<o->n;i++)o->residual_order[i]=i;shuffle(o->residual_order,o->n);o->cursor=0;}}
/* Each block contains complete permutation sets and a balanced residual.
 * One initially shuffled residual order cycles without reshuffling, so a
 * scope crossing its boundary still cannot repeat a residual permutation.
 * Residual choices cycle across blocks, making whole-phase totals balanced
 * too. The resulting fixed-count list is shuffled before it is consumed. */
static void orders_plan(ORDERS *o,int count){free(o->plan);o->plan=malloc((size_t)count*sizeof(int));CHECK(o->plan);memset(o->count,0,sizeof(o->count));int at=0,full=count/o->n;
    for(int c=0;c<full;c++){int v[24];for(int i=0;i<o->n;i++)v[i]=i;shuffle(v,o->n);for(int i=0;i<o->n;i++)o->plan[at++]=v[i];}
    while(at<count){if(o->cursor==o->n)o->cursor=0;o->plan[at++]=o->residual_order[o->cursor++];}
    shuffle(o->plan,count);for(int i=0;i<count;i++){o->count[o->plan[i]]++;o->total[o->plan[i]]++;}
}
static void plans_all(ORDERS order[PAIRS][SZ][2],int count){for(int p=0;p<PAIRS;p++)if(pair_enabled(p))for(int z=0;z<SZ;z++)for(int op=0;op<2;op++)orders_plan(&order[p][z][op],count);}
static void save_orders(ORDERS order[PAIRS][SZ][2],const char *phase,int window){for(int p=0;p<PAIRS;p++)if(pair_enabled(p))for(int z=0;z<SZ;z++)for(int op=0;op<2;op++){ORDERS *o=&order[p][z][op];for(int i=0;i<o->n;i++){fprintf(orders_output,"%s,%d,%d,%d,%d,%c,%zu,%s,%d,%u,%d,%d,%d,",phase,current_key,current_rank,current_epoch,window,'A'+p,sizes[z],op_names[op],i,o->count[i],o->table[i][0],o->table[i][1],o->table[i][2]);if(!p)fprintf(orders_output,"%d",o->table[i][3]);fputc('\n',orders_output);}}}
static void release_orders(ORDERS order[PAIRS][SZ][2]){for(int p=0;p<PAIRS;p++)if(pair_enabled(p))for(int z=0;z<SZ;z++)for(int op=0;op<2;op++){ORDERS *o=&order[p][z][op];unsigned lo=o->total[0],hi=lo;for(int i=0;i<o->n;i++){if(o->total[i]<lo)lo=o->total[i];if(o->total[i]>hi)hi=o->total[i];}CHECK(hi-lo<=1);free(o->plan);o->plan=NULL;}}
static void clear_fixtures(void){for(int p=0;p<PAIRS;p++)if(pair_enabled(p))for(int z=0;z<SZ;z++)for(int m=0;m<mode_count(p);m++)hs_buffer_free(&fixtures[p][z][m].sig);memset(fixtures,0,sizeof(fixtures));}
static void clear_snapshots(void){for(int p=0;p<PAIRS;p++)if(pair_enabled(p)){mx_key_snapshot_free(private_snapshot[p]);mx_key_snapshot_free(public_snapshot[p]);private_snapshot[p]=NULL;public_snapshot[p]=NULL;}}
static void make_warm_keys(void){for(int p=0;p<PAIRS;p++)if(pair_enabled(p)){MX_KEY *base=NULL;CHECK(mx_keygen(mx_case((unsigned)p,0),&base));CHECK(mx_key_snapshot_create(base,&private_snapshot[p]));CHECK(mx_key_snapshot_create_public(base,&public_snapshot[p]));mx_key_free(base);}}
static void receive_formal_keys(void){for(int k=0;k<key_count;k++)for(int p=0;p<PAIRS;p++)if(pair_enabled(p)){CHECK(mx_key_snapshot_receive(key_fd,&private_bank[k][p]));CHECK(mx_key_snapshot_receive(key_fd,&public_bank[k][p]));}CHECK(close(key_fd)==0);key_fd=-1;}
static void create_fixtures(const char *phase){
    for(int p=0;p<PAIRS;p++)if(pair_enabled(p))for(int mode=0;mode<mode_count(p);mode++){
        const MX_CASE *spec=mx_case((unsigned)p,(unsigned)mode);MX_KEY *priv=NULL,*pub=NULL;HS_BUFFER encoded={0},public_encoded={0};
        /* Independent auxiliary objects; NEVER installed in working[]. */
        CHECK(mx_key_materialize_for_case(private_snapshot[p],spec,&priv));CHECK(mx_key_materialize_for_case(public_snapshot[p],spec,&pub));
        CHECK(mx_public_encode(priv,&encoded)&&mx_public_encode(pub,&public_encoded));CHECK(encoded.len==public_encoded.len&&!CRYPTO_memcmp(encoded.data,public_encoded.data,encoded.len));
        char component[65],public_hash[65];CHECK(encoded.len>4);hash(hs_view(encoded.data+4,encoded.len-4),component);hash(hs_buffer_view(&encoded),public_hash);
        if(!mode)memcpy(component_sha[p],component,65);else CHECK(!strcmp(component_sha[p],component));
        HS_BUFFER forbidden={0};CHECK(!mx_sign(pub,hs_view(messages[0],sizes[0]),context,app,&forbidden));CHECK(!forbidden.data&&!forbidden.len);
        for(int z=0;z<SZ;z++){
            FIXTURE *fx=&fixtures[p][z][mode];HS_VIEW message=hs_view(messages[z],sizes[z]);HS_BUFFER input={0},bad={0};HS_SIGNATURE_PARTS parts;
            CHECK(mx_sign(priv,message,context,app,&fx->sig));CHECK(mx_verify(pub,message,context,app,hs_buffer_view(&fx->sig)));CHECK(mx_decode_signature(spec,hs_buffer_view(&fx->sig),&parts));
            messages[z][0]^=1;int invalid=!mx_verify(pub,message,context,app,hs_buffer_view(&fx->sig));messages[z][0]^=1;CHECK(invalid);
            CHECK(!mx_verify(pub,message,hs_view("changed",7),app,hs_buffer_view(&fx->sig)));
            bad.data=OPENSSL_memdup(fx->sig.data,fx->sig.len);bad.len=fx->sig.len;CHECK(bad.data);bad.data[8]^=1;CHECK(!mx_verify(pub,message,context,app,hs_buffer_view(&bad)));bad.data[8]^=1;bad.data[12+parts.traditional.len]^=1;CHECK(!mx_verify(pub,message,context,app,hs_buffer_view(&bad)));hs_buffer_free(&bad);
            CHECK(mx_input(pub,message,context,app,&input));hash(hs_buffer_view(&input),fx->input_sha);hs_buffer_free(&input);hash(hs_buffer_view(&fx->sig),fx->signature_sha);fx->public_bytes=encoded.len;memcpy(fx->public_sha,public_hash,65);
            fprintf(fixtures_output,"{\"measurement_domain\":\"%s\",\"phase\":\"%s\",\"key_index\":%d,\"order_index\":%d,\"epoch\":%d,\"pair\":\"%c\",\"mode\":\"%s\",\"message_bytes\":%zu,\"component_sha256\":\"%s\",\"public_sha256\":\"%s\",\"signature_sha256\":\"%s\",\"message_sha256\":\"%s\",\"input_sha256\":\"%s\",\"signature_bytes\":%zu,\"public_key_bytes\":%zu,\"traditional_signature_bytes\":%zu,\"pq_signature_bytes\":%zu,\"positive_preflight\":true,\"negative_checks\":4,\"public_only_role_check\":true,\"fixture_state_never_reused_for_measurement\":true}\n",BENCH_DOMAIN,phase,current_key,current_rank,current_epoch,'A'+p,mode_names[mode],sizes[z],component_sha[p],public_hash,fx->signature_sha,message_sha[z],fx->input_sha,fx->sig.len,encoded.len,parts.traditional.len,parts.post_quantum.len);
        }
        hs_buffer_free(&encoded);hs_buffer_free(&public_encoded);mx_key_free(priv);mx_key_free(pub);
    }
}
static const char *phase_names[3]={"warm_global","warm_key","measure"};
static void sample(int p,int z,int op,int mode,int phase,int batch_index,int window,int group,int pi,int pos,uint64_t target){
    FIXTURE *fx=&fixtures[p][z][mode];HS_VIEW message=hs_view(messages[z],sizes[z]);MX_KEY **state=&working[p][z][op][mode];unsigned successes=0,prepared=0,freed=0;uint64_t before=completed[p][z][op][mode];
    uint64_t wall0=ns(CLOCK_MONOTONIC),cpu0=ns(CLOCK_THREAD_CPUTIME_ID);
#ifdef BENCH_PROFILE
    SP_STATE profile={0};SP_GUARD root;sp_active=&profile;sp_enter(&root,SP_OTHER);
#endif
    for(int n=0;n<batch_size;n++){
        if(!*state){CHECK(completed[p][z][op][mode]==0);CHECK(mx_key_materialize_for_case(op?public_snapshot[p]:private_snapshot[p],mx_case((unsigned)p,(unsigned)mode),state));prepared++;}
        int ok;
        if(op)ok=mx_verify(*state,message,context,app,hs_buffer_view(&fx->sig));
        else{HS_BUFFER sig={0};ok=mx_sign(*state,message,context,app,&sig);int correct_len=sig.len==fx->sig.len;hs_buffer_free(&sig);ok=ok&&correct_len;}
        CHECK(ok);completed[p][z][op][mode]++;successes++;
        if(completed[p][z][op][mode]==target){mx_key_free(*state);*state=NULL;freed++;}
    }
#ifdef BENCH_PROFILE
    sp_leave(&root);sp_active=NULL;CHECK(profile.top==NULL);
#endif
    uint64_t cpu=ns(CLOCK_THREAD_CPUTIME_ID)-cpu0,wall=ns(CLOCK_MONOTONIC)-wall0;
    CHECK(successes==(unsigned)batch_size&&completed[p][z][op][mode]<=target);calls[phase][op]+=successes;preparations[phase][op]+=prepared;frees[phase][op]+=freed;
    /* Stable fingerprints and lengths live in the keyed fixture table. */
    fprintf(samples,"%s,%s,%c,%s,%d,%d,%zu,%s,%s,%d,%d,%d,%d,%d,%d,%d,%d,%u,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%u,%u,%" PRIu64,BENCH_DOMAIN,kind,'A'+p,mode_names[mode],current_key,current_rank,sizes[z],op_names[op],phase_names[phase],current_epoch,batch_index,window,group,pi,pos,mode_count(p),batch_size,successes,wall,cpu,before,prepared,freed,wall0-process_start);
#ifdef BENCH_PROFILE
    fprintf(samples,",%.9f,%.9f,%.9f,%.9f,%.9f,%.9f,%.9f,%.9f",profile.total_wall/batch_size,profile.wall[0]/batch_size,profile.wall[1]/batch_size,profile.wall[2]/batch_size,profile.total_cpu/batch_size,profile.cpu[0]/batch_size,profile.cpu[1]/batch_size,profile.cpu[2]/batch_size);
#endif
    fputc('\n',samples);
}
static void sweep(ORDERS order[PAIRS][SZ][2],int plan_index,int batch_index,int phase,int window,uint64_t target){int groups[GROUPS],group_count=0;for(int i=0;i<GROUPS;i++)if(pair_enabled(i/(SZ*2)))groups[group_count++]=i;CHECK(group_count==active_pair_count()*SZ*2);shuffle(groups,group_count);for(int gi=0;gi<group_count;gi++){int id=groups[gi],p=id/(SZ*2),z=(id/2)%SZ,op=id%2;ORDERS *o=&order[p][z][op];int pi=o->plan[plan_index];for(int pos=0;pos<mode_count(p);pos++)sample(p,z,op,o->table[pi][pos],phase,batch_index,window,gi,pi,pos,target);}}
static void assert_phase_end(uint64_t count){for(int p=0;p<PAIRS;p++)if(pair_enabled(p))for(int z=0;z<SZ;z++)for(int op=0;op<2;op++)for(int m=0;m<mode_count(p);m++)CHECK(completed[p][z][op][m]==count&&!working[p][z][op][m]);}
static void reset_endpoints(void){memset(completed,0,sizeof(completed));for(int p=0;p<PAIRS;p++)if(pair_enabled(p))for(int z=0;z<SZ;z++)for(int op=0;op<2;op++)for(int m=0;m<mode_count(p);m++)CHECK(!working[p][z][op][m]);}

/* Whole-window CPU gate: fixed-budget warm only, never formal outcome selection. */
typedef struct {int valid,cpu_ok,point_ok,ci_ok,passed;double change01,change12,mean_log01,mean_log,ordinary_se,hac_se,chosen_se,ci_low,ci_high;} WARM_GATE;
static WARM_GATE evaluate_warm_gate(const uint64_t*v,int windows,uint64_t total_cpu_ns,uint64_t minimum_cpu_ns){
    WARM_GATE r={0};r.cpu_ok=total_cpu_ns>=minimum_cpu_ns;if(windows!=100)return r;
    for(int i=0;i<100;i++)if(!v[i])return r;r.valid=1;
    double z[20],ss=0.,lag=0.;
    for(int i=0;i<20;i++){r.mean_log01+=log((double)v[60+i]/(double)v[40+i])/20.;z[i]=log((double)v[80+i]/(double)v[60+i]);r.mean_log+=z[i]/20.;}
    r.change01=expm1(r.mean_log01);r.change12=expm1(r.mean_log);
    for(int i=0;i<20;i++){double e=z[i]-r.mean_log;ss+=e*e;if(i)lag+=e*(z[i-1]-r.mean_log);}
    r.ordinary_se=sqrt(ss/(20.*19.));r.hac_se=sqrt(fmax(0.,ss+lag)/(20.*19.));r.chosen_se=fmax(r.ordinary_se,r.hac_se);
    const double t19=2.093024054408263;r.ci_low=expm1(r.mean_log-t19*r.chosen_se);r.ci_high=expm1(r.mean_log+t19*r.chosen_se);
    r.point_ok=fabs(r.change01)<=.02+1e-12&&fabs(r.change12)<=.02+1e-12;
    r.ci_ok=r.ci_low>=-.05-1e-12&&r.ci_high<=.05+1e-12;r.passed=r.valid&&r.cpu_ok&&r.point_ok&&r.ci_ok;return r;
}
static void emit_warm_gate(FILE*f,int windows,uint64_t total_cpu_ns,WARM_GATE r){
    int enabled=warm_min_cpu_seconds>0;
    fprintf(f,"{\"status\":\"%s\",\"enabled\":%s,\"selected_pair\":\"%s\",\"measurement_domain\":\"%s\",\"source_set_sha256\":\"%s\",\"requested_calls_per_endpoint\":%d,\"window_count\":%d,\"minimum_thread_cpu_seconds\":%u,\"total_thread_cpu_ns\":%llu,\"point_limit\":0.02,\"ci_limit\":0.05,\"t19\":2.093024054408263,\"segment_windows_zero_based\":[[40,59],[60,79],[80,99]],\"holdout_windows_zero_based\":[80,99],\"valid100\":%s,\"cpu_ok\":%s,\"point_ok\":%s,\"ci_ok\":%s,\"geom_change_40_59_to_60_79\":%.17g,\"geom_change_60_79_to_80_99\":%.17g,\"paired_log_ratio_mean\":%.17g,\"ordinary_se\":%.17g,\"hac_lag1_se\":%.17g,\"chosen_se\":%.17g,\"ratio_ci95_low\":%.17g,\"ratio_ci95_high\":%.17g,\"window_cpu_ns\":[",enabled?(r.passed?"PASS":"FAIL"):"BYPASSED",enabled?"true":"false",selected_pair_name(),BENCH_DOMAIN,BENCH_SOURCE_SHA256,warm_calls,windows,warm_min_cpu_seconds,(unsigned long long)total_cpu_ns,r.valid?"true":"false",r.cpu_ok?"true":"false",r.point_ok?"true":"false",r.ci_ok?"true":"false",r.change01,r.change12,r.mean_log,r.ordinary_se,r.hac_se,r.chosen_se,r.ci_low,r.ci_high);
    for(int i=0;i<windows;i++)fprintf(f,"%s%llu",i?",":"",(unsigned long long)global_window_cpu_ns[i]);
    fputs("],\"window_scope\":\"thread CPU from before plans_all through final sweep, including fixed scheduling and sample CSV formatting; excludes save_orders and progress output; sample timers unchanged\",\"decision_scope\":\"fixed warm budget; all modes/messages/operations; no formal results examined or removed; no adaptive extension\"}",f);
}

static int global_warm(void){ORDERS order[PAIRS][SZ][2];orders_init(order);int total_batches=warm_calls/batch_size,windows=total_batches<100?total_batches:100,used=0;for(int w=0;w<windows;w++){int n=total_batches/windows+(w<total_batches%windows);uint64_t window_cpu0=ns(CLOCK_THREAD_CPUTIME_ID);plans_all(order,n);for(int i=0;i<n;i++)sweep(order,i,used+i,0,w,(uint64_t)warm_calls);global_window_cpu_ns[w]=ns(CLOCK_THREAD_CPUTIME_ID)-window_cpu0;save_orders(order,"warm_global",w);used+=n;fprintf(stderr,"{\"event\":\"global_warm_window_complete\",\"window\":%d,\"native_per_endpoint_completed\":%d}\n",w,used*batch_size);fflush(stderr);}CHECK(used==total_batches);release_orders(order);assert_phase_end((uint64_t)warm_calls);return windows;}
static void process_phase(ORDERS order[PAIRS][SZ][2],int phase,int native_calls){int n=native_calls/batch_size;plans_all(order,n);for(int i=0;i<n;i++)sweep(order,i,i,phase,-1,(uint64_t)native_calls);save_orders(order,phase_names[phase],-1);assert_phase_end((uint64_t)native_calls);}
static void postflight(void){for(int p=0;p<PAIRS;p++)if(pair_enabled(p))for(int mode=0;mode<mode_count(p);mode++){MX_KEY *priv=NULL,*pub=NULL;const MX_CASE *spec=mx_case((unsigned)p,(unsigned)mode);CHECK(mx_key_materialize_for_case(private_snapshot[p],spec,&priv)&&mx_key_materialize_for_case(public_snapshot[p],spec,&pub));for(int z=0;z<SZ;z++){HS_BUFFER fresh={0};HS_VIEW message=hs_view(messages[z],sizes[z]);CHECK(mx_sign(priv,message,context,app,&fresh));CHECK(mx_verify(pub,message,context,app,hs_buffer_view(&fresh)));CHECK(mx_verify(pub,message,context,app,hs_buffer_view(&fixtures[p][z][mode].sig)));hs_buffer_free(&fresh);}mx_key_free(priv);mx_key_free(pub);}}
/* Independent shuffle stream: neither crypto entropy, elapsed time, nor the
 * global-warm scheduling consumption can change the formal key order. */
static void plan_key_order(uint64_t seed){uint64_t r=seed^UINT64_C(0xa3f05c972d986b41);if(!r)r=1;for(int k=0;k<key_count;k++)key_order[k]=k;for(int i=key_count;i>1;i--){r^=r>>12;r^=r<<25;r^=r>>27;uint64_t v=r*UINT64_C(2685821657736338717);int j=(int)(v%(unsigned)i),t=key_order[i-1];key_order[i-1]=key_order[j];key_order[j]=t;}}
static int number(const char *v,int low,int high){char *end=NULL;errno=0;long n=strtol(v,&end,10);CHECK(!errno&&*v&&end&&!*end&&n>=low&&n<=high);return (int)n;}
int main(int argc,char **argv){uint64_t seed=UINT64_C(20261205);for(int i=1;i<argc;i++){CHECK(i+1<argc);const char *name=argv[i++],*v=argv[i];if(!strcmp(name,"--kind"))kind=v;else if(!strcmp(name,"--out"))outdir=v;else if(!strcmp(name,"--key-fd"))key_fd=number(v,0,1000000);else if(!strcmp(name,"--ready-fd"))ready_fd=number(v,0,1000000);else if(!strcmp(name,"--pair")){CHECK(!strcmp(v,"all")||!strcmp(v,"A")||!strcmp(v,"C"));target_pair=!strcmp(v,"A")?0:!strcmp(v,"C")?2:-1;}else if(!strcmp(name,"--keys"))key_count=number(v,1,MAX_KEYS);else if(!strcmp(name,"--warm-calls"))warm_calls=number(v,1,1000000);else if(!strcmp(name,"--warm-min-cpu-seconds"))warm_min_cpu_seconds=(unsigned)number(v,0,86400);else if(!strcmp(name,"--key-warm-calls"))key_warm_calls=number(v,1,1000000);else if(!strcmp(name,"--batches"))batches=number(v,1,100000);else if(!strcmp(name,"--batch"))batch_size=number(v,1,10000);else if(!strcmp(name,"--binary-sha"))binary_sha=v;else if(!strcmp(name,"--archive-sha"))archive_sha=v;else if(!strcmp(name,"--seed")){char *end=NULL;errno=0;seed=strtoull(v,&end,10);CHECK(!errno&&*v&&end&&!*end&&seed);}else CHECK(0);}
    CHECK(outdir&&key_fd>=0&&ready_fd>=0&&key_fd!=ready_fd&&warm_calls%batch_size==0&&key_warm_calls%batch_size==0);CHECK(!strcmp(kind,"formal")||!strcmp(kind,"diagnostic")||!strcmp(kind,"smoke"));if(!strcmp(kind,"formal"))CHECK(key_count==100&&batches==20&&batch_size==5&&warm_calls>=1000&&key_warm_calls>=100);
#ifdef __APPLE__
    qos_rc=pthread_set_qos_class_self_np(QOS_CLASS_USER_INITIATED,0);
#endif
    CHECK(!qos_rc);CHECK(!warm_min_cpu_seconds||(warm_calls>=100*batch_size&&warm_calls%(100*batch_size)==0));random_state=seed;plan_key_order(seed);process_start=ns(CLOCK_MONOTONIC);char started[32],ready_utc[32],received_utc[32],finished[32];stamp(started);
    for(int p=0;p<PAIRS;p++)if(pair_enabled(p))for(int m=0;m<mode_count(p);m++)CHECK(mx_case((unsigned)p,(unsigned)m));
    for(int z=0;z<SZ;z++){messages[z]=OPENSSL_malloc(sizes[z]);CHECK(messages[z]);memset(messages[z],0x5a,sizes[z]);hash(hs_view(messages[z],sizes[z]),message_sha[z]);}
    samples=open_output("samples.csv");orders_output=open_output("orders.csv");fixtures_output=open_output("fixtures.jsonl");
    fputs("measurement_domain,run_kind,pair,mode,key_index,order_index,message_bytes,operation,phase,epoch,batch,window,group_position,permutation_index,mode_position,mode_count,native_count,successes,wall_ns_total,cpu_ns_total,endpoint_calls_before,prepare_count,free_count,elapsed_ns",samples);
#ifdef BENCH_PROFILE
    fputs(",stage_total_wall_us,traditional_wall_us,pq_wall_us,other_wall_us,stage_total_cpu_us,traditional_cpu_us,pq_cpu_us,other_cpu_us",samples);
#endif
    fputc('\n',samples);fputs("phase,key_index,order_index,epoch,window,pair,message_bytes,operation,permutation_index,count,mode0,mode1,mode2,mode3\n",orders_output);
    runtime_output=open_output("runtime_conditions.jsonl");record_runtime_conditions("before_global_warm");
    make_warm_keys();create_fixtures("warm_global");uint64_t warm0=ns(CLOCK_MONOTONIC),warmcpu0=ns(CLOCK_THREAD_CPUTIME_ID);int warm_windows=global_warm();uint64_t warmcpu=ns(CLOCK_THREAD_CPUTIME_ID)-warmcpu0,warmwall=ns(CLOCK_MONOTONIC)-warm0;record_runtime_conditions("after_global_warm");WARM_GATE warm_gate=evaluate_warm_gate(global_window_cpu_ns,warm_windows,warmcpu,(uint64_t)warm_min_cpu_seconds*UINT64_C(1000000000));FILE*gatefile=open_output("warmup_gate.json");emit_warm_gate(gatefile,warm_windows,warmcpu,warm_gate);fputc('\n',gatefile);CHECK(!fclose(gatefile));if(warm_min_cpu_seconds&&!warm_gate.passed){FILE*failed=open_output("metadata.json");fputs("{\"status\":\"warmup_gate_failed\",\"formal_keygen_calls\":0,\"measured_sign_calls\":0,\"measured_verify_calls\":0,\"warmup_gate\":",failed);emit_warm_gate(failed,warm_windows,warmcpu,warm_gate);fputs("}\n",failed);CHECK(!fclose(failed));fprintf(stderr,"WARM_GATE_FAIL before READY; fixed warm budget rejected; no formal operation started\n");exit(3);}memcpy(warm_component_sha,component_sha,sizeof(component_sha));clear_fixtures();clear_snapshots();reset_endpoints();
    CHECK(fflush(samples)==0&&fflush(orders_output)==0&&fflush(fixtures_output)==0);stamp(ready_utc);uint64_t ready_at=ns(CLOCK_MONOTONIC);char ready='R';ssize_t n;do{n=write(ready_fd,&ready,1);}while(n<0&&errno==EINTR);CHECK(n==1&&close(ready_fd)==0);ready_fd=-1;
    receive_formal_keys();stamp(received_utc);uint64_t received_at=ns(CLOCK_MONOTONIC),formal0=received_at,measurewall=0,keywarmwall=0,keywarmcpu=0;
    ORDERS keywarm_order[PAIRS][SZ][2],measure_order[PAIRS][SZ][2];orders_init(keywarm_order);orders_init(measure_order);
    for(int rank=0;rank<key_count;rank++){
        current_key=key_order[rank];current_rank=rank;current_epoch=rank<(key_count+1)/2?0:1;
        for(int p=0;p<PAIRS;p++)if(pair_enabled(p)){private_snapshot[p]=private_bank[current_key][p];public_snapshot[p]=public_bank[current_key][p];CHECK(private_snapshot[p]&&public_snapshot[p]);}
        create_fixtures("measure");for(int p=0;p<PAIRS;p++)if(pair_enabled(p)){CHECK(strcmp(component_sha[p],warm_component_sha[p]));memcpy(formal_component_sha[current_key][p],component_sha[p],65);}
        uint64_t kw0=ns(CLOCK_MONOTONIC),kc0=ns(CLOCK_THREAD_CPUTIME_ID);process_phase(keywarm_order,1,key_warm_calls);keywarmcpu+=ns(CLOCK_THREAD_CPUTIME_ID)-kc0;keywarmwall+=ns(CLOCK_MONOTONIC)-kw0;reset_endpoints();
        uint64_t m0=ns(CLOCK_MONOTONIC);process_phase(measure_order,2,batches*batch_size);measurewall+=ns(CLOCK_MONOTONIC)-m0;postflight();reset_endpoints();clear_fixtures();clear_snapshots();for(int p=0;p<PAIRS;p++)if(pair_enabled(p)){private_bank[current_key][p]=NULL;public_bank[current_key][p]=NULL;}
        if((rank+1)%10==0)record_runtime_conditions("after_key_decile");
        fprintf(stderr,"{\"event\":\"key_complete\",\"key_index\":%d,\"order_index\":%d,\"epoch\":%d,\"measured_native_per_key_endpoint\":%d}\n",current_key,rank,current_epoch,batches*batch_size);fflush(stderr);
    }
    release_orders(keywarm_order);release_orders(measure_order);stamp(finished);record_runtime_conditions("complete");CHECK(!fclose(runtime_output));
    CHECK(fclose(samples)==0&&fclose(orders_output)==0&&fclose(fixtures_output)==0);uint64_t target=(uint64_t)key_count*(unsigned)batches*(unsigned)batch_size;
    for(int phase=0;phase<3;phase++)for(int op=0;op<2;op++){uint64_t expected=phase==0?(unsigned)warm_calls:phase==1?(uint64_t)key_count*(unsigned)key_warm_calls:target;CHECK(calls[phase][op]==(uint64_t)active_configurations()*expected);CHECK(preparations[phase][op]==(uint64_t)active_configurations()*(phase?(unsigned)key_count:1u)&&frees[phase][op]==preparations[phase][op]);}
    FILE *meta=open_output("metadata.json");
    fprintf(meta,"{\"status\":\"complete\",\"protocol\":\"shared100key-per-pair\",\"measurement_domain\":\"%s\",\"kind\":\"%s\",\"pid\":%ld,\"seed\":%" PRIu64 ",\"source_set_sha256\":\"%s\",\"binary_sha256\":\"%s\",\"archive_sha256\":\"%s\",\"openssl\":\"%s\",\"qos_rc\":%d,\"started_utc\":\"%s\",\"ready_utc\":\"%s\",\"received_utc\":\"%s\",\"finished_utc\":\"%s\"",BENCH_DOMAIN,kind,(long)getpid(),seed,BENCH_SOURCE_SHA256,binary_sha,archive_sha,OpenSSL_version(OPENSSL_VERSION),qos_rc,started,ready_utc,received_utc,finished);
    fprintf(meta,",\"formal_keys_per_pair\":%d,\"formal_component_keys\":%d,\"formal_keygen_calls\":0,\"warm_keygen_calls\":%d,\"received_snapshots\":%d,\"batches_per_key_endpoint\":%d,\"native_per_batch\":%d,\"measured_native_per_key_endpoint\":%d,\"measured_native_per_endpoint\":%" PRIu64 ",\"epoch_key_counts\":[%d,%d],\"message_sizes\":[64,1024,16384,65536,1048576]",key_count,active_pair_count()*key_count,active_pair_count(),2*active_pair_count()*key_count,batches,batch_size,batches*batch_size,target,(key_count+1)/2,key_count/2);
    fprintf(meta,",\"global_warm_native_per_endpoint\":%d,\"global_warm_windows\":%d,\"global_warm_wall_ns\":%" PRIu64 ",\"global_warm_thread_cpu_ns\":%" PRIu64 ",\"key_warm_native_per_key_endpoint\":%d,\"key_warm_wall_ns\":%" PRIu64 ",\"key_warm_thread_cpu_ns\":%" PRIu64 ",\"ready_to_receive_wall_ns\":%" PRIu64 ",\"measurement_wall_ns\":%" PRIu64 ",\"formal_processing_wall_ns\":%" PRIu64,warm_calls,warm_windows,warmwall,warmcpu,key_warm_calls,keywarmwall,keywarmcpu,received_at-ready_at,measurewall,ns(CLOCK_MONOTONIC)-formal0);
    fprintf(meta,",\"measured_sign_calls\":%" PRIu64 ",\"measured_verify_calls\":%" PRIu64 ",\"global_warm_sign_calls\":%" PRIu64 ",\"global_warm_verify_calls\":%" PRIu64 ",\"key_warm_sign_calls\":%" PRIu64 ",\"key_warm_verify_calls\":%" PRIu64 ",\"formal_prepare_sign\":%" PRIu64 ",\"formal_prepare_verify\":%" PRIu64 ",\"formal_free_sign\":%" PRIu64 ",\"formal_free_verify\":%" PRIu64,calls[2][0],calls[2][1],calls[0][0],calls[0][1],calls[1][0],calls[1][1],preparations[2][0],preparations[2][1],frees[2][0],frees[2][1]);
    fprintf(meta,",\"formal_fixture_configurations\":%d,\"positive_preflight\":%d,\"negative_preflight_calls\":%d,\"fresh_postflight_sign\":%d,\"fresh_postflight_verify\":%d,\"fixed_postflight_verify\":%d",active_configurations()*key_count,active_configurations()*key_count,4*active_configurations()*key_count,active_configurations()*key_count,active_configurations()*key_count,active_configurations()*key_count);
    fprintf(meta,",\"selected_pair\":\"%s\",\"active_pair_count\":%d,\"configurations_per_operation\":%d,\"endpoint_count\":%d",selected_pair_name(),active_pair_count(),active_configurations(),2*active_configurations());
    fputs(",\"runtime_conditions_file\":\"runtime_conditions.jsonl\",\"runtime_qos_scope\":\"pthread_get_qos_class_np observes requested thread QoS, not effective overrides or core binding; failure values null with rc\",\"warmup_gate_file\":\"warmup_gate.json\",\"warmup_gate\":",meta);emit_warm_gate(meta,warm_windows,warmcpu,warm_gate);
    fputs(",\"warm_convergence_claim\":false,\"working_state_policy\":\"each key-pair-mode-message-operation has an independent auxiliary warm lifecycle followed by a fresh measured lifecycle; timed prepare on first of100 measured natives, reuse99, timed free on final native\",\"timer_scope\":\"uint64 MONOTONIC/threadCPU batch; first import/cache preparation and final state destruction included once PER KEY endpoint; Sign output allocation/free included; profile root encloses complete batch\",\"fixture_policy\":\"measure fixture rows key same fixed valid signature for warm_key and measure; independent auxiliary fixture objects never become sampled working states; public-only Verify; each domain creates its own valid fixed signatures from identical canonical keys\",\"key_material_policy\":\"100 canonical keysets per pair; modes and domains share identical manager key material via anonymous pipes; private material stays RAM only\",\"static_table_scope\":\"compile-time constants used without artificial runtime regeneration\",\"order_policy\":\"formal key shuffle uses an independent fixed PRNG stream, never timing; each key contains complete mode permutation sets where possible plus balanced residuals cycling across keys; scheduling and cryptographic RNG are independent\",\"epoch_scope\":\"first and second halves of shuffled key processing order, not independent repeated runs\",\"ci_scope\":\"paired key means with temporal processing order available; not10000 independent observations\",\"frequency_affinity_temperature\":\"not locked or directly observed\",\"key_processing_order\":[",meta);
    for(int k=0;k<key_count;k++)fprintf(meta,"%s%d",k?",":"",key_order[k]);fputs("],\"formal_component_sha256\":[",meta);
    unsigned emitted=0;for(int k=0;k<key_count;k++)for(int p=0;p<PAIRS;p++)if(pair_enabled(p))fprintf(meta,"%s{\"key_index\":%d,\"pair\":\"%c\",\"sha256\":\"%s\"}",emitted++?",":"",k,'A'+p,formal_component_sha[k][p]);
    fputs("],\"global_warm_component_sha256\":[",meta);emitted=0;for(int p=0;p<PAIRS;p++)if(pair_enabled(p))fprintf(meta,"%s{\"pair\":\"%c\",\"sha256\":\"%s\"}",emitted++?",":"",'A'+p,warm_component_sha[p]);fputs("]}\n",meta);CHECK(fclose(meta)==0);
    for(int k=0;k<key_count;k++)for(int p=0;p<PAIRS;p++)if(pair_enabled(p))CHECK(!private_bank[k][p]&&!public_bank[k][p]);for(int z=0;z<SZ;z++)OPENSSL_free(messages[z]);fprintf(stderr,"{\"event\":\"complete\",\"formal_keygen_calls\":0,\"formal_keys_per_pair\":%d,\"native_per_endpoint\":%" PRIu64 "}\n",key_count,target);return 0;
}
/* HYBRID_KEY100_WORKER_END */
#else
/* HYBRID_KEY100_LEGACY_BEGIN */
#include "experiment_matrix.h"
#include "hybrid_support.h"
#include <errno.h>
#include <math.h>
#include <time.h>
#include <stdint.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/utsname.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>

static const size_t sizes[]={0,64,1024,16384,65536,1048576};
static volatile size_t sink;
static double clock_us(clockid_t which){struct timespec t;REQUIRE(clock_gettime(which,&t)==0);return (double)t.tv_sec*1e6+(double)t.tv_nsec/1e3;}
static size_t setting(const char *name,size_t def,size_t lo,size_t hi){
    const char *s=getenv(name);char *end;unsigned long n;if(!s)return def;
    if(!*s)goto bad;for(const char *p=s;*p;p++)if(*p<'0'||*p>'9')goto bad;
    errno=0;n=strtoul(s,&end,10);if(!errno&&!*end&&n>=lo&&n<=hi)return (size_t)n;
bad:fprintf(stderr,"%s must be in [%zu,%zu]\n",name,lo,hi);exit(2);
}
static void timestamp(char out[32]){time_t t=time(NULL);struct tm u;REQUIRE(gmtime_r(&t,&u));REQUIRE(strftime(out,32,"%Y-%m-%dT%H:%M:%SZ",&u));}
static void js(FILE *f,const char *s){fputc('"',f);for(const unsigned char *p=(const unsigned char *)s;*p;p++){if(*p=='"'||*p=='\\')fputc('\\',f);if(*p<32)fprintf(f,"\\u%04x",*p);else fputc(*p,f);}fputc('"',f);}
static int cmp(const void *a,const void *b){double x=*(const double *)a,y=*(const double *)b;return(x>y)-(x<y);}
static double med(const double *a,size_t n){double *b=malloc(n*sizeof(*b));REQUIRE(b);memcpy(b,a,n*sizeof(*b));qsort(b,n,sizeof(*b),cmp);double result=b[(n+1)/2-1];free(b);return result;}
static void series(FILE *f,const double *wall,const double *cpu,size_t keys,size_t rounds){
    size_t n=keys*rounds;double sum=0,csum=0,*sorted=malloc(n*sizeof(*sorted));REQUIRE(sorted);
    for(size_t i=0;i<n;i++){sum+=wall[i];csum+=cpu[i];sorted[i]=wall[i];}qsort(sorted,n,sizeof(*sorted),cmp);
    fprintf(f,"{\"mean_us\":%.6f,\"median_batch_mean_us\":%.6f,\"p95_batch_mean_us\":%.6f,\"cpu_mean_us\":%.6f,\"samples\":[",sum/(double)n,sorted[(n+1)/2-1],sorted[(size_t)ceil(.95*(double)n)-1],csum/(double)n);
    for(size_t k=0;k<keys;k++)for(size_t r=0;r<rounds;r++){size_t i=k*rounds+r;fprintf(f,"%s{\"key_index\":%zu,\"round\":%zu,\"mean_us\":%.6f,\"cpu_us\":%.6f}",i?",":"",k,r,wall[i],cpu[i]);}fputs("]}",f);free(sorted);
}
static int worker(FILE *out,FILE *md,unsigned pair,unsigned mode,size_t keys,size_t rounds,size_t batch){
    const MX_CASE *s=mx_case(pair,mode);MX_KEY **key=calloc(keys,sizeof(*key));HS_BUFFER *pk=calloc(keys,sizeof(*pk));
    double *kw=calloc(keys,sizeof(*kw)),*kc=calloc(keys,sizeof(*kc));char label[8];snprintf(label,sizeof(label),"%c/%u",'A'+(int)pair,mode);
    REQUIRE(key&&pk&&kw&&kc);fprintf(out,"{\"pair\":\"%c\",\"mode\":",'A'+(int)pair);js(out,s->mode_name);
    fputs(",\"algorithms\":",out);js(out,s->pair_name);fputs(",\"construction\":",out);js(out,s->construction);fputs(",\"source\":",out);js(out,s->source);fputs(",\"status\":",out);js(out,s->status);
    fprintf(out,",\"available\":%s",s->available?"true":"false");
    if(!s->available){fputs(",\"reason\":\"Construction unavailable\"}",out);fprintf(md,"| %c | %s | 未实现：尚未落实可复现的已发表构造 | — | — | — | — | — |\n",'A'+(int)pair,s->mode_name);goto done;}
    for(size_t k=0;k<keys;k++){double w=clock_us(CLOCK_MONOTONIC),c=clock_us(CLOCK_PROCESS_CPUTIME_ID);REQUIRE(mx_keygen(s,&key[k]));kc[k]=clock_us(CLOCK_PROCESS_CPUTIME_ID)-c;kw[k]=clock_us(CLOCK_MONOTONIC)-w;REQUIRE(mx_public_encode(key[k],&pk[k]));}
    fputs(",\"key_generation\":",out);series(out,kw,kc,keys,1);fputs(",\"results\":[",out);
    for(size_t sz=0;sz<6;sz++){
        unsigned char *message=OPENSSL_malloc(sizes[sz]?sizes[sz]:1);size_t n=keys*rounds;
        double *wall=calloc(4*n,sizeof(*wall)),*cpu=calloc(4*n,sizeof(*cpu));size_t sig_bytes=0;
        HS_VIEW m=hs_view(message,sizes[sz]),ctx=TEXT("benchmark"),app=TEXT("hybrid-review");
        REQUIRE(message&&wall&&cpu);memset(message,0x5a,sizes[sz]);
        for(size_t k=0;k<keys;k++){
            HS_BUFFER sig={0},bad_t={0},bad_q={0};HS_SIGNATURE_PARTS parts;
            REQUIRE(mx_sign(key[k],m,ctx,app,&sig));REQUIRE(mx_verify(key[k],m,ctx,app,hs_buffer_view(&sig)));REQUIRE(mx_decode_signature(s,hs_buffer_view(&sig),&parts));sig_bytes=sig.len;
            bad_t.data=OPENSSL_memdup(sig.data,sig.len);bad_t.len=sig.len;bad_q.data=OPENSSL_memdup(sig.data,sig.len);bad_q.len=sig.len;REQUIRE(bad_t.data&&bad_q.data);
            bad_t.data[8]^=1;bad_q.data[12+parts.traditional.len]^=1;
            REQUIRE(!mx_verify(key[k],m,ctx,app,hs_buffer_view(&bad_t)));REQUIRE(!mx_verify(key[k],m,ctx,app,hs_buffer_view(&bad_q)));
            for(size_t r=0;r<rounds+5;r++){
                /* Rotate operation order between rounds and keys; identical schedule for all cases. */
                for(size_t j=0;j<4;j++){size_t op=(j+r+k)%4;double w=clock_us(CLOCK_MONOTONIC),c=clock_us(CLOCK_PROCESS_CPUTIME_ID);
                    for(size_t b=0;b<(r<5?1:batch);b++){
                        if(op==0){HS_BUFFER tmp={0};REQUIRE(mx_sign(key[k],m,ctx,app,&tmp));sink=tmp.len;hs_buffer_free(&tmp);}
                        else{const HS_BUFFER *v=op==1?&sig:op==2?&bad_t:&bad_q;int valid=mx_verify(key[k],m,ctx,app,hs_buffer_view(v));REQUIRE(valid==(op==1));sink=(size_t)valid;}
                    }
                    double cu=clock_us(CLOCK_PROCESS_CPUTIME_ID)-c,wu=clock_us(CLOCK_MONOTONIC)-w;
                    if(r>=5){size_t i=op*n+k*rounds+r-5;wall[i]=wu/(double)batch;cpu[i]=cu/(double)batch;}
                }
            }
            hs_buffer_free(&sig);hs_buffer_free(&bad_t);hs_buffer_free(&bad_q);
        }
        fprintf(out,"%s{\"message_bytes\":%zu,\"public_key_bytes\":%zu,\"signature_bytes\":%zu,\"timings\":{",sz?",":"",sizes[sz],pk[0].len,sig_bytes);
        static const char *names[]={"sign","verify","reject_changed_traditional","reject_changed_pq"};
        for(size_t op=0;op<4;op++){if(op)fputc(',',out);js(out,names[op]);fputc(':',out);series(out,wall+op*n,cpu+op*n,keys,rounds);}fputs("}}",out);
        fprintf(md,"| %c | %s | %s | %zu | %.2f | %.2f | %zu | %zu |\n",'A'+(int)pair,s->mode_name,s->construction,sizes[sz],med(wall,n),med(wall+n,n),sig_bytes,pk[0].len);
        free(wall);free(cpu);OPENSSL_free(message);
    }
    {struct rusage usage;REQUIRE(getrusage(RUSAGE_SELF,&usage)==0);
#ifdef __APPLE__
    uint64_t rss=(uint64_t)usage.ru_maxrss;
#else
    uint64_t rss=(uint64_t)usage.ru_maxrss*1024;
#endif
    fprintf(out,"],\"process_peak_rss_bytes\":%llu}",(unsigned long long)rss);}
done:for(size_t k=0;k<keys;k++){mx_key_free(key[k]);hs_buffer_free(&pk[k]);}free(key);free(pk);free(kw);free(kc);return 0;
}
static void hashes(FILE *f){
    const char *paths[]={"01_实现代码/hybrid/experiment_matrix.h","01_实现代码/hybrid/experiment_matrix.c","01_实现代码/apps/benchmark_matrix.c","01_实现代码/hybrid/common.c","01_实现代码/hybrid/ec_schnorr.c","01_实现代码/hybrid/fused.c","Makefile","01_实现代码/shared/hybrid_support.h","01_实现代码/hybrid/internal.h","01_实现代码/hybrid/ec_internal.h","01_实现代码/hybrid/hybrid.h","01_实现代码/hybrid/concat.c","01_实现代码/hybrid/nested.c","01_实现代码/vendor/falcon/falcon.c","01_实现代码/vendor/falcon/sign.c","01_实现代码/vendor/falcon/keygen.c","01_实现代码/vendor/falcon/config.h","01_实现代码/vendor/falcon/falcon.h","01_实现代码/vendor/falcon/inner.h","01_实现代码/vendor/falcon/codec.c","01_实现代码/vendor/falcon/common.c","01_实现代码/vendor/falcon/fft.c","01_实现代码/vendor/falcon/fpr.c","01_实现代码/vendor/falcon/fpr.h","01_实现代码/vendor/falcon/rng.c","01_实现代码/vendor/falcon/shake.c","01_实现代码/vendor/falcon/vrfy.c"};
    fputs("\"source_sha256\":{",f);
    for(size_t i=0;i<sizeof(paths)/sizeof(*paths);i++){FILE *in=fopen(paths[i],"rb");EVP_MD_CTX *c=EVP_MD_CTX_new();unsigned char buf[8192],digest[32];unsigned int len;size_t n;
        REQUIRE(in&&c);REQUIRE(EVP_DigestInit_ex(c,EVP_sha256(),NULL)>0);while((n=fread(buf,1,sizeof(buf),in)))REQUIRE(EVP_DigestUpdate(c,buf,n)>0);REQUIRE(!ferror(in));REQUIRE(fclose(in)==0);REQUIRE(EVP_DigestFinal_ex(c,digest,&len)>0&&len==32);EVP_MD_CTX_free(c);
        if(i)fputc(',',f);js(f,paths[i]);fputs(":\"",f);for(size_t j=0;j<32;j++)fprintf(f,"%02x",digest[j]);fputc('"',f);
    }fputs("},",f);
}
int main(void){
    size_t keys=setting("HYBRID_BENCH_KEYS",3,1,100),rounds=setting("HYBRID_BENCH_SAMPLES",25,5,10000),batch=setting("HYBRID_BENCH_BATCH",10,1,10000);char start[32],finish[32];struct utsname system;
    REQUIRE(uname(&system)==0);REQUIRE(mkdir("03_实验结果/matrix",0755)==0||errno==EEXIST);timestamp(start);
    FILE *out=fopen("03_实验结果/matrix/matrix_benchmark.json","w"),*md=fopen("03_实验结果/matrix/六组配对_三种模式比较.md","w");REQUIRE(out&&md);
    fputs("{\"started_utc\":",out);js(out,start);fputs(",\"openssl\":",out);js(out,OpenSSL_version(OPENSSL_VERSION));fputs(",\"compiler\":",out);js(out,__VERSION__);fputs(",\"platform\":",out);js(out,system.sysname);fputs(",\"arch\":",out);js(out,system.machine);
    fprintf(out,",\"methodology\":{\"keys_per_case\":%zu,\"samples_per_key\":%zu,\"batch_size\":%zu,\"warmup_rounds\":5,\"cases\":18,\"available\":18,\"missing\":0,\"shared_kernel_cells\":[\"C/fused\",\"E/fused\"],\"cell_count_interpretation\":\"18 experiment positions; C/E fused share Figure10 kernel under Theorem7 and Corollary2, not distinct fusion algorithms\",\"keygen_samples\":\"one complete generation per independent key; not pooled with signing\",\"key_reuse\":\"independent keys per cell; same cell keys reused across message sizes\",\"timing\":\"CLOCK_MONOTONIC wall and CLOCK_PROCESS_CPUTIME_ID CPU, sequential components, output allocation/free included\",\"order\":\"case order shuffled with fixed seed; operation order rotated each round/key\",\"rss\":\"fresh child process per cell; lifetime peak including setup,warmup,messages and all sizes; not algorithm workspace\",\"security_levels\":\"RSA3072/P256 conventional ~128-bit target; MLDSA44 category2 vs Falcon512 category1, not identical NIST categories\"},",keys,rounds,batch);
    hashes(out);fputs("\"cells\":[",out);
    fprintf(md,"# 六组配对 × 三种模式：C 实测\n\n开始：%s。%s；%s / %s。每项 %zu 组独立密钥、每组 %zu 批、每批 %zu 次。\n\n",start,OpenSSL_version(OPENSSL_VERSION),system.sysname,system.machine,keys,rounds,batch);
    fputs("18个实验位置全部使用已发表构造的本地参数实例。C融合采用Silithium-DGR的ECDSA共享密钥安全模型（§5.2 Theorem 7）；E融合对应Corollary 2。二者共用Figure 10融合算法，内部响应均为Schnorr型，不能计为两种独立融合构造。\n\nA/B为RSA-PSS-3072；C/D为ECDSA-P256；E/F为Schnorr-P256；A/C/E使用ML-DSA-44，B/D/F使用Falcon-512固定填充编码。ML-DSA-44与Falcon-512并非相同NIST类别。\n\n时间为批均单次微秒的中位数；不能用中位数相减精确推断组合开销。JSON含全部样本、CPU时间、KeyGen与每个独立进程的峰值RSS。\n\n| 配对 | 模式 | 构造 | M字节 | 签名µs | 验签µs | 签名字节 | 公钥封装字节 |\n| --- | --- | --- | --- | --- | --- | --- | --- |\n",md);
    unsigned order[18];uint32_t state=20261129;for(unsigned i=0;i<18;i++)order[i]=i;
    for(unsigned i=18;i>1;i--){state=state*1664525u+1013904223u;unsigned j=state%i,t=order[i-1];order[i-1]=order[j];order[j]=t;}
    for(unsigned i=0;i<18;i++){
        unsigned id=order[i];if(i)fputc(',',out);REQUIRE(fflush(out)==0&&fflush(md)==0);pid_t pid=fork();REQUIRE(pid>=0);
        if(pid==0){int code=worker(out,md,id/3,id%3,keys,rounds,batch);if(fclose(out)||fclose(md))code=1;_exit(code);}
        int status;REQUIRE(waitpid(pid,&status,0)==pid);REQUIRE(WIFEXITED(status)&&WEXITSTATUS(status)==0);
        printf("Completed %c/%s\n",'A'+(int)(id/3),mx_case(id/3,id%3)->mode_name);fflush(stdout);
    }
    timestamp(finish);fputs("],\"completed_utc\":",out);js(out,finish);fputs("}\n",out);
    fputs("\n融合列包含不同机制：A/B为Bird-of-Prey-3盐绑定，D为Kwon2024随机量合并，C/E为同一Silithium-DGR内核的Theorem 7/Corollary 2配置，F为Bird-of-Prey-2。D保留选择性验证；不能据签名更短推定强不可分离。各构造的安全前提和目标须结合构造映射说明比较。\n\n嵌套固定传统内层、PQ外层；融合保留原论文依赖顺序。均未测并行；失败路径可能因结构恢复失败而提前拒绝，不能当作相同数量的原生Verify比较。\n\n本次单机单进程顺序运行各独立子进程，未给出进程间置信区间或能耗。峰值RSS包含完整后端、密钥、消息与预热，不是算法独占工作区。结论只适用于记录的参数和后端。\n",md);
    REQUIRE(fclose(out)==0);REQUIRE(fclose(md)==0);return 0;
}
/* HYBRID_KEY100_LEGACY_END */
#endif
