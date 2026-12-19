/* Public-vector bridge for independent checks of BOTH Silithium profiles.
 * No secret keys leave this process. */
#include "hybrid_support.h"
#include "experiment_matrix.h"
#include <sys/stat.h>
#include <errno.h>

static void save(const char *dir,const char *name,HS_VIEW v) {
    char path[2048];int n=snprintf(path,sizeof(path),"%s/%s",dir,name);
    REQUIRE(n>0&&(size_t)n<sizeof(path));FILE *f=fopen(path,"wb");REQUIRE(f);
    REQUIRE(fwrite(v.data,1,v.len,f)==v.len);REQUIRE(fclose(f)==0);
}
static HS_BUFFER load(const char *dir,const char *name) {
    char path[2048];HS_BUFFER b={0};int n=snprintf(path,sizeof(path),"%s/%s",dir,name);
    REQUIRE(n>0&&(size_t)n<sizeof(path));FILE *f=fopen(path,"rb");REQUIRE(f);
    REQUIRE(fseek(f,0,SEEK_END)==0);long len=ftell(f);REQUIRE(len>=0&&len<20000000);
    rewind(f);b.len=(size_t)len;b.data=OPENSSL_malloc(b.len?b.len:1);REQUIRE(b.data);
    REQUIRE(fread(b.data,1,b.len,f)==b.len);REQUIRE(fclose(f)==0);return b;
}
static uint32_t read32(const unsigned char *p) {
    return (uint32_t)p[0]<<24|(uint32_t)p[1]<<16|(uint32_t)p[2]<<8|p[3];
}
int main(int argc,char **argv) {
    static const unsigned char message[]={0,1,255,128,67,74,83,0},context[]={255,0,1},app[]={105,0,100};
    REQUIRE(argc==4&&strlen(argv[3])==1&&(argv[3][0]=='C'||argv[3][0]=='E'));
    const MX_CASE *s=mx_case((unsigned)(argv[3][0]-'A'),2);MX_KEY *key=NULL;
    HS_BUFFER pk={0},sig={0},input={0},stored={0};
    HS_VIEW m=hs_view(message,sizeof(message)),c=hs_view(context,sizeof(context)),a=hs_view(app,sizeof(app));
    if(!strcmp(argv[1],"generate")){
        REQUIRE(mkdir(argv[2],0700)==0||errno==EEXIST);
        REQUIRE(mx_keygen(s,&key)&&mx_public_encode(key,&pk));
        REQUIRE(mx_sign(key,m,c,a,&sig)&&mx_input(key,m,c,a,&input));
        save(argv[2],"pk.bin",hs_buffer_view(&pk));save(argv[2],"sig.bin",hs_buffer_view(&sig));
        save(argv[2],"input.bin",hs_buffer_view(&input));
        REQUIRE(pk.len>=12);size_t offset=8+(size_t)read32(pk.data+4);
        REQUIRE(offset<=pk.len-4);size_t qlen=read32(pk.data+offset);
        REQUIRE(qlen==pk.len-offset-4);save(argv[2],"pq.der",hs_view(pk.data+offset+4,qlen));
    }else{
        REQUIRE(!strcmp(argv[1],"verify"));pk=load(argv[2],"pk.bin");sig=load(argv[2],"sig.bin");stored=load(argv[2],"input.bin");
        REQUIRE(mx_public_decode(s,hs_buffer_view(&pk),&key)&&mx_input(key,m,c,a,&input));
        REQUIRE(input.len==stored.len&&!memcmp(input.data,stored.data,input.len));
        REQUIRE(mx_verify(key,m,c,a,hs_buffer_view(&sig)));
    }
    mx_key_free(key);hs_buffer_free(&pk);hs_buffer_free(&sig);hs_buffer_free(&input);hs_buffer_free(&stored);
    printf("PASS: %s public vector and exact T\n",s->construction);return 0;
}
