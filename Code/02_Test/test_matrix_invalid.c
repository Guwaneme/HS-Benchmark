/* Security-relevant boundary and mutation checks beyond test_matrix.c. */
#include "experiment_matrix.h"
#include "hybrid_support.h"
#include <stdint.h>
#include <limits.h>
#include <errno.h>
#include <unistd.h>
#include <sys/wait.h>
#include <signal.h>

static size_t checks;
#define CHECK(x) do { if(!(x)){fprintf(stderr,"invalid-input check failed at %d: %s (%s)\n",__LINE__,#x,mx_error());return 1;}++checks; } while(0)
static const unsigned char order[32]={
    0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x00,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xbc,0xe6,0xfa,0xad,0xa7,0x17,0x9e,0x84,0xf3,0xb9,0xca,0xc2,0xfc,0x63,0x25,0x51};

/* Transport fixtures never persist private key material. The child writes
 * only to its inherited anonymous pipe; no assumption about pipe capacity. */
static int snapshot_roundtrip(const MX_KEY_SNAPSHOT *source,MX_KEY_SNAPSHOT **out) {
    int fds[2],status=0;CHECK(pipe(fds)==0);
    pid_t child=fork();CHECK(child>=0);
    if(child==0) {
        close(fds[0]);int ok=mx_key_snapshot_send(source,fds[1]);close(fds[1]);_exit(ok?0:1);
    }
    close(fds[1]);int ok=mx_key_snapshot_receive(fds[0],out);close(fds[0]);
    pid_t waited;do{waited=waitpid(child,&status,0);}while(waited<0&&errno==EINTR);
    CHECK(waited==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0);CHECK(ok&&*out);
    return 0;
}
static int snapshot_bad_header(const unsigned char *header,size_t len) {
    int fds[2];MX_KEY_SNAPSHOT *out=NULL;CHECK(len<=32&&pipe(fds)==0);
    size_t sent=0;
    while(sent<len) {
        ssize_t n=write(fds[1],header+sent,len-sent);
        if(n<0&&errno==EINTR)continue;
        CHECK(n>0);sent+=(size_t)n;
    }
    close(fds[1]);CHECK(!mx_key_snapshot_receive(fds[0],&out)&&!out);close(fds[0]);
    return 0;
}
static int test_snapshot_framing(void) {
    unsigned char valid[32]={0},changed[32];
    memcpy(valid,"MXKSNP01",8);write32(valid+8,2);write32(valid+12,0);
    write32(valid+16,0);write32(valid+20,91);write32(valid+24,1312);write32(valid+28,0);
    for(size_t len=0;len<32;++len)CHECK(snapshot_bad_header(valid,len)==0);
    /* A structurally valid header followed by EOF must not return a snapshot. */
    CHECK(snapshot_bad_header(valid,32)==0);
    static const struct{unsigned offset;uint32_t value;} bad[]={
        {8,6},{8,UINT32_MAX},{12,4},{16,2},{20,0},{20,1025},
        {20,UINT32_MAX},{24,0},{24,1311},{28,1}};
    memcpy(changed,valid,32);changed[0]^=1;CHECK(snapshot_bad_header(changed,32)==0);
    for(size_t i=0;i<sizeof(bad)/sizeof(bad[0]);++i) {
        memcpy(changed,valid,32);write32(changed+bad[i].offset,bad[i].value);
        CHECK(snapshot_bad_header(changed,32)==0);
    }
    memcpy(changed,valid,32);write32(changed+16,1);write32(changed+28,2559);
    CHECK(snapshot_bad_header(changed,32)==0);
    MX_KEY_SNAPSHOT *out=NULL;CHECK(!mx_key_snapshot_receive(-1,&out)&&!out);
    CHECK(!mx_key_snapshot_receive(-1,NULL));CHECK(!mx_key_snapshot_send(NULL,-1));
    puts("PASS: snapshot wire bounds, truncated headers/bodies and invalid channels");
    return 0;
}
static int test_snapshot_lifecycle(const MX_KEY *secret,const MX_CASE *spec) {
    MX_KEY *origin=NULL,*owner=NULL,*receiver=NULL,*bad=NULL;MX_KEY_SNAPSHOT *s=NULL,*p=NULL,*from_receiver=NULL,*wire_s=NULL,*wire_p=NULL;
    HS_BUFFER base={0};
    CHECK(!mx_key_snapshot_create(NULL,&s)&&!s);CHECK(!mx_key_snapshot_create(secret,NULL));
    CHECK(!mx_key_materialize(NULL,&bad)&&!bad);
    /* A separate fixture key lets us destroy every original holder, so this
     * cannot pass merely because an unrelated owner still holds the EVP key. */
    CHECK(mx_keygen(spec,&origin));CHECK(mx_key_clone_for_case(origin,spec,&owner));
    mx_key_free(origin);origin=NULL;
    CHECK(mx_public_encode(owner,&base));CHECK(mx_public_decode(spec,hs_buffer_view(&base),&receiver));
    CHECK(mx_key_snapshot_create(owner,&s));CHECK(mx_key_snapshot_create_public(owner,&p));
    CHECK(mx_key_snapshot_create(receiver,&from_receiver));
    mx_key_free(owner);owner=NULL;mx_key_free(receiver);receiver=NULL;
    CHECK(snapshot_roundtrip(s,&wire_s)==0);CHECK(snapshot_roundtrip(p,&wire_p)==0);
    mx_key_snapshot_free(s);s=NULL;mx_key_snapshot_free(p);p=NULL;
    /* A regular-file rejection must occur before any private byte is written. */
    FILE *regular=tmpfile();CHECK(regular);
    CHECK(!mx_key_snapshot_send(wire_s,fileno(regular)));
    CHECK(!mx_key_snapshot_receive(fileno(regular),&s)&&!s);
    CHECK(fseek(regular,0,SEEK_END)==0&&ftell(regular)==0);CHECK(fclose(regular)==0);
    int fds[2];CHECK(pipe(fds)==0);close(fds[0]);
    struct sigaction before,after;CHECK(sigaction(SIGPIPE,NULL,&before)==0);
    CHECK(!mx_key_snapshot_send(wire_s,fds[1]));close(fds[1]);
    CHECK(sigaction(SIGPIPE,NULL,&after)==0&&before.sa_handler==after.sa_handler);
    MX_CASE forged=*spec;
    CHECK(!mx_key_materialize_for_case(wire_s,&forged,&bad)&&!bad);
    CHECK(!mx_key_materialize_for_case(wire_s,mx_case((spec->pair+1)%6,0),&bad)&&!bad);
    for(unsigned mode=0;mode<(spec->pair==0?4u:3u);++mode) {
        const MX_CASE *target=mx_case(spec->pair,mode);
        MX_KEY *signer=NULL,*verifier=NULL,*public_clone=NULL,*receiver_copy=NULL;
        HS_BUFFER spk={0},vpk={0},sig={0},out={0};
        CHECK(mx_key_materialize_for_case(wire_s,target,&signer));
        CHECK(mx_key_materialize_for_case(wire_p,target,&verifier));
        CHECK(mx_key_materialize_for_case(from_receiver,target,&receiver_copy));
        CHECK(mx_public_encode(signer,&spk)&&mx_public_encode(verifier,&vpk));
        CHECK(spk.len==base.len&&vpk.len==base.len&&base.len>=4);
        CHECK(!memcmp(spk.data+4,base.data+4,base.len-4));
        CHECK(!memcmp(vpk.data,spk.data,spk.len));
        CHECK(!mx_sign(verifier,TEXT("snapshot"),TEXT("ctx"),TEXT("app"),&out)&&!out.data);
        CHECK(!mx_sign(receiver_copy,TEXT("snapshot"),TEXT("ctx"),TEXT("app"),&out)&&!out.data);
        CHECK(mx_sign(signer,TEXT("snapshot"),TEXT("ctx"),TEXT("app"),&sig));
        CHECK(mx_verify(verifier,TEXT("snapshot"),TEXT("ctx"),TEXT("app"),hs_buffer_view(&sig)));
        CHECK(mx_verify(receiver_copy,TEXT("snapshot"),TEXT("ctx"),TEXT("app"),hs_buffer_view(&sig)));
        CHECK(mx_key_clone_for_case(verifier,target,&public_clone));mx_key_free(verifier);verifier=NULL;
        CHECK(mx_verify(public_clone,TEXT("snapshot"),TEXT("ctx"),TEXT("app"),hs_buffer_view(&sig)));
        CHECK(!mx_sign(public_clone,TEXT("snapshot"),TEXT("ctx"),TEXT("app"),&out)&&!out.data);
        MX_KEY *busy=signer;CHECK(!mx_key_materialize(wire_s,&busy)&&busy==signer);
        hs_buffer_free(&spk);hs_buffer_free(&vpk);hs_buffer_free(&sig);
        mx_key_free(signer);mx_key_free(public_clone);mx_key_free(receiver_copy);
    }
    mx_key_snapshot_free(wire_s);mx_key_snapshot_free(wire_p);mx_key_snapshot_free(from_receiver);hs_buffer_free(&base);
    printf("PASS: %c snapshots survive source destruction; same material and public-only roles across all modes\n",'A'+spec->pair);
    return 0;
}

int main(void) {
    CHECK(test_snapshot_framing()==0);
    unsigned char *message=OPENSSL_malloc(HS_MAX_MESSAGE_BYTES),context[256],app[256];CHECK(message);
    memset(message,0x5a,HS_MAX_MESSAGE_BYTES);memset(context,0xfe,sizeof(context));memset(app,0xa5,sizeof(app));
    HS_VIEW m=hs_view(message,64),ctx=hs_view(context,255),a=hs_view(app,255);
    CHECK(!mx_case(6,0)&&!mx_case(0,4)&&!mx_case(UINT_MAX,UINT_MAX));
    CHECK(mx_case(0,3)!=NULL);
    for(unsigned pair=1;pair<6;pair++)CHECK(mx_case(pair,3)==NULL);
    for(unsigned pair=0;pair<6;pair++)for(unsigned mode=0;mode<(pair==0?4u:3u);mode++) {
        const MX_CASE *s=mx_case(pair,mode);MX_CASE forged=*s;
        MX_KEY *secret=NULL,*receiver=NULL,*invalid=NULL;HS_BUFFER pk={0},sig={0},second={0},copy={0},public_copy={0},out={0};HS_SIGNATURE_PARTS fields;
        CHECK(!mx_keygen(&forged,&invalid)&&!invalid);
        CHECK(mx_keygen(s,&secret)&&mx_public_encode(secret,&pk)&&mx_public_decode(s,hs_buffer_view(&pk),&receiver));
        if(mode==0)CHECK(test_snapshot_lifecycle(secret,s)==0);
        CHECK(!mx_sign(receiver,m,ctx,a,&out)&&!out.data);
        CHECK(!mx_sign(secret,hs_view(NULL,1),ctx,a,&out));
        CHECK(!mx_sign(secret,hs_view(message,HS_MAX_MESSAGE_BYTES+1),ctx,a,&out));
        CHECK(!mx_sign(secret,m,hs_view(context,256),a,&out));
        CHECK(!mx_sign(secret,m,ctx,hs_view(app,256),&out));
        CHECK(!mx_public_decode(s,hs_view(NULL,pk.len),&invalid));
        CHECK(!mx_verify(receiver,m,ctx,a,hs_view(NULL,742)));
        CHECK(!mx_decode_signature(s,hs_view(NULL,742),&fields));
        CHECK(mx_sign(secret,m,ctx,a,&sig)&&mx_verify(receiver,m,ctx,a,hs_buffer_view(&sig)));
        CHECK(mx_sign(secret,m,ctx,a,&second)&&sig.len==second.len&&memcmp(sig.data,second.data,sig.len));
        CHECK(mx_decode_signature(s,hs_buffer_view(&sig),&fields));
        unsigned char marker=7;HS_BUFFER busy={&marker,1};
        CHECK(!mx_sign(secret,m,ctx,a,&busy)&&busy.data==&marker&&busy.len==1&&marker==7);
        CHECK(!mx_public_encode(secret,&busy)&&busy.data==&marker&&marker==7);
        copy.data=OPENSSL_memdup(sig.data,sig.len);copy.len=sig.len;CHECK(copy.data);
        for(size_t i=0;i<sig.len;i+=4) {
            memcpy(copy.data,sig.data,sig.len);copy.data[i]^=(unsigned char)(1u<<(i%8));
            CHECK(!mx_verify(receiver,m,ctx,a,hs_buffer_view(&copy)));
        }
        if(pair>=2) {
            if((pair==2&&mode!=2)||pair==3) {
                size_t soff=8+(mode==2?40:32);
                for(unsigned which=0;which<4;which++) {
                    size_t offset=which<2?8:soff;
                    memcpy(copy.data,sig.data,sig.len);memcpy(copy.data+offset,order,32);
                    if(!(which%2))memset(copy.data+offset,0,32);
                    CHECK(!mx_verify(receiver,m,ctx,a,hs_buffer_view(&copy)));
                }
            } else {
                size_t offset=8+(mode==2?0:32);
                memcpy(copy.data,sig.data,sig.len);memcpy(copy.data+offset,order,32);
                CHECK(!mx_verify(receiver,m,ctx,a,hs_buffer_view(&copy)));
                memset(copy.data+offset,0xff,32);
                CHECK(!mx_verify(receiver,m,ctx,a,hs_buffer_view(&copy)));
            }
        }
        public_copy.data=OPENSSL_malloc(pk.len+1);public_copy.len=pk.len+1;CHECK(public_copy.data);
        memcpy(public_copy.data,pk.data,pk.len);public_copy.data[pk.len]=0;
        CHECK(!mx_public_decode(s,hs_buffer_view(&public_copy),&invalid)&&!invalid);
        public_copy.len=pk.len;
        for(unsigned field=0;field<2;field++)for(unsigned length=0;length<4;length++) {
            memcpy(public_copy.data,pk.data,pk.len);
            size_t offset=field?8+(size_t)((uint32_t)pk.data[4]<<24|(uint32_t)pk.data[5]<<16|(uint32_t)pk.data[6]<<8|pk.data[7]):4;
            uint32_t value=length==0?0:length==1?1:length==2?UINT32_MAX:(uint32_t)pk.len;
            write32(public_copy.data+offset,value);
            CHECK(!mx_public_decode(s,hs_buffer_view(&public_copy),&invalid)&&!invalid);
        }
        hs_buffer_free(&second);
        CHECK(mx_sign(secret,hs_view(NULL,0),hs_view(NULL,0),hs_view(NULL,0),&second));
        CHECK(mx_verify(receiver,hs_view(NULL,0),hs_view(NULL,0),hs_view(NULL,0),hs_buffer_view(&second)));hs_buffer_free(&second);
        HS_VIEW maximum=hs_view(message,HS_MAX_MESSAGE_BYTES);
        CHECK(mx_sign(secret,maximum,ctx,a,&second)&&mx_verify(receiver,maximum,ctx,a,hs_buffer_view(&second)));
        CHECK(!mx_verify(receiver,hs_view(message,HS_MAX_MESSAGE_BYTES-1),ctx,a,hs_buffer_view(&second)));
        CHECK(!mx_verify(receiver,maximum,hs_view(context,254),a,hs_buffer_view(&second)));
        printf("PASS: %c/%s; signature mutations, scalar bounds, framing, NULL views, 16 MiB and 255-byte fields\n",'A'+(int)pair,s->mode_name);
        mx_key_free(receiver);mx_key_free(secret);hs_buffer_free(&pk);hs_buffer_free(&sig);hs_buffer_free(&second);hs_buffer_free(&copy);hs_buffer_free(&public_copy);hs_buffer_free(&out);
    }
    OPENSSL_free(message);printf("PASS: %zu additional adversarial checks across 19 local profiles\n",checks);return 0;
}
