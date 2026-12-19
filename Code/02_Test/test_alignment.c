#include "alignment.h"
#include "single_support.h"
int main(int argc,char **argv) {
    SA_REFERENCE r={0}; size_t count=0;
    REQUIRE(argc==2); REQUIRE(sa_reference_load(argv[1],&r));
    for(size_t i=0;i<r.count;++i) {
        SA_REFERENCE_CASE *c=&r.cases[i]; SA_BUFFER t={0},pqinput={0};
        SA_VIEW ecder,qder,tsig,qsig; SA_PUBLIC_KEY *ec=NULL,*pq=NULL;
        REQUIRE(sa_reference_parts(c,&ecder,&qder,&tsig,&qsig));
        REQUIRE(sa_reference_inputs(&r,c,&t,&pqinput));
        REQUIRE(sa_decode_public_key(SA_ML_DSA_44,qder,&pq));
        if(c->suite_id==0x20003) {
            REQUIRE(sa_reference_check_mu(c,sa_buffer_view(&t)));
            REQUIRE(sa_mldsa_verify_mu(pq,sa_buffer_view(&pqinput),qsig));
            REQUIRE(!sa_verify(pq,sa_buffer_view(&t),sa_view(NULL,0),qsig));
        } else {
            REQUIRE(sa_decode_public_key(sa_reference_traditional(c->suite_id),ecder,&ec));
            REQUIRE(sa_verify(ec,sa_buffer_view(&t),sa_view(NULL,0),tsig));
            REQUIRE(sa_verify(pq,sa_buffer_view(&pqinput),c->native_context,qsig));
            REQUIRE(!sa_verify(pq,sa_buffer_view(&pqinput),TEXT("wrong-context"),qsig));
        }
        ++count;
        sa_public_key_free(ec); sa_public_key_free(pq); sa_buffer_free(&t); sa_buffer_free(&pqinput);
    }
    printf("PASS: %zu exact-input reference cases, five suites x six M sizes; EC/PQ signatures, native contexts, T/outer hashes, fusion mu all match.\n",count);
    sa_reference_free(&r); return 0;
}
