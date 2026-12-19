#include "single_support.h"
#include "experiment.h"
#include "internal.h"
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <openssl/opensslv.h>
static void hex(const char *name,const BIGNUM *n,int comma) {
    char *s=BN_bn2hex(n); REQUIRE(s); printf("%s\"%s\":\"%s\"",comma?",":"",name,s); OPENSSL_free(s);
}
int main(void) {
    EC_GROUP *group=EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1); BN_CTX *ctx=BN_CTX_new();
    BIGNUM *p=BN_new(),*a=BN_new(),*b=BN_new(),*n=BN_new(),*h=BN_new(),*gx=BN_new(),*gy=BN_new();
    REQUIRE(group&&ctx&&p&&a&&b&&n&&h&&gx&&gy);
    REQUIRE(EC_GROUP_get_curve(group,p,a,b,ctx)); REQUIRE(EC_GROUP_get_order(group,n,ctx));
    REQUIRE(EC_GROUP_get_cofactor(group,h,ctx)); REQUIRE(EC_POINT_get_affine_coordinates(group,EC_GROUP_get0_generator(group),gx,gy,ctx));
    printf("{\n\"implementation\":\"independent C11 / OpenSSL\",\"openssl\":\"%s\",\n",OpenSSL_version(OPENSSL_VERSION));
    printf("\"curve\":{\"name\":\"P-256 / prime256v1 / secp256r1\",\"oid\":\"1.2.840.10045.3.1.7\",");
    hex("p",p,0); hex("a",a,1); hex("b",b,1); hex("generator_x",gx,1); hex("generator_y",gy,1); hex("order_n",n,1); hex("cofactor_h",h,1);
    puts("},");
    puts("\"ecdsa\":{\"hash\":\"SHA-256\",\"encoding\":\"IEEE-P1363 r||s, 32-byte big-endian each\",\"signature_bytes\":64,\"nonce\":\"OpenSSL randomized ECDSA\"},");
    puts("\"ec_schnorr\":{\"hash\":\"SHAKE256, 32-byte challenge\",\"challenge_input\":\"compressed(P)||compressed(R)||input\",\"response\":\"x=(k+d*c) mod n\",\"signature_encoding\":\"c||x, 32-byte big-endian each\",\"point_encoding\":\"SEC1 compressed 33 bytes\",\"signature_bytes\":64,\"nonce\":\"BN_priv_rand_range_ex, reject zero\"},");
    puts("\"mldsa44\":{\"parameter_source\":\"FIPS 204 Table 1, fixed by ML-DSA-44 provider\",\"n\":256,\"q\":8380417,\"zeta\":1753,\"d\":13,\"k\":4,\"l\":4,\"eta\":2,\"tau\":39,\"beta\":78,\"gamma1\":131072,\"gamma2\":95232,\"omega\":80,\"lambda\":128,\"public_key_raw_bytes\":1312,\"private_key_expanded_bytes\":2560,\"key_seed_bytes\":32,\"signature_bytes\":2420,\"challenge_bytes\":32,\"signing_randomness\":\"default hedged, no deterministic override\",\"external_mu_bytes\":64,\"native_context_limit\":255,\"external_mu_is_hashmldsa\":false},");
    printf("\"application_message_max_bytes\":%u,\"component_input_max_bytes\":%u,\"message_fill_byte\":90,\"message_sizes\":[",SA_MAX_MESSAGE_BYTES,SA_MAX_INPUT_BYTES);
    for(size_t i=0;i<SA_MESSAGE_COUNT;++i) printf("%s%zu",i?",":"",SA_MESSAGE_SIZES[i]);
    printf("],\"benchmark_application_context\":\"%s\",\"benchmark_app_id\":\"%s\",\"raw_mldsa_native_context\":\"%s\",\n",SA_BENCH_CONTEXT,SA_BENCH_APP_ID,SA_RAW_MLDSA_CONTEXT);
    puts("\"actual_key_encodings\":[");
    for(int algorithm=SA_ECDSA;algorithm<=SA_ML_DSA_44;++algorithm) {
        SA_PUBLIC_KEY *pub=NULL; SA_SECRET_KEY *sec=NULL; SA_BUFFER der={0};
        REQUIRE(sa_keygen((SA_ALGORITHM)algorithm,&pub,&sec)); REQUIRE(sa_encode_public_key(pub,&der));
        printf("{\"algorithm\":\"%s\",\"native_key_type\":\"%s\",\"spki_bytes\":%zu}%s\n",
               sa_algorithm_name((SA_ALGORITHM)algorithm),EVP_PKEY_get0_type_name(pub->key),der.len,algorithm<SA_ML_DSA_44?",":"");
        sa_public_key_free(pub); sa_secret_key_free(sec); sa_buffer_free(&der);
    }
    puts("]\n}");
    BN_free(p);BN_free(a);BN_free(b);BN_free(n);BN_free(h);BN_free(gx);BN_free(gy);BN_CTX_free(ctx);EC_GROUP_free(group); return 0;
}
