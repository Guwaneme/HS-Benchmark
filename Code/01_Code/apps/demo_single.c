#include "single_support.h"
#include "experiment.h"
#ifndef SA_DEMO_ALGORITHM
#error "Select SA_DEMO_ALGORITHM"
#endif
int main(void) {
    SA_PUBLIC_KEY *p = NULL, *receiver = NULL; SA_SECRET_KEY *k = NULL;
    SA_BUFFER pk = {0}, sig = {0}; SA_ALGORITHM algorithm = SA_DEMO_ALGORITHM;
    unsigned char m[1024]; memset(m, 0x5a, sizeof(m));
    SA_VIEW context = algorithm == SA_ML_DSA_44 ? TEXT(SA_RAW_MLDSA_CONTEXT) : sa_view(NULL, 0);
    REQUIRE(sa_keygen(algorithm, &p, &k)); REQUIRE(sa_encode_public_key(p, &pk));
    REQUIRE(sa_decode_public_key(algorithm, sa_buffer_view(&pk), &receiver));
    REQUIRE(sa_sign(k, p, sa_view(m, sizeof(m)), context, &sig));
    int valid = sa_verify(receiver, sa_view(m, sizeof(m)), context, sa_buffer_view(&sig));
    m[0] ^= 1;
    int bad = sa_verify(receiver, sa_view(m, sizeof(m)), context, sa_buffer_view(&sig));
    REQUIRE(valid && !bad);
    printf("{\"algorithm\":\"%s\",\"message_bytes\":%zu,\"public_key_spki_bytes\":%zu,\"signature_bytes\":%zu,\"valid\":true,\"changed_message_accepted\":false}\n",
           sa_algorithm_name(algorithm), sizeof(m), pk.len, sig.len);
    sa_buffer_free(&pk); sa_buffer_free(&sig); sa_public_key_free(p);
    sa_public_key_free(receiver); sa_secret_key_free(k); return 0;
}
