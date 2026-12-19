#include "hybrid_support.h"
int main(void) {
    const HS_SUITE *suites[] = { &HS_SCHNORR_CONCAT, &HS_SCHNORR_NESTED, &HS_FUSED };
    HS_VIEW m = TEXT("同组件三模式演示"), c = TEXT("document-signing"), a = TEXT("hybrid-review");
    puts("[");
    for (size_t i = 0; i < 3; ++i) {
        HS_PUBLIC_KEY *p = NULL, *receiver = NULL; HS_SECRET_KEY *k = NULL;
        HS_BUFFER pk = {0}, sig = {0}, second = {0}, mixed = {0};
        HS_SIGNATURE_PARTS x, y;
        REQUIRE(hs_keygen(suites[i], &p, &k));
        REQUIRE(hs_encode_public_key(p, &pk));
        REQUIRE(hs_decode_public_key(suites[i], hs_buffer_view(&pk), &receiver));
        REQUIRE(hs_sign(k, p, m, c, a, &sig));
        REQUIRE(hs_sign(k, p, m, c, a, &second));
        REQUIRE(hs_decode_signature(suites[i], hs_buffer_view(&sig), &x));
        REQUIRE(hs_decode_signature(suites[i], hs_buffer_view(&second), &y));
        REQUIRE(hs_encode_signature(suites[i], y.traditional, x.post_quantum, &mixed));
        int valid = hs_verify(receiver, m, c, a, hs_buffer_view(&sig));
        int changed = hs_verify(receiver, TEXT("changed"), c, a, hs_buffer_view(&sig));
        int mixing = hs_verify(receiver, m, c, a, hs_buffer_view(&mixed));
        REQUIRE(valid && !changed && mixing == (i == 0));
        printf("  {\"mode\":\"%s\",\"suite\":\"%s\",\"publicKeyBytes\":%zu,"
               "\"signatureBytes\":%zu,\"valid\":true,\"changedMessageAccepted\":false,"
               "\"mixedSignatureAccepted\":%s}%s\n", hs_suite_mode(suites[i]),
               hs_suite_name(suites[i]), pk.len, sig.len, mixing ? "true" : "false", i < 2 ? "," : "");
        hs_public_key_free(p); hs_public_key_free(receiver); hs_secret_key_free(k);
        hs_buffer_free(&pk); hs_buffer_free(&sig); hs_buffer_free(&second); hs_buffer_free(&mixed);
    }
    puts("]"); return 0;
}
