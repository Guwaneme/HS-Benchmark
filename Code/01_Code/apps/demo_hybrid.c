#include "hybrid_support.h"

int main(void) {
    const HS_SUITE *suites[] = { &HS_CONCAT, &HS_NESTED };
    HS_VIEW m = TEXT("统一拼接与嵌套签名实现演示"), c = TEXT("document-signing"), a = TEXT("hybrid-review");
    puts("[");
    for (size_t i = 0; i < 2; ++i) {
        HS_PUBLIC_KEY *p = NULL, *receiver = NULL; HS_SECRET_KEY *k = NULL;
        HS_BUFFER pk = {0}, sig = {0}, input = {0}, pq = {0}, changed = {0};
        HS_SIGNATURE_PARTS parts; unsigned char reflected[HS_ECDSA_BYTES];
        int valid, bad, component, hybrid;
        REQUIRE(hs_keygen(suites[i], &p, &k));
        REQUIRE(hs_sign(k, p, m, c, a, &sig));
        REQUIRE(hs_encode_public_key(p, &pk));
        REQUIRE(hs_decode_public_key(suites[i], hs_buffer_view(&pk), &receiver));
        REQUIRE(hs_encode_signing_input(receiver, m, c, a, &input));
        REQUIRE(hs_decode_signature(suites[i], hs_buffer_view(&sig), &parts));
        REQUIRE(hs_encode_pq_input(suites[i], hs_buffer_view(&input), parts.traditional, &pq));
        REQUIRE(reflect_ecdsa(parts.traditional, reflected));
        REQUIRE(hs_encode_signature(suites[i], hs_view(reflected, sizeof(reflected)), parts.post_quantum, &changed));
        valid = hs_verify(receiver, m, c, a, hs_buffer_view(&sig));
        bad = hs_verify(receiver, TEXT("另一条消息"), c, a, hs_buffer_view(&sig));
        component = hs_ecdsa_verify(receiver, hs_buffer_view(&input), hs_view(reflected, sizeof(reflected)));
        hybrid = hs_verify(receiver, m, c, a, hs_buffer_view(&changed));
        printf("  {\n    \"mode\": \"%s\",\n    \"suite\": \"%s\",\n"
               "    \"publicKeyBytes\": %zu,\n    \"hybridSignatureBytes\": %zu,\n"
               "    \"traditionalInputBytes\": %zu,\n    \"postQuantumInputBytes\": %zu,\n"
               "    \"valid\": %s,\n    \"changedMessageAccepted\": %s,\n"
               "    \"reflectedEcdsaComponentValid\": %s,\n    \"reflectedHybridAccepted\": %s\n  }%s\n",
               hs_suite_mode(suites[i]), hs_suite_name(suites[i]), pk.len, sig.len, input.len, pq.len,
               valid ? "true" : "false", bad ? "true" : "false", component ? "true" : "false",
               hybrid ? "true" : "false", i == 0 ? "," : "");
        REQUIRE(valid && !bad && component && hybrid == (i == 0));
        hs_buffer_free(&pk); hs_buffer_free(&sig); hs_buffer_free(&input);
        hs_buffer_free(&pq); hs_buffer_free(&changed);
        hs_public_key_free(receiver); hs_public_key_free(p); hs_secret_key_free(k);
    }
    puts("]"); return 0;
}
