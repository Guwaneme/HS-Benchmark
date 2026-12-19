#include "hybrid_support.h"
#include "ec_internal.h"
#include <openssl/core_names.h>

static size_t checks;
#define CHECK(x) do { REQUIRE(x); ++checks; } while (0)
static HS_VIEW m, c, a;
static int check_sig(const HS_PUBLIC_KEY *p, HS_VIEW sig) { return hs_verify(p, m, c, a, sig); }
static void test_suite(const HS_SUITE *s) {
    HS_PUBLIC_KEY *p = NULL, *other = NULL, *receiver = NULL;
    HS_SECRET_KEY *k = NULL, *other_k = NULL;
    HS_BUFFER pk = {0}, sig = {0}, input = {0}, second = {0}, tmp = {0}, pq = {0};
    HS_SIGNATURE_PARTS parts, parts2; size_t before = checks;
    unsigned char boundary[256] = {0}, zeros[2420] = {0};
    CHECK(hs_keygen(s, &p, &k)); CHECK(hs_keygen(s, &other, &other_k));
    CHECK(hs_encode_public_key(p, &pk)); CHECK(pk.len == 1437);
    CHECK(hs_decode_public_key(s, hs_buffer_view(&pk), &receiver));
    CHECK(hs_sign(k, receiver, m, c, a, &sig));
    CHECK(sig.len == hs_suite_signature_bytes(s));
    CHECK(sig.len == (s == &HS_FUSED ? HS_FUSED_SIGNATURE_BYTES : HS_SIGNATURE_BYTES));
    CHECK(check_sig(p, hs_buffer_view(&sig))); CHECK(check_sig(receiver, hs_buffer_view(&sig)));
    CHECK(hs_encode_signing_input(p, m, c, a, &input));
    CHECK(hs_decode_signature(s, hs_buffer_view(&sig), &parts));
    CHECK(parts.traditional.len == (s == &HS_FUSED ? 32u : 64u));
    CHECK(!hs_sign(k, other, m, c, a, &tmp)); CHECK(!tmp.data && !tmp.len);
    CHECK(!check_sig(other, hs_buffer_view(&sig)));
    CHECK(!hs_verify(p, TEXT("changed"), c, a, hs_buffer_view(&sig)));
    CHECK(!hs_verify(p, m, TEXT("changed"), a, hs_buffer_view(&sig)));
    CHECK(!hs_verify(p, m, c, TEXT("changed"), hs_buffer_view(&sig)));
    CHECK(!hs_verify(p, m, hs_view(boundary, 256), a, hs_buffer_view(&sig)));
    CHECK(!hs_sign(k, p, m, c, hs_view(boundary, 256), &tmp));
    CHECK(!hs_verify(p, hs_view(NULL, 1), c, a, hs_buffer_view(&sig)));
    CHECK(!check_sig(p, hs_view(NULL, sig.len)));
    CHECK(!hs_ecdsa_sign(k, hs_buffer_view(&input), &tmp));
    CHECK(!hs_ecdsa_verify(p, hs_buffer_view(&input), parts.traditional));
    for (size_t i = 0; i < sig.len; ++i) CHECK(!check_sig(p, hs_view(sig.data, i)));
    for (size_t i = 0; i < pk.len; ++i) {
        HS_PUBLIC_KEY *bad = NULL;
        CHECK(!hs_decode_public_key(s, hs_view(pk.data, i), &bad)); CHECK(!bad);
    }
    tmp.data = OPENSSL_malloc(sig.len + 1); CHECK(tmp.data != NULL);
    memcpy(tmp.data, sig.data, sig.len); tmp.data[sig.len] = 0; tmp.len = sig.len + 1;
    CHECK(!check_sig(p, hs_buffer_view(&tmp))); tmp.len = sig.len;
    write32(tmp.data, 0xffffffff); CHECK(!check_sig(p, hs_buffer_view(&tmp)));
    memcpy(tmp.data, sig.data, sig.len); write32(tmp.data + 4, 0xffffffff);
    CHECK(!check_sig(p, hs_buffer_view(&tmp)));
    hs_buffer_free(&tmp);
    CHECK(hs_sign(k, p, m, c, a, &second));
    CHECK(hs_decode_signature(s, hs_buffer_view(&second), &parts2));
    CHECK(memcmp(parts.traditional.data, parts2.traditional.data, parts.traditional.len) != 0);
    CHECK(hs_encode_signature(s, parts2.traditional, parts.post_quantum, &tmp));
    CHECK(check_sig(p, hs_buffer_view(&tmp)) == (s == &HS_SCHNORR_CONCAT)); hs_buffer_free(&tmp);
    CHECK(hs_encode_signature(s, parts.traditional, hs_view(zeros, 2420), &tmp));
    CHECK(!check_sig(p, hs_buffer_view(&tmp))); hs_buffer_free(&tmp);
    if (s == &HS_FUSED) {
        HS_EC ec; unsigned char r[33], mu[64]; HS_BUFFER raw = {0};
        /* P-256's order is below 2^256: a hash challenge >= order is legal.
         * Exercise this rare case explicitly instead of waiting for random signatures.
         */
        unsigned char large_challenge[32], response[32], recovered[33];
        memset(large_challenge, 255, sizeof(large_challenge));
        CHECK(hs_ec_init(&ec, k->t, 1));
        CHECK(hs_ec_nonce(&ec, r));
        CHECK(hs_ec_response(&ec, large_challenge, response));
        CHECK(hs_ec_recover(&ec, large_challenge, hs_view(response, 32), recovered));
        CHECK(!CRYPTO_memcmp(r, recovered, 33));
        hs_ec_clear(&ec);
        CHECK(!hs_encode_pq_input(s, hs_buffer_view(&input), parts.traditional, &pq));
        CHECK(!hs_schnorr_sign(k, hs_buffer_view(&input), &tmp));
        CHECK(!hs_schnorr_verify(p, hs_buffer_view(&input), parts.traditional));
        CHECK(!hs_mldsa_sign(k, hs_buffer_view(&input), &tmp));
        CHECK(!hs_mldsa_verify(p, hs_buffer_view(&input), parts.post_quantum));
        CHECK(hs_ec_init(&ec, p->t, 0));
        CHECK(hs_ec_recover(&ec, parts.post_quantum.data, parts.traditional, r));
        HS_VIEW pieces[3] = { hs_view(p->fused_tr, 64), hs_view(r, 33), hs_buffer_view(&input) };
        CHECK(hs_shake(pieces, 3, mu, 64));
        CHECK(hs_mldsa_mu(p->q, hs_view(mu, 64), NULL, parts.post_quantum, 0));
        mu[0] ^= 1; CHECK(!hs_mldsa_mu(p->q, hs_view(mu, 64), NULL, parts.post_quantum, 0));
        hs_ec_clear(&ec);
        /* The extracted PQ bytes do not verify as a normal pure ML-DSA signature on T. */
        EVP_MD_CTX *ctx = EVP_MD_CTX_new(); CHECK(ctx != NULL);
        CHECK(EVP_DigestVerifyInit_ex(ctx, NULL, NULL, NULL, NULL, p->q, NULL) > 0);
        CHECK(EVP_DigestVerify(ctx, parts.post_quantum.data, parts.post_quantum.len, input.data, input.len) != 1);
        EVP_MD_CTX_free(ctx);
        unsigned char order[32];
        BIGNUM *n = NULL;
        CHECK(BN_hex2bn(&n, "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"));
        CHECK(BN_bn2binpad(n, order, 32) == 32); BN_free(n);
        CHECK(hs_encode_signature(s, hs_view(order, 32), parts.post_quantum, &tmp));
        CHECK(!check_sig(p, hs_buffer_view(&tmp))); hs_buffer_free(&tmp);
        /* A syntactically valid response alone is insufficient without a valid lattice response. */
        CHECK(hs_encode_signature(s, parts.traditional, hs_view(zeros, 2420), &raw));
        CHECK(!check_sig(p, hs_buffer_view(&raw))); hs_buffer_free(&raw);
    } else {
        CHECK(hs_schnorr_verify(p, hs_buffer_view(&input), parts.traditional));
        CHECK(hs_encode_pq_input(s, hs_buffer_view(&input), parts.traditional, &pq));
        CHECK(hs_mldsa_verify(p, hs_buffer_view(&pq), parts.post_quantum));
        /* Even an authentic PQ signature over an invalid Schnorr component must fail. */
        HS_BUFFER outer = {0}, signed_outer = {0};
        CHECK(hs_encode_pq_input(s, hs_buffer_view(&input), hs_view(zeros, 64), &outer));
        CHECK(hs_mldsa_sign(k, hs_buffer_view(&outer), &signed_outer));
        CHECK(hs_encode_signature(s, hs_view(zeros, 64), hs_buffer_view(&signed_outer), &tmp));
        CHECK(!check_sig(p, hs_buffer_view(&tmp)));
        hs_buffer_free(&outer); hs_buffer_free(&signed_outer); hs_buffer_free(&tmp);
    }
    /* Both response fields and the shared challenge are bound. */
    tmp.data = OPENSSL_memdup(sig.data, sig.len); CHECK(tmp.data != NULL); tmp.len = sig.len;
    size_t offsets[4] = { 8, 8 + parts.traditional.len - 1, 12 + parts.traditional.len,
                          12 + parts.traditional.len + 32 };
    for (size_t j = 0; j < 4; ++j) {
        tmp.data[offsets[j]] ^= 1; CHECK(!check_sig(p, hs_buffer_view(&tmp))); tmp.data[offsets[j]] ^= 1;
    }
    hs_buffer_free(&tmp);
    CHECK(hs_sign(k, p, hs_view(NULL, 0), hs_view(NULL, 0), hs_view(boundary, 255), &tmp));
    CHECK(hs_verify(p, hs_view(NULL, 0), hs_view(NULL, 0), hs_view(boundary, 255), hs_buffer_view(&tmp)));
    hs_buffer_free(&tmp);
    unsigned char *large = OPENSSL_zalloc(HS_MAX_MESSAGE_BYTES + 1); CHECK(large != NULL);
    CHECK(!hs_sign(k, p, hs_view(large, HS_MAX_MESSAGE_BYTES + 1), c, a, &tmp));
    CHECK(hs_sign(k, p, hs_view(large, HS_MAX_MESSAGE_BYTES), c, a, &tmp));
    CHECK(hs_verify(p, hs_view(large, HS_MAX_MESSAGE_BYTES), c, a, hs_buffer_view(&tmp)));
    OPENSSL_free(large); hs_buffer_free(&tmp);
    const HS_SUITE *all[] = { &HS_CONCAT, &HS_NESTED, &HS_SCHNORR_CONCAT, &HS_SCHNORR_NESTED, &HS_FUSED };
    for (size_t i = 0; i < 5; ++i) if (all[i] != s) {
        HS_PUBLIC_KEY *bad = NULL;
        CHECK(!hs_decode_public_key(all[i], hs_buffer_view(&pk), &bad));
        CHECK(!hs_decode_signature(all[i], hs_buffer_view(&sig), &parts2));
    }
    hs_buffer_free(&pk); hs_buffer_free(&sig); hs_buffer_free(&input); hs_buffer_free(&second); hs_buffer_free(&pq);
    hs_public_key_free(p); hs_public_key_free(other); hs_public_key_free(receiver);
    hs_secret_key_free(k); hs_secret_key_free(other_k);
    printf("ok - %s: %zu checks\n", hs_suite_name(s), checks - before);
}
int main(void) {
    const unsigned char message[] = {0, 1, 255, 128, 65, 0};
    m = hs_view(message, sizeof(message)); c = TEXT("test-context"); a = TEXT("test-app");
    test_suite(&HS_SCHNORR_CONCAT); test_suite(&HS_SCHNORR_NESTED); test_suite(&HS_FUSED);
    CHECK(hs_suite_signature_bytes(NULL) == 0);
    printf("PASS: %zu additional checks\n", checks); return 0;
}
