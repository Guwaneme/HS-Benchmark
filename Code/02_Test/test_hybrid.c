#include "hybrid_support.h"
#include <openssl/evp.h>
#include <openssl/x509.h>

static size_t checks;
#define CHECK(expr) do { REQUIRE(expr); ++checks; } while (0)
static HS_VIEW m, c, a;
static int verify(const HS_PUBLIC_KEY *p, const HS_BUFFER *s) {
    return hs_verify(p, m, c, a, hs_buffer_view(s));
}
static void test_suite(const HS_SUITE *suite) {
    HS_PUBLIC_KEY *p = NULL, *other = NULL, *decoded = NULL;
    HS_SECRET_KEY *k = NULL, *other_k = NULL;
    HS_BUFFER pk = {0}, sig = {0}, input = {0}, pq = {0}, tmp = {0}, sig2 = {0};
    HS_BUFFER qsig = {0}, malformed = {0}; HS_SIGNATURE_PARTS parts, parts2;
    unsigned char reflected[64], zeros[2420] = {0}, boundary[256] = {0};
    unsigned char *large; size_t before = checks;
    const HS_SUITE *opposite = suite == &HS_CONCAT ? &HS_NESTED : &HS_CONCAT;
    CHECK(hs_keygen(suite, &p, &k)); CHECK(hs_keygen(suite, &other, &other_k));
    CHECK(hs_encode_public_key(p, &pk)); CHECK(pk.len == 1437);
    CHECK(hs_decode_public_key(suite, hs_buffer_view(&pk), &decoded));
    CHECK(hs_sign(k, decoded, m, c, a, &sig)); CHECK(sig.len == HS_SIGNATURE_BYTES);
    CHECK(verify(p, &sig)); CHECK(verify(decoded, &sig));
    CHECK(hs_encode_signing_input(p, m, c, a, &input));
    CHECK(!memcmp(input.data, suite == &HS_CONCAT ? "HybridConcat" : "HybridNested", 12));
    CHECK(input.data[12] == 1 && input.data[17] == 1);
    CHECK(input.len == 30 + a.len + c.len + pk.len + m.len);
    CHECK(!memcmp(input.data + 30 + a.len + c.len, pk.data, pk.len));
    CHECK(hs_decode_signature(suite, hs_buffer_view(&sig), &parts));
    CHECK(hs_encode_pq_input(suite, hs_buffer_view(&input), parts.traditional, &pq));
    CHECK(pq.len == input.len + (suite == &HS_NESTED ? 72 : 0));
    if (suite == &HS_NESTED) {
        CHECK(!memcmp(pq.data + 4, input.data, input.len));
        CHECK(!memcmp(pq.data + input.len + 8, parts.traditional.data, 64));
        CHECK(!hs_mldsa_verify(p, hs_buffer_view(&input), parts.post_quantum));
    } else CHECK(!memcmp(pq.data, input.data, input.len));
    CHECK(hs_ecdsa_verify(p, hs_buffer_view(&input), parts.traditional));
    CHECK(hs_mldsa_verify(p, hs_buffer_view(&pq), parts.post_quantum));
    CHECK(!hs_sign(k, other, m, c, a, &tmp));
    CHECK(!hs_sign(NULL, p, m, c, a, &tmp));
    CHECK(!hs_verify(other, m, c, a, hs_buffer_view(&sig)));
    CHECK(!hs_verify(p, TEXT("changed"), c, a, hs_buffer_view(&sig)));
    CHECK(!hs_verify(p, m, TEXT("changed"), a, hs_buffer_view(&sig)));
    CHECK(!hs_verify(p, m, c, TEXT("changed"), hs_buffer_view(&sig)));
    for (size_t i = 0; i < HS_SIGNATURE_BYTES; ++i)
        CHECK(!hs_verify(p, m, c, a, hs_view(sig.data, i)));
    malformed.data = OPENSSL_malloc(sig.len + 1); CHECK(malformed.data != NULL);
    malformed.len = sig.len + 1; memcpy(malformed.data, sig.data, sig.len); malformed.data[sig.len] = 0;
    CHECK(!verify(p, &malformed)); malformed.len = sig.len;
    write32(malformed.data, hs_suite_id(opposite)); CHECK(!verify(p, &malformed));
    memcpy(malformed.data, sig.data, sig.len); write32(malformed.data + 4, UINT32_MAX);
    CHECK(!verify(p, &malformed));
    memcpy(malformed.data, sig.data, sig.len); write32(malformed.data + 72, 2419);
    CHECK(!verify(p, &malformed));
    memcpy(malformed.data, sig.data, sig.len); malformed.data[8] ^= 0x80;
    CHECK(!verify(p, &malformed));
    memcpy(malformed.data, sig.data, sig.len); malformed.data[76] ^= 0x80;
    CHECK(!verify(p, &malformed));
    write32(malformed.data, hs_suite_id(suite)); write32(malformed.data + 4, 2420);
    memcpy(malformed.data + 8, parts.post_quantum.data, 2420); write32(malformed.data + 2428, 64);
    memcpy(malformed.data + 2432, parts.traditional.data, 64); CHECK(!verify(p, &malformed));
    CHECK(reflect_ecdsa(parts.traditional, reflected));
    CHECK(hs_ecdsa_verify(p, hs_buffer_view(&input), hs_view(reflected, 64)));
    CHECK(hs_encode_signature(suite, hs_view(reflected, 64), parts.post_quantum, &tmp));
    CHECK(verify(p, &tmp) == (suite == &HS_CONCAT)); hs_buffer_free(&tmp);
    CHECK(hs_sign(k, p, m, c, a, &sig2));
    CHECK(hs_decode_signature(suite, hs_buffer_view(&sig2), &parts2));
    CHECK(memcmp(parts.traditional.data, parts2.traditional.data, 64) != 0);
    CHECK(hs_encode_signature(suite, parts2.traditional, parts.post_quantum, &tmp));
    CHECK(verify(p, &tmp) == (suite == &HS_CONCAT)); hs_buffer_free(&tmp);
    CHECK(hs_encode_signature(suite, parts.traditional, hs_view(zeros, 2420), &tmp));
    CHECK(!verify(p, &tmp)); hs_buffer_free(&tmp);
    /* Valid outer signature over invalid (r,s)=(0,0) must still fail AND verification. */
    hs_buffer_free(&pq);
    CHECK(hs_encode_pq_input(suite, hs_buffer_view(&input), hs_view(zeros, 64), &pq));
    CHECK(hs_mldsa_sign(k, hs_buffer_view(&pq), &qsig));
    CHECK(hs_mldsa_verify(p, hs_buffer_view(&pq), hs_buffer_view(&qsig)));
    CHECK(hs_encode_signature(suite, hs_view(zeros, 64), hs_buffer_view(&qsig), &tmp));
    CHECK(!verify(p, &tmp)); hs_buffer_free(&tmp);
    CHECK(!hs_encode_pq_input(suite, hs_view(NULL, 0), hs_view(zeros, 63), &tmp));
    CHECK(!hs_encode_signature(suite, hs_view(zeros, 63), hs_view(zeros, 2420), &tmp));
    for (size_t i = 0; i < pk.len; ++i) {
        HS_PUBLIC_KEY *bad = NULL;
        CHECK(!hs_decode_public_key(suite, hs_view(pk.data, i), &bad)); CHECK(bad == NULL);
    }
    { HS_PUBLIC_KEY *bad = NULL;
      CHECK(!hs_decode_public_key(opposite, hs_buffer_view(&pk), &bad));
      hs_buffer_free(&malformed); malformed.data = OPENSSL_malloc(pk.len + 1);
      CHECK(malformed.data != NULL); malformed.len = pk.len + 1;
      memcpy(malformed.data, pk.data, pk.len); malformed.data[pk.len] = 0;
      CHECK(!hs_decode_public_key(suite, hs_buffer_view(&malformed), &bad));
      malformed.len = pk.len; write32(malformed.data + 4, UINT32_MAX);
      CHECK(!hs_decode_public_key(suite, hs_buffer_view(&malformed), &bad));
      /* Relabel public/signature headers but keep the same actual component keys. */
      memcpy(malformed.data, pk.data, pk.len); write32(malformed.data, hs_suite_id(opposite));
      CHECK(hs_decode_public_key(opposite, hs_buffer_view(&malformed), &bad));
      CHECK(!hs_sign(k, bad, m, c, a, &tmp));
      CHECK(!hs_mldsa_verify(bad, hs_buffer_view(&pq), hs_buffer_view(&qsig)));
      write32(sig2.data, hs_suite_id(opposite)); CHECK(!verify(bad, &sig2));
      hs_public_key_free(bad);
    }
    CHECK(!hs_sign(k, p, m, hs_view(boundary, 256), a, &tmp));
    CHECK(!hs_verify(p, m, hs_view(boundary, 256), a, hs_buffer_view(&sig)));
    CHECK(!hs_sign(k, p, m, c, hs_view(boundary, 256), &tmp));
    CHECK(!hs_verify(p, m, c, hs_view(boundary, 256), hs_buffer_view(&sig)));
    CHECK(!hs_sign(k, p, hs_view(NULL, 1), c, a, &tmp));
    CHECK(!hs_verify(p, hs_view(NULL, 1), c, a, hs_buffer_view(&sig)));
    CHECK(!hs_verify(p, m, c, a, hs_view(NULL, HS_SIGNATURE_BYTES)));
    CHECK(!hs_verify(NULL, m, c, a, hs_buffer_view(&sig)));
    CHECK(hs_sign(k, p, hs_view(NULL, 0), hs_view(NULL, 0), hs_view(NULL, 0), &tmp));
    CHECK(hs_verify(p, hs_view(NULL, 0), hs_view(NULL, 0), hs_view(NULL, 0), hs_buffer_view(&tmp)));
    hs_buffer_free(&tmp);
    CHECK(hs_sign(k, p, hs_view(NULL, 0), hs_view(boundary, 255), hs_view(boundary, 255), &tmp));
    CHECK(hs_verify(p, hs_view(NULL, 0), hs_view(boundary, 255), hs_view(boundary, 255), hs_buffer_view(&tmp)));
    hs_buffer_free(&tmp);
    CHECK(hs_sign(k, p, m, TEXT("c"), TEXT("ab"), &tmp));
    CHECK(!hs_verify(p, m, TEXT("bc"), TEXT("a"), hs_buffer_view(&tmp))); hs_buffer_free(&tmp);
    large = OPENSSL_zalloc((size_t)HS_MAX_MESSAGE_BYTES + 1); CHECK(large != NULL);
    CHECK(!hs_sign(k, p, hs_view(large, HS_MAX_MESSAGE_BYTES + 1u), c, a, &tmp));
    CHECK(!hs_verify(p, hs_view(large, HS_MAX_MESSAGE_BYTES + 1u), c, a, hs_buffer_view(&sig)));
    CHECK(hs_sign(k, p, hs_view(large, HS_MAX_MESSAGE_BYTES), c, a, &tmp));
    CHECK(hs_verify(p, hs_view(large, HS_MAX_MESSAGE_BYTES), c, a, hs_buffer_view(&tmp)));
    OPENSSL_free(large); hs_buffer_free(&tmp);
    hs_buffer_free(&pk); hs_buffer_free(&sig); hs_buffer_free(&sig2); hs_buffer_free(&input);
    hs_buffer_free(&pq); hs_buffer_free(&qsig); hs_buffer_free(&malformed);
    hs_public_key_free(p); hs_public_key_free(other); hs_public_key_free(decoded);
    hs_secret_key_free(k); hs_secret_key_free(other_k); ERR_clear_error();
    printf("ok - %s: %zu checks\n", hs_suite_mode(suite), checks - before);
}
/* Wrong curves/algorithms and DER with unconsumed bytes inside a field. */
static void test_wrong_algorithms(void) {
    const char *algs[] = { "EC", "ML-DSA-65" };
    for (size_t mode = 0; mode < 2; ++mode) {
        const HS_SUITE *suite = mode ? &HS_NESTED : &HS_CONCAT;
        HS_PUBLIC_KEY *p = NULL; HS_SECRET_KEY *k = NULL; HS_BUFFER pk = {0};
        CHECK(hs_keygen(suite, &p, &k)); CHECK(hs_encode_public_key(p, &pk));
        for (size_t which = 0; which < 2; ++which) {
            EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, algs[which], NULL);
            EVP_PKEY *wrong = NULL; HS_PUBLIC_KEY *bad = NULL;
            unsigned char packet[8192], *cursor = packet + 8; int len;
            CHECK(ctx && EVP_PKEY_keygen_init(ctx) > 0);
            if (!which) CHECK(EVP_PKEY_CTX_set_group_name(ctx, "secp384r1") > 0);
            CHECK(EVP_PKEY_generate(ctx, &wrong) > 0); len = i2d_PUBKEY(wrong, NULL); CHECK(len > 0);
            write32(packet, hs_suite_id(suite));
            if (!which) {
                write32(packet + 4, (uint32_t)len); CHECK(i2d_PUBKEY(wrong, &cursor) == len);
                memcpy(cursor, pk.data + 99, pk.len - 99); cursor += pk.len - 99;
            } else {
                write32(packet + 4, 91); memcpy(cursor, pk.data + 8, 91); cursor += 91;
                write32(cursor, (uint32_t)len); cursor += 4; CHECK(i2d_PUBKEY(wrong, &cursor) == len);
            }
            CHECK(!hs_decode_public_key(suite, hs_view(packet, (size_t)(cursor - packet)), &bad));
            EVP_PKEY_free(wrong); EVP_PKEY_CTX_free(ctx);
        }
        { unsigned char packet[8192]; HS_PUBLIC_KEY *bad = NULL;
          memcpy(packet, pk.data, 99); packet[99] = 0; memcpy(packet + 100, pk.data + 99, pk.len - 99);
          write32(packet + 4, 92);
          CHECK(!hs_decode_public_key(suite, hs_view(packet, pk.len + 1), &bad));
        }
        hs_buffer_free(&pk); hs_public_key_free(p); hs_secret_key_free(k);
    }
}
int main(void) {
    m = TEXT("message"); c = TEXT("test-context"); a = TEXT("test-app");
    test_suite(&HS_CONCAT); test_suite(&HS_NESTED); test_wrong_algorithms();
    printf("PASS: %zu checks (including every signature/public-key truncation, limits, binding and mode isolation)\n", checks);
    return 0;
}
