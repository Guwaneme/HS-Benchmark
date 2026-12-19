/* Public-only fixtures: no private keys are read, written or retained on disk. */
#include "hybrid_support.h"
static void path(char out[4096], const char *dir, const HS_SUITE *s, const char *field) {
    int n = snprintf(out, 4096, "%s/%s.%s.bin", dir, hs_suite_mode(s), field);
    REQUIRE(n > 0 && n < 4096);
}
static void save(const char *dir, const HS_SUITE *s, const char *field, HS_VIEW v) {
    char name[4096]; FILE *f; path(name, dir, s, field); f = fopen(name, "wb"); REQUIRE(f != NULL);
    REQUIRE(fwrite(v.data, 1, v.len, f) == v.len); REQUIRE(fclose(f) == 0);
}
static HS_BUFFER load(const char *dir, const HS_SUITE *s, const char *field) {
    char name[4096]; FILE *f; HS_BUFFER b = {0}; long len;
    path(name, dir, s, field); f = fopen(name, "rb"); REQUIRE(f != NULL);
    REQUIRE(fseek(f, 0, SEEK_END) == 0); len = ftell(f); REQUIRE(len >= 0 && len <= 32 * 1024 * 1024);
    rewind(f); b.len = (size_t)len; b.data = OPENSSL_malloc(b.len ? b.len : 1); REQUIRE(b.data != NULL);
    REQUIRE(fread(b.data, 1, b.len, f) == b.len); REQUIRE(fclose(f) == 0); return b;
}
int main(int argc, char **argv) {
    const HS_SUITE *suites[] = { &HS_CONCAT, &HS_NESTED };
    const unsigned char message[] = {0, 1, 0xff, 0x80, 'C', 'J', 'S', 0};
    const unsigned char context[] = {0xff, 0, 1}, app[] = {'i', 0, 'd'};
    HS_VIEW m = hs_view(message, sizeof(message)), c = hs_view(context, sizeof(context)), a = hs_view(app, sizeof(app));
    int generate;
    if (argc != 3 || (strcmp(argv[1], "generate") && strcmp(argv[1], "verify"))) {
        fprintf(stderr, "Usage: %s generate|verify existing-directory\n", argv[0]); return 2;
    }
    generate = !strcmp(argv[1], "generate");
    for (size_t i = 0; i < 2; ++i) {
        HS_PUBLIC_KEY *p = NULL; HS_SECRET_KEY *k = NULL;
        HS_BUFFER pk = {0}, sig = {0}, input = {0}, pq = {0}; HS_SIGNATURE_PARTS parts;
        if (generate) {
            REQUIRE(hs_keygen(suites[i], &p, &k)); REQUIRE(hs_encode_public_key(p, &pk));
            REQUIRE(hs_sign(k, p, m, c, a, &sig));
        } else {
            pk = load(argv[2], suites[i], "pk"); sig = load(argv[2], suites[i], "sig");
            REQUIRE(hs_decode_public_key(suites[i], hs_buffer_view(&pk), &p));
        }
        REQUIRE(hs_verify(p, m, c, a, hs_buffer_view(&sig)));
        REQUIRE(hs_encode_signing_input(p, m, c, a, &input));
        REQUIRE(hs_decode_signature(suites[i], hs_buffer_view(&sig), &parts));
        REQUIRE(hs_encode_pq_input(suites[i], hs_buffer_view(&input), parts.traditional, &pq));
        if (generate) {
            save(argv[2], suites[i], "pk", hs_buffer_view(&pk)); save(argv[2], suites[i], "sig", hs_buffer_view(&sig));
            save(argv[2], suites[i], "input", hs_buffer_view(&input)); save(argv[2], suites[i], "pq", hs_buffer_view(&pq));
        } else {
            HS_BUFFER expected_input = load(argv[2], suites[i], "input"), expected_pq = load(argv[2], suites[i], "pq");
            REQUIRE(expected_input.len == input.len && !memcmp(expected_input.data, input.data, input.len));
            REQUIRE(expected_pq.len == pq.len && !memcmp(expected_pq.data, pq.data, pq.len));
            hs_buffer_free(&expected_input); hs_buffer_free(&expected_pq);
        }
        printf("PASS: %s %s, canonical public key, signature, T and PQ input\n", argv[1], hs_suite_mode(suites[i]));
        hs_buffer_free(&pk); hs_buffer_free(&sig); hs_buffer_free(&input); hs_buffer_free(&pq);
        hs_public_key_free(p); hs_secret_key_free(k);
    }
    return 0;
}
