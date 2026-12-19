#include "hybrid_support.h"
#include "internal.h"
#include <openssl/x509.h>
#include <sys/stat.h>
#include <errno.h>

static const unsigned char message[] = {0, 1, 255, 128, 67, 74, 83, 0};
static const unsigned char context[] = {255, 0, 1}, app[] = {105, 0, 100};
static void save(const char *dir, const char *name, HS_VIEW v) {
    char path[2048]; int n = snprintf(path, sizeof(path), "%s/%s", dir, name);
    REQUIRE(n > 0 && (size_t)n < sizeof(path));
    FILE *f = fopen(path, "wb"); REQUIRE(f != NULL);
    REQUIRE(fwrite(v.data, 1, v.len, f) == v.len); REQUIRE(fclose(f) == 0);
}
static HS_BUFFER load(const char *dir, const char *name) {
    char path[2048]; HS_BUFFER b = {0};
    int n = snprintf(path, sizeof(path), "%s/%s", dir, name);
    REQUIRE(n > 0 && (size_t)n < sizeof(path));
    FILE *f = fopen(path, "rb"); REQUIRE(f != NULL);
    REQUIRE(fseek(f, 0, SEEK_END) == 0); long size = ftell(f); REQUIRE(size >= 0 && size < 20000000);
    rewind(f); b.len = (size_t)size; b.data = OPENSSL_malloc(b.len ? b.len : 1); REQUIRE(b.data != NULL);
    REQUIRE(fread(b.data, 1, b.len, f) == b.len); REQUIRE(fclose(f) == 0); return b;
}
int main(int argc, char **argv) {
    HS_PUBLIC_KEY *p = NULL; HS_SECRET_KEY *k = NULL;
    HS_BUFFER pk = {0}, sig = {0}, input = {0}, stored = {0};
    HS_VIEW m = hs_view(message, sizeof(message)), c = hs_view(context, sizeof(context)), a = hs_view(app, sizeof(app));
    REQUIRE(argc == 3);
    if (!strcmp(argv[1], "generate")) {
        REQUIRE(mkdir(argv[2], 0700) == 0 || errno == EEXIST);
        REQUIRE(hs_keygen(&HS_FUSED, &p, &k)); REQUIRE(hs_encode_public_key(p, &pk));
        REQUIRE(hs_sign(k, p, m, c, a, &sig));
        REQUIRE(hs_encode_signing_input(p, m, c, a, &input));
        save(argv[2], "pk.bin", hs_buffer_view(&pk)); save(argv[2], "sig.bin", hs_buffer_view(&sig));
        save(argv[2], "input.bin", hs_buffer_view(&input));
        unsigned char *der = NULL; int len = i2d_PUBKEY(p->q, &der); REQUIRE(len > 0);
        save(argv[2], "pq.der", hs_view(der, (size_t)len)); OPENSSL_free(der);
    } else {
        REQUIRE(!strcmp(argv[1], "verify"));
        pk = load(argv[2], "pk.bin"); sig = load(argv[2], "sig.bin"); stored = load(argv[2], "input.bin");
        REQUIRE(hs_decode_public_key(&HS_FUSED, hs_buffer_view(&pk), &p));
        REQUIRE(hs_encode_signing_input(p, m, c, a, &input));
        REQUIRE(input.len == stored.len && !memcmp(input.data, stored.data, input.len));
        REQUIRE(hs_verify(p, m, c, a, hs_buffer_view(&sig)));
    }
    hs_public_key_free(p); hs_secret_key_free(k); hs_buffer_free(&pk);
    hs_buffer_free(&sig); hs_buffer_free(&input); hs_buffer_free(&stored);
    puts("PASS: fused public vector and exact T"); return 0;
}
