#ifndef HS_SUPPORT_H
#define HS_SUPPORT_H
#include "hybrid.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/err.h>

#define REQUIRE(expr) do { if (!(expr)) { \
    fprintf(stderr, "%s:%d: %s: %s\n", __FILE__, __LINE__, #expr, hs_last_error()); \
    ERR_print_errors_fp(stderr); exit(EXIT_FAILURE); } } while (0)
#define TEXT(s) hs_view((s), sizeof(s) - 1)

static inline int reflect_ecdsa(HS_VIEW sig, unsigned char out[HS_ECDSA_BYTES]) {
    BIGNUM *n = NULL, *s = NULL; int ok = 0;
    if (sig.len != HS_ECDSA_BYTES || !sig.data) return 0;
    s = BN_bin2bn(sig.data + 32, 32, NULL);
    if (!s || !BN_hex2bn(&n, "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551")) goto end;
    memcpy(out, sig.data, 32);
    ok = BN_sub(s, n, s) && BN_bn2binpad(s, out + 32, 32) == 32;
end:
    BN_free(n); BN_free(s); return ok;
}
static inline void write32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8); p[3] = (unsigned char)v;
}
#endif
