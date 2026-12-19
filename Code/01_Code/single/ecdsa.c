#include "internal.h"
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ecdsa.h>

/* Same SHA-256 / P-256 / P1363 conversion as the hybrid component. */
int sa_impl_ecdsa_sign(EVP_PKEY *key, SA_VIEW input, SA_BUFFER *out) {
    EVP_MD_CTX *ctx = NULL; ECDSA_SIG *sig = NULL;
    unsigned char der[80]; const unsigned char *cursor = der;
    size_t len = sizeof(der); const BIGNUM *r, *s; int ok = 0;
    ctx = EVP_MD_CTX_new();
    if (!ctx || EVP_DigestSignInit_ex(ctx, NULL, "SHA256", NULL, NULL, key, NULL) <= 0 ||
        EVP_DigestSign(ctx, der, &len, input.data, input.len) <= 0) goto end;
    sig = d2i_ECDSA_SIG(NULL, &cursor, (long)len);
    if (!sig || cursor != der + len || !(out->data = OPENSSL_malloc(64))) goto end;
    out->len = 64; ECDSA_SIG_get0(sig, &r, &s);
    ok = BN_bn2binpad(r, out->data, 32) == 32 && BN_bn2binpad(s, out->data + 32, 32) == 32;
end:
    ECDSA_SIG_free(sig); EVP_MD_CTX_free(ctx);
    if (!ok) { sa_buffer_free(out); return sa_fail("ECDSA sign failed"); }
    return 1;
}
int sa_impl_ecdsa_verify(EVP_PKEY *key, SA_VIEW input, SA_VIEW signature) {
    EVP_MD_CTX *ctx = NULL; ECDSA_SIG *sig = NULL;
    BIGNUM *r = NULL, *s = NULL; unsigned char der[80], *cursor = der; int len, ok = 0;
    r = BN_bin2bn(signature.data, 32, NULL); s = BN_bin2bn(signature.data + 32, 32, NULL);
    sig = ECDSA_SIG_new(); ctx = EVP_MD_CTX_new();
    if (!r || !s || !sig || !ctx || !ECDSA_SIG_set0(sig, r, s)) goto end;
    r = s = NULL; len = i2d_ECDSA_SIG(sig, &cursor);
    if (len <= 0 || EVP_DigestVerifyInit_ex(ctx, NULL, "SHA256", NULL, NULL, key, NULL) <= 0) goto end;
    ok = EVP_DigestVerify(ctx, der, (size_t)len, input.data, input.len) == 1;
end:
    BN_free(r); BN_free(s); ECDSA_SIG_free(sig); EVP_MD_CTX_free(ctx);
    return ok ? 1 : sa_fail("ECDSA verify failed");
}
