#include "internal.h"
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/x509.h>
#include <openssl/opensslv.h>
#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "OpenSSL >= 3.5 with ML-DSA required"
#endif
static _Thread_local const char *last_error = "no error";
int sa_fail(const char *s) { last_error = s; return 0; }
const char *sa_last_error(void) { return last_error; }
static int algorithm_ok(SA_ALGORITHM a) { return a >= SA_ECDSA && a <= SA_ML_DSA_44; }
static int view_ok(SA_VIEW v) { return !v.len || v.data; }
static int output_ok(SA_BUFFER *b) { return b && !b->data && !b->len; }
const char *sa_algorithm_name(SA_ALGORITHM a) {
    return a == SA_ECDSA ? "ECDSA-P256-SHA256-P1363" :
        a == SA_EC_SCHNORR ? "EC-Schnorr-P256-SHAKE256" : a == SA_ML_DSA_44 ? "ML-DSA-44" : "invalid";
}
size_t sa_signature_bytes(SA_ALGORITHM a) { return algorithm_ok(a) ? (a == SA_ML_DSA_44 ? 2420u : 64u) : 0; }
void sa_buffer_free(SA_BUFFER *b) { if (b) { OPENSSL_free(b->data); b->data = NULL; b->len = 0; } }
void sa_public_key_free(SA_PUBLIC_KEY *p) {
    if (p) { EVP_PKEY_free(p->key); sa_buffer_free(&p->encoded); OPENSSL_free(p); }
}
void sa_secret_key_free(SA_SECRET_KEY *k) {
    if (k) { EVP_PKEY_free(k->key); OPENSSL_clear_free(k, sizeof(*k)); }
}
static int key_ok(SA_ALGORITHM a, EVP_PKEY *key) {
    char group[80]; size_t n; EVP_PKEY_CTX *ctx;
    if (!key) return 0;
    if (a == SA_ML_DSA_44) { if (!EVP_PKEY_is_a(key, "ML-DSA-44")) return 0; }
    else if (!EVP_PKEY_is_a(key, "EC") ||
             !EVP_PKEY_get_utf8_string_param(key, OSSL_PKEY_PARAM_GROUP_NAME, group, sizeof(group), &n) ||
             (strcmp(group, "prime256v1") && strcmp(group, "P-256"))) return 0;
    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    int ok = ctx && EVP_PKEY_public_check(ctx) > 0;
    EVP_PKEY_CTX_free(ctx); return ok;
}
/* Takes ownership of native only after every validation step succeeds. */
static int prepare(SA_ALGORITHM a, EVP_PKEY *native, SA_PUBLIC_KEY **out) {
    SA_PUBLIC_KEY *p = NULL; EVP_MD_CTX *hash = NULL; unsigned char *cursor;
    unsigned char tag = (unsigned char)a; unsigned int digest_len = 0;
    int size = i2d_PUBKEY(native, NULL);
    if (!key_ok(a, native) || size <= 0 || size > 4096) return sa_fail("wrong algorithm, curve or SPKI");
    p = OPENSSL_zalloc(sizeof(*p)); hash = EVP_MD_CTX_new();
    if (!p || !hash) goto error;
    p->encoded.data = OPENSSL_malloc((size_t)size);
    if (!p->encoded.data) goto error;
    p->encoded.len = (size_t)size; cursor = p->encoded.data;
    if (i2d_PUBKEY(native, &cursor) != size ||
        EVP_DigestInit_ex(hash, EVP_sha256(), NULL) <= 0 ||
        EVP_DigestUpdate(hash, &tag, 1) <= 0 ||
        EVP_DigestUpdate(hash, p->encoded.data, p->encoded.len) <= 0 ||
        EVP_DigestFinal_ex(hash, p->fingerprint, &digest_len) <= 0 || digest_len != 32) goto error;
    if (a == SA_EC_SCHNORR && !sa_ec_encode(native, p->ec_point)) goto error;
    p->algorithm = a; p->key = native; *out = p;
    EVP_MD_CTX_free(hash); return 1;
error:
    EVP_MD_CTX_free(hash); sa_public_key_free(p); return sa_fail("public key preparation failed");
}
int sa_decode_public_key(SA_ALGORITHM a, SA_VIEW der, SA_PUBLIC_KEY **out) {
    EVP_PKEY *key = NULL; SA_PUBLIC_KEY *p = NULL; const unsigned char *cursor = der.data;
    if (!algorithm_ok(a) || !out || *out || !view_ok(der) || !der.len || der.len > 4096)
        return sa_fail("invalid public key input");
    key = d2i_PUBKEY(NULL, &cursor, (long)der.len);
    if (!key || cursor != der.data + der.len || !prepare(a, key, &p)) goto error;
    key = NULL;
    if (p->encoded.len != der.len || CRYPTO_memcmp(p->encoded.data, der.data, der.len)) goto error;
    *out = p; return 1;
error:
    EVP_PKEY_free(key); sa_public_key_free(p); return sa_fail("invalid or noncanonical SPKI");
}
int sa_encode_public_key(const SA_PUBLIC_KEY *p, SA_BUFFER *out) {
    if (!p || !output_ok(out)) return sa_fail("invalid public key output");
    out->data = OPENSSL_memdup(p->encoded.data, p->encoded.len);
    if (!out->data) return sa_fail("allocation failed");
    out->len = p->encoded.len; return 1;
}
int sa_keygen(SA_ALGORITHM a, SA_PUBLIC_KEY **pub, SA_SECRET_KEY **sec) {
    EVP_PKEY_CTX *ctx = NULL; SA_SECRET_KEY *k = NULL; SA_PUBLIC_KEY *p = NULL;
    unsigned char *der = NULL; int len; int ok = 0;
    if (!algorithm_ok(a) || !pub || !sec || *pub || *sec) return sa_fail("invalid KeyGen input");
    k = OPENSSL_zalloc(sizeof(*k));
    ctx = EVP_PKEY_CTX_new_from_name(NULL, a == SA_ML_DSA_44 ? "ML-DSA-44" : "EC", NULL);
    if (!k || !ctx || EVP_PKEY_keygen_init(ctx) <= 0 ||
        (a != SA_ML_DSA_44 && EVP_PKEY_CTX_set_group_name(ctx, "prime256v1") <= 0) ||
        EVP_PKEY_generate(ctx, &k->key) <= 0) goto end;
    len = i2d_PUBKEY(k->key, &der);
    if (len <= 0 || !sa_decode_public_key(a, sa_view(der, (size_t)len), &p)) goto end;
    k->algorithm = a; memcpy(k->fingerprint, p->fingerprint, 32);
    *pub = p; *sec = k; p = NULL; k = NULL; ok = 1;
end:
    OPENSSL_free(der); EVP_PKEY_CTX_free(ctx); sa_public_key_free(p); sa_secret_key_free(k);
    return ok ? 1 : sa_fail("single-algorithm KeyGen failed");
}
static int matching(const SA_SECRET_KEY *k, const SA_PUBLIC_KEY *p) {
    return k && p && k->algorithm == p->algorithm && !CRYPTO_memcmp(k->fingerprint, p->fingerprint, 32);
}
static int inputs(const SA_PUBLIC_KEY *p, SA_VIEW input, SA_VIEW context) {
    return p && view_ok(input) && input.len <= SA_MAX_INPUT_BYTES && view_ok(context) &&
        context.len <= SA_MAX_CONTEXT_BYTES && (p->algorithm == SA_ML_DSA_44 || !context.len);
}
int sa_sign(const SA_SECRET_KEY *k, const SA_PUBLIC_KEY *p, SA_VIEW input, SA_VIEW context, SA_BUFFER *out) {
    if (!matching(k, p) || !inputs(p, input, context) || !output_ok(out)) return sa_fail("invalid Sign input or key association");
    switch (p->algorithm) {
    case SA_ECDSA: return sa_impl_ecdsa_sign(k->key, input, out);
    case SA_EC_SCHNORR: return sa_impl_schnorr_sign(k->key, input, out);
    case SA_ML_DSA_44: return sa_impl_mldsa(k->key, input, context, 0, out, sa_view(NULL, 0), 1);
    default: return sa_fail("unknown algorithm");
    }
}
int sa_verify(const SA_PUBLIC_KEY *p, SA_VIEW input, SA_VIEW context, SA_VIEW signature) {
    if (!inputs(p, input, context) || !view_ok(signature) || signature.len != sa_signature_bytes(p->algorithm))
        return sa_fail("invalid Verify input");
    switch (p->algorithm) {
    case SA_ECDSA: return sa_impl_ecdsa_verify(p->key, input, signature);
    case SA_EC_SCHNORR: return sa_impl_schnorr_verify(p->key, p->ec_point, input, signature);
    case SA_ML_DSA_44: return sa_impl_mldsa(p->key, input, context, 0, NULL, signature, 0);
    default: return sa_fail("unknown algorithm");
    }
}
int sa_mldsa_sign_mu(const SA_SECRET_KEY *k, const SA_PUBLIC_KEY *p, SA_VIEW mu, SA_BUFFER *out) {
    if (!matching(k, p) || p->algorithm != SA_ML_DSA_44 || !mu.data || mu.len != 64 || !output_ok(out))
        return sa_fail("external mu requires ML-DSA-44, 64 bytes and matching keys");
    return sa_impl_mldsa(k->key, mu, sa_view(NULL, 0), 1, out, sa_view(NULL, 0), 1);
}
int sa_mldsa_verify_mu(const SA_PUBLIC_KEY *p, SA_VIEW mu, SA_VIEW sig) {
    if (!p || p->algorithm != SA_ML_DSA_44 || !mu.data || mu.len != 64 || !sig.data || sig.len != 2420)
        return sa_fail("invalid external-mu Verify input");
    return sa_impl_mldsa(p->key, mu, sa_view(NULL, 0), 1, NULL, sig, 0);
}
