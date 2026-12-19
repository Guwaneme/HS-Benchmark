#include "internal.h"
#include <limits.h>
#include <string.h>
#include <openssl/opensslv.h>
#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "OpenSSL >= 3.5 with ML-DSA is required; set OPENSSL_PREFIX (see README.md)"
#endif
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/x509.h>

static _Thread_local const char *last_error = "no error";
static int fail(const char *s) { last_error = s; return 0; }
int hs_internal_fail(const char *s) { return fail(s); }
const char *hs_last_error(void) { return last_error; }
static int suite_ok(const HS_SUITE *s) {
    return s == &HS_CONCAT || s == &HS_NESTED || s == &HS_SCHNORR_CONCAT ||
        s == &HS_SCHNORR_NESTED || s == &HS_FUSED;
}
static size_t traditional_bytes(const HS_SUITE *s) { return s->nested == 2 ? 32u : 64u; }
static int view_ok(HS_VIEW v) { return v.len == 0 || v.data != NULL; }
static int output_ok(HS_BUFFER *b) { return b && !b->data && !b->len; }
uint32_t hs_suite_id(const HS_SUITE *s) { return suite_ok(s) ? s->id : 0; }
const char *hs_suite_name(const HS_SUITE *s) { return suite_ok(s) ? s->name : "invalid"; }
const char *hs_suite_mode(const HS_SUITE *s) { return suite_ok(s) ? s->mode : "invalid"; }
size_t hs_suite_signature_bytes(const HS_SUITE *s) {
    return suite_ok(s) ? 12u + traditional_bytes(s) + HS_MLDSA_BYTES : 0;
}
void hs_buffer_free(HS_BUFFER *b) {
    if (b) { OPENSSL_free(b->data); b->data = NULL; b->len = 0; }
}
void hs_public_key_free(HS_PUBLIC_KEY *p) {
    if (!p) return;
    EVP_PKEY_free(p->t); EVP_PKEY_free(p->q);
    hs_buffer_free(&p->encoded); OPENSSL_free(p);
}
void hs_secret_key_free(HS_SECRET_KEY *p) {
    if (!p) return;
    EVP_PKEY_free(p->t); EVP_PKEY_free(p->q);
    OPENSSL_clear_free(p, sizeof(*p));
}
static int alloc_buffer(HS_BUFFER *b, size_t len) {
    if (!output_ok(b)) return fail("output buffer must be empty");
    b->data = OPENSSL_malloc(len ? len : 1);
    if (!b->data) return fail("allocation failed");
    b->len = len; return 1;
}
static void put32(unsigned char *p, uint32_t n) {
    p[0] = (unsigned char)(n >> 24); p[1] = (unsigned char)(n >> 16);
    p[2] = (unsigned char)(n >> 8); p[3] = (unsigned char)n;
}
static uint32_t get32(const unsigned char *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}
static void copy_bytes(unsigned char **p, HS_VIEW v) {
    if (v.len) memcpy(*p, v.data, v.len);
    *p += v.len;
}
static void put_field(unsigned char **p, HS_VIEW v) {
    put32(*p, (uint32_t)v.len); *p += 4; copy_bytes(p, v);
}
typedef struct { const unsigned char *p; size_t remaining; } READER;
static int field(READER *r, size_t limit, HS_VIEW *v) {
    size_t n;
    if (r->remaining < 4) return 0;
    n = get32(r->p); r->p += 4; r->remaining -= 4;
    if (n > limit || n > r->remaining) return 0;
    *v = hs_view(r->p, n); r->p += n; r->remaining -= n; return 1;
}
static EVP_PKEY *generate(const char *algorithm, const char *group) {
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, algorithm, NULL);
    if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0) goto end;
    if (group && EVP_PKEY_CTX_set_group_name(ctx, group) <= 0) goto end;
    if (EVP_PKEY_generate(ctx, &key) <= 0) { EVP_PKEY_free(key); key = NULL; }
end:
    EVP_PKEY_CTX_free(ctx); return key;
}
static int key_types_ok(EVP_PKEY *t, EVP_PKEY *q) {
    char group[80]; size_t len = 0;
    return t && q && EVP_PKEY_is_a(t, "EC") && EVP_PKEY_is_a(q, "ML-DSA-44") &&
        EVP_PKEY_get_utf8_string_param(t, OSSL_PKEY_PARAM_GROUP_NAME,
                                      group, sizeof(group), &len) > 0 &&
        (!strcmp(group, "prime256v1") || !strcmp(group, "P-256"));
}
static int validate_public(EVP_PKEY *key) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    int ok = ctx && EVP_PKEY_public_check(ctx) > 0;
    EVP_PKEY_CTX_free(ctx); return ok;
}
/* Own t/q only on success. Public objects never retain private EVP_PKEYs. */
static int prepare(const HS_SUITE *s, EVP_PKEY *t, EVP_PKEY *q, HS_PUBLIC_KEY **out) {
    HS_PUBLIC_KEY *p = NULL; unsigned char *cursor; int tn, qn;
    if (!key_types_ok(t, q) || !validate_public(t) || !validate_public(q))
        return fail("expected valid EC P-256 and ML-DSA-44 public keys");
    tn = i2d_PUBKEY(t, NULL); qn = i2d_PUBKEY(q, NULL);
    if (tn <= 0 || tn > 1024 || qn <= 0 || qn > 4096) return fail("invalid SPKI size");
    p = OPENSSL_zalloc(sizeof(*p));
    if (!p || !alloc_buffer(&p->encoded, 12u + (size_t)tn + (size_t)qn)) goto error;
    cursor = p->encoded.data; put32(cursor, s->id); cursor += 4;
    put32(cursor, (uint32_t)tn); cursor += 4;
    if (i2d_PUBKEY(t, &cursor) != tn) goto error;
    put32(cursor, (uint32_t)qn); cursor += 4;
    if (i2d_PUBKEY(q, &cursor) != qn ||
        !EVP_Q_digest(NULL, "SHA256", NULL, p->encoded.data, p->encoded.len,
                      p->fingerprint, NULL)) goto error;
    p->suite = s; p->t = t; p->q = q;
    if (s->schnorr && !hs_ec_prepare(p)) {
        p->t = p->q = NULL; goto error;
    }
    *out = p; return 1;
error:
    hs_public_key_free(p); return fail("public key preparation failed");
}
int hs_decode_public_key(const HS_SUITE *s, HS_VIEW encoded, HS_PUBLIC_KEY **out) {
    READER r; HS_VIEW tv, qv; EVP_PKEY *t = NULL, *q = NULL;
    const unsigned char *cursor; HS_PUBLIC_KEY *p = NULL;
    if (!suite_ok(s) || !out || *out || !view_ok(encoded) ||
        encoded.len < 4 || encoded.len > 8192 || get32(encoded.data) != s->id)
        return fail("invalid public key or suite");
    r.p = encoded.data + 4; r.remaining = encoded.len - 4;
    if (!field(&r, 1024, &tv) || !field(&r, 4096, &qv) || r.remaining)
        return fail("malformed public key fields");
    cursor = tv.data; t = d2i_PUBKEY(NULL, &cursor, (long)tv.len);
    if (!t || cursor != tv.data + tv.len) goto error;
    cursor = qv.data; q = d2i_PUBKEY(NULL, &cursor, (long)qv.len);
    if (!q || cursor != qv.data + qv.len || !prepare(s, t, q, &p)) goto error;
    t = q = NULL;
    if (p->encoded.len != encoded.len ||
        CRYPTO_memcmp(p->encoded.data, encoded.data, encoded.len)) goto error;
    *out = p; return 1;
error:
    EVP_PKEY_free(t); EVP_PKEY_free(q); hs_public_key_free(p);
    return fail("invalid or noncanonical public key (requires P-256 / ML-DSA-44)");
}
int hs_keygen(const HS_SUITE *s, HS_PUBLIC_KEY **pub, HS_SECRET_KEY **sec) {
    HS_SECRET_KEY *k = NULL; HS_PUBLIC_KEY *p = NULL, *prepared = NULL;
    EVP_PKEY *t = NULL, *q = NULL;
    if (!suite_ok(s) || !pub || !sec || *pub || *sec) return fail("invalid keygen output/suite");
    k = OPENSSL_zalloc(sizeof(*k));
    if (!k) goto error;
    k->t = generate("EC", "prime256v1"); k->q = generate("ML-DSA-44", NULL);
    if (!k->t || !k->q) goto error;
    /* Serialize then decode, so exported public handles contain no private keys. */
    if (EVP_PKEY_up_ref(k->t) <= 0) goto error;
    t = k->t;
    if (EVP_PKEY_up_ref(k->q) <= 0) goto error;
    q = k->q;
    if (!prepare(s, t, q, &prepared)) goto error;
    t = q = NULL;
    if (!hs_decode_public_key(s, hs_buffer_view(&prepared->encoded), &p)) goto error;
    k->suite = s; memcpy(k->fingerprint, p->fingerprint, 32);
    hs_public_key_free(prepared); *pub = p; *sec = k; return 1;
error:
    EVP_PKEY_free(t); EVP_PKEY_free(q); hs_public_key_free(prepared);
    hs_public_key_free(p); hs_secret_key_free(k);
    return fail("key generation failed (OpenSSL >= 3.5 ML-DSA provider required)");
}
int hs_encode_public_key(const HS_PUBLIC_KEY *p, HS_BUFFER *out) {
    unsigned char *cursor;
    if (!p || !alloc_buffer(out, p->encoded.len)) return fail("invalid public key/output");
    cursor = out->data; copy_bytes(&cursor, hs_buffer_view(&p->encoded)); return 1;
}
int hs_encode_signing_input(const HS_PUBLIC_KEY *p, HS_VIEW m, HS_VIEW c,
                           HS_VIEW a, HS_BUFFER *out) {
    unsigned char *cursor;
    if (!p || !view_ok(m) || !view_ok(c) || !view_ok(a) ||
        m.len > HS_MAX_MESSAGE_BYTES || c.len > HS_MAX_CONTEXT_BYTES ||
        a.len > HS_MAX_APP_ID_BYTES) return fail("invalid input or suite limit exceeded");
    if (!alloc_buffer(out, 30 + a.len + c.len + p->encoded.len + m.len)) return 0;
    cursor = out->data; copy_bytes(&cursor, hs_view(p->suite->domain, 12));
    *cursor++ = 1; put32(cursor, p->suite->id); cursor += 4; *cursor++ = 1;
    put_field(&cursor, a); put_field(&cursor, c);
    put_field(&cursor, hs_buffer_view(&p->encoded)); copy_bytes(&cursor, m); return 1;
}
int hs_encode_pq_input(const HS_SUITE *s, HS_VIEW input, HS_VIEW t, HS_BUFFER *out) {
    unsigned char *cursor;
    if (!suite_ok(s) || s->nested == 2 || !view_ok(input) || !view_ok(t) || t.len != HS_ECDSA_BYTES ||
        input.len > UINT32_MAX || input.len > SIZE_MAX - 72)
        return fail("invalid PQ input or inner signature");
    if (!alloc_buffer(out, input.len + (s->nested ? 72 : 0))) return 0;
    cursor = out->data;
    if (s->nested) { put_field(&cursor, input); put_field(&cursor, t); }
    else copy_bytes(&cursor, input);
    return 1;
}
int hs_encode_signature(const HS_SUITE *s, HS_VIEW t, HS_VIEW q, HS_BUFFER *out) {
    unsigned char *cursor;
    if (!suite_ok(s) || !view_ok(t) || !view_ok(q) || t.len != traditional_bytes(s) ||
        q.len != HS_MLDSA_BYTES) return fail("invalid component signature lengths");
    if (!alloc_buffer(out, hs_suite_signature_bytes(s))) return 0;
    cursor = out->data; put32(cursor, s->id); cursor += 4;
    put_field(&cursor, t); put_field(&cursor, q); return 1;
}
int hs_decode_signature(const HS_SUITE *s, HS_VIEW sig, HS_SIGNATURE_PARTS *parts) {
    READER r; HS_SIGNATURE_PARTS parsed;
    if (!suite_ok(s) || !parts || !view_ok(sig) || sig.len != hs_suite_signature_bytes(s) ||
        get32(sig.data) != s->id) return fail("invalid hybrid signature length/suite");
    r.p = sig.data + 4; r.remaining = sig.len - 4;
    if (!field(&r, traditional_bytes(s), &parsed.traditional) ||
        !field(&r, HS_MLDSA_BYTES, &parsed.post_quantum) || r.remaining ||
        parsed.traditional.len != traditional_bytes(s) || parsed.post_quantum.len != HS_MLDSA_BYTES)
        return fail("malformed signature fields");
    *parts = parsed; return 1;
}
int hs_ecdsa_sign(const HS_SECRET_KEY *k, HS_VIEW input, HS_BUFFER *out) {
    EVP_MD_CTX *ctx = NULL; ECDSA_SIG *sig = NULL;
    unsigned char der[80]; const unsigned char *cursor = der;
    size_t len = sizeof(der); const BIGNUM *r, *s; int ok = 0;
    if (!k || k->suite->schnorr || !view_ok(input) || !output_ok(out)) return fail("invalid ECDSA sign input");
    ctx = EVP_MD_CTX_new();
    if (!ctx || EVP_DigestSignInit_ex(ctx, NULL, "SHA256", NULL, NULL, k->t, NULL) <= 0 ||
        EVP_DigestSign(ctx, der, &len, input.data, input.len) <= 0) goto end;
    sig = d2i_ECDSA_SIG(NULL, &cursor, (long)len);
    if (!sig || cursor != der + len || !alloc_buffer(out, HS_ECDSA_BYTES)) goto end;
    ECDSA_SIG_get0(sig, &r, &s);
    ok = BN_bn2binpad(r, out->data, 32) == 32 && BN_bn2binpad(s, out->data + 32, 32) == 32;
end:
    ECDSA_SIG_free(sig); EVP_MD_CTX_free(ctx);
    if (!ok) { hs_buffer_free(out); return fail("ECDSA sign failed"); }
    return 1;
}
int hs_ecdsa_verify(const HS_PUBLIC_KEY *p, HS_VIEW input, HS_VIEW signature) {
    EVP_MD_CTX *ctx = NULL; ECDSA_SIG *sig = NULL;
    BIGNUM *r = NULL, *s = NULL; unsigned char der[80], *cursor = der;
    int len, ok = 0;
    if (!p || p->suite->schnorr || !view_ok(input) || !view_ok(signature) || signature.len != HS_ECDSA_BYTES)
        return fail("invalid ECDSA verify input");
    r = BN_bin2bn(signature.data, 32, NULL); s = BN_bin2bn(signature.data + 32, 32, NULL);
    sig = ECDSA_SIG_new(); ctx = EVP_MD_CTX_new();
    if (!r || !s || !sig || !ctx || !ECDSA_SIG_set0(sig, r, s)) goto end;
    r = s = NULL; len = i2d_ECDSA_SIG(sig, &cursor);
    if (len <= 0 || EVP_DigestVerifyInit_ex(ctx, NULL, "SHA256", NULL, NULL, p->t, NULL) <= 0) goto end;
    ok = EVP_DigestVerify(ctx, der, (size_t)len, input.data, input.len) == 1;
end:
    BN_free(r); BN_free(s); ECDSA_SIG_free(sig); EVP_MD_CTX_free(ctx);
    return ok ? 1 : fail("ECDSA verify failed");
}
static int pq_operation(const HS_SUITE *s, EVP_PKEY *key, HS_VIEW input,
                        HS_BUFFER *out, HS_VIEW sig, int signing) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new(); int ok = 0;
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                                (void *)s->name, strlen(s->name));
    params[1] = OSSL_PARAM_construct_end();
    if (!ctx) goto end;
    if (signing) {
        if (EVP_DigestSignInit_ex(ctx, NULL, NULL, NULL, NULL, key, params) <= 0 ||
            !alloc_buffer(out, HS_MLDSA_BYTES)) goto end;
        ok = EVP_DigestSign(ctx, out->data, &out->len, input.data, input.len) > 0 &&
             out->len == HS_MLDSA_BYTES;
    } else if (EVP_DigestVerifyInit_ex(ctx, NULL, NULL, NULL, NULL, key, params) > 0) {
        ok = EVP_DigestVerify(ctx, sig.data, sig.len, input.data, input.len) == 1;
    }
end:
    EVP_MD_CTX_free(ctx);
    if (!ok) { if (signing) hs_buffer_free(out); return fail("ML-DSA operation failed"); }
    return 1;
}
int hs_mldsa_sign(const HS_SECRET_KEY *k, HS_VIEW input, HS_BUFFER *out) {
    if (!k || k->suite->nested == 2 || !view_ok(input) || !output_ok(out)) return fail("invalid ML-DSA sign input");
    return pq_operation(k->suite, k->q, input, out, hs_view(NULL, 0), 1);
}
int hs_mldsa_verify(const HS_PUBLIC_KEY *p, HS_VIEW input, HS_VIEW sig) {
    if (!p || p->suite->nested == 2 || !view_ok(input) || !view_ok(sig) || sig.len != HS_MLDSA_BYTES)
        return fail("invalid ML-DSA verify input");
    return pq_operation(p->suite, p->q, input, NULL, sig, 0);
}
int hs_sign(const HS_SECRET_KEY *k, const HS_PUBLIC_KEY *p, HS_VIEW m, HS_VIEW c,
            HS_VIEW a, HS_BUFFER *out) {
    HS_BUFFER input = {0}, t = {0}, q = {0}, pq = {0}; int ok = 0;
    if (!k || !p || !output_ok(out) || k->suite != p->suite ||
        CRYPTO_memcmp(k->fingerprint, p->fingerprint, 32))
        return fail("unregistered or mismatched public/private key association");
    if (!hs_encode_signing_input(p, m, c, a, &input)) goto end;
    if (p->suite->nested == 2) {
        if (!hs_fused_sign_input(k, p, hs_buffer_view(&input), &t, &q)) goto end;
        ok = hs_encode_signature(p->suite, hs_buffer_view(&t), hs_buffer_view(&q), out);
        goto end;
    }
    if (!(p->suite->schnorr ? hs_schnorr_sign(k, hs_buffer_view(&input), &t) :
                            hs_ecdsa_sign(k, hs_buffer_view(&input), &t))) goto end;
    /* concat signs T directly; nested binds the exact received/generated sigT. */
    if (p->suite->nested == 1 && !hs_encode_pq_input(p->suite, hs_buffer_view(&input),
                                              hs_buffer_view(&t), &pq)) goto end;
    if (!hs_mldsa_sign(k, hs_buffer_view(p->suite->nested ? &pq : &input), &q)) goto end;
    ok = hs_encode_signature(p->suite, hs_buffer_view(&t), hs_buffer_view(&q), out);
end:
    hs_buffer_free(&input); hs_buffer_free(&t); hs_buffer_free(&q); hs_buffer_free(&pq);
    return ok;
}
int hs_verify(const HS_PUBLIC_KEY *p, HS_VIEW m, HS_VIEW c, HS_VIEW a, HS_VIEW signature) {
    HS_BUFFER input = {0}, pq = {0}; HS_SIGNATURE_PARTS parts; int ok = 0, t, q;
    if (!p || !hs_decode_signature(p->suite, signature, &parts) ||
        !hs_encode_signing_input(p, m, c, a, &input)) goto end;
    if (p->suite->nested == 2) {
        ok = hs_fused_verify_input(p, hs_buffer_view(&input), parts); goto end;
    }
    if (p->suite->nested == 1 && !hs_encode_pq_input(p->suite, hs_buffer_view(&input),
                                              parts.traditional, &pq)) goto end;
    t = p->suite->schnorr ? hs_schnorr_verify(p, hs_buffer_view(&input), parts.traditional) :
                          hs_ecdsa_verify(p, hs_buffer_view(&input), parts.traditional);
    q = hs_mldsa_verify(p, hs_buffer_view(p->suite->nested ? &pq : &input), parts.post_quantum);
    ok = t && q; /* Always execute both native checks for well-formed input. */
end:
    hs_buffer_free(&input); hs_buffer_free(&pq); return ok;
}
