#include "ec_internal.h"
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/params.h>

/* Silithium-DGR: ePrint 2025/2059, 2026-04-28 revision, Section 5 / Figure 10.
 * Concrete local profile: compressed SEC1 P-256 points, big-endian scalars,
 * raw ML-DSA-44 public key, T as the paper's message. See 融合模式说明.md.
 */
const HS_SUITE HS_FUSED = {
    0x00020003u, "HSF1-SILITHIUM-DGR-P256-MLDSA44-EXTMU",
    "fused", "HybridFusion", 2, 1
};

int hs_mldsa_mu(EVP_PKEY *key, HS_VIEW mu, HS_BUFFER *out, HS_VIEW sig, int signing) {
    EVP_MD_CTX *ctx = NULL; int use_mu = 1, ok = 0;
    OSSL_PARAM params[2] = {
        OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_MU, &use_mu),
        OSSL_PARAM_construct_end()
    };
    if (!key || !mu.data || mu.len != 64 ||
        (signing && (!out || out->data || out->len)) ||
        (!signing && (!sig.data || sig.len != HS_MLDSA_BYTES))) goto end;
    ctx = EVP_MD_CTX_new();
    if (!ctx) goto end;
    if (signing) {
        if (EVP_DigestSignInit_ex(ctx, NULL, NULL, NULL, NULL, key, params) <= 0) goto end;
        out->data = OPENSSL_malloc(HS_MLDSA_BYTES);
        if (!out->data) goto end;
        out->len = HS_MLDSA_BYTES;
        ok = EVP_DigestSign(ctx, out->data, &out->len, mu.data, mu.len) > 0 && out->len == HS_MLDSA_BYTES;
    } else if (EVP_DigestVerifyInit_ex(ctx, NULL, NULL, NULL, NULL, key, params) > 0) {
        ok = EVP_DigestVerify(ctx, sig.data, sig.len, mu.data, mu.len) == 1;
    }
end:
    EVP_MD_CTX_free(ctx);
    if (!ok) {
        if (signing && out) hs_buffer_free(out);
        return hs_internal_fail("ML-DSA external-mu operation failed");
    }
    return 1;
}
static int make_mu(const HS_PUBLIC_KEY *p, const unsigned char r[33], HS_VIEW input,
                    unsigned char mu[64]) {
    HS_VIEW parts[3] = { hs_view(p->fused_tr, 64), hs_view(r, 33), input };
    return hs_shake(parts, 3, mu, 64);
}
int hs_fused_sign_input(const HS_SECRET_KEY *k, const HS_PUBLIC_KEY *p, HS_VIEW input,
                        HS_BUFFER *t, HS_BUFFER *q) {
    HS_EC ec; unsigned char r[33], mu[64], x[32]; int ok = 0;
    if (!hs_ec_init(&ec, k->t, 1)) return 0;
    if (!hs_ec_nonce(&ec, r) || !make_mu(p, r, input, mu) ||
        !hs_mldsa_mu(k->q, hs_view(mu, 64), q, hs_view(NULL, 0), 1) ||
        !hs_ec_response(&ec, q->data, x)) goto end;
    t->data = OPENSSL_memdup(x, sizeof(x));
    if (!t->data) goto end;
    t->len = sizeof(x); ok = 1;
end:
    hs_ec_clear(&ec);
    if (!ok) { hs_buffer_free(t); hs_buffer_free(q); return hs_internal_fail("fused sign failed"); }
    return 1;
}
int hs_fused_verify_input(const HS_PUBLIC_KEY *p, HS_VIEW input, HS_SIGNATURE_PARTS parts) {
    HS_EC ec; unsigned char r[33], mu[64]; int ok = 0;
    if (!hs_ec_init(&ec, p->t, 0)) return 0;
    if (!hs_ec_recover(&ec, parts.post_quantum.data, parts.traditional, r) || !make_mu(p, r, input, mu)) goto end;
    ok = hs_mldsa_mu(p->q, hs_view(mu, 64), NULL, parts.post_quantum, 0);
end:
    hs_ec_clear(&ec); return ok ? 1 : hs_internal_fail("fused verify failed");
}
