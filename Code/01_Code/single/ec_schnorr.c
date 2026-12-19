/* Independent copy of the existing component formulas; no hybrid build dependency. */
#include "ec_internal.h"
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/obj_mac.h>

int sa_shake(const SA_VIEW *parts, size_t count, unsigned char *out, size_t len) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new(); int ok = 0;
    if (!ctx || EVP_DigestInit_ex(ctx, EVP_shake256(), NULL) <= 0) goto end;
    for (size_t i = 0; i < count; ++i) {
        if (parts[i].len && (!parts[i].data || EVP_DigestUpdate(ctx, parts[i].data, parts[i].len) <= 0)) goto end;
    }
    ok = EVP_DigestFinalXOF(ctx, out, len) > 0;
end:
    EVP_MD_CTX_free(ctx); return ok;
}
void sa_ec_clear(SA_EC *ec) {
    EC_GROUP_free(ec->group); EC_POINT_free(ec->pub); BN_CTX_free(ec->ctx);
    BN_free(ec->order); BN_clear_free(ec->secret); BN_clear_free(ec->nonce);
    memset(ec, 0, sizeof(*ec));
}
int sa_ec_init(SA_EC *ec, EVP_PKEY *key, int signing) {
    unsigned char point[65]; size_t len = 0;
    memset(ec, 0, sizeof(*ec));
    ec->group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    ec->ctx = BN_CTX_secure_new(); ec->order = BN_new();
    if (!ec->group || !ec->ctx || !ec->order || !(ec->pub = EC_POINT_new(ec->group)) ||
        !EC_GROUP_get_order(ec->group, ec->order, ec->ctx) ||
        !EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, point, sizeof(point), &len) ||
        !EC_POINT_oct2point(ec->group, ec->pub, point, len, ec->ctx) ||
        EC_POINT_is_at_infinity(ec->group, ec->pub) ||
        EC_POINT_is_on_curve(ec->group, ec->pub, ec->ctx) != 1) goto error;
    if (signing) {
        ec->nonce = BN_secure_new();
        if (!ec->nonce || !EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_PRIV_KEY, &ec->secret) ||
            BN_is_zero(ec->secret) || BN_is_negative(ec->secret) || BN_cmp(ec->secret, ec->order) >= 0) goto error;
        BN_set_flags(ec->secret, BN_FLG_CONSTTIME); BN_set_flags(ec->nonce, BN_FLG_CONSTTIME);
    }
    return 1;
error:
    sa_ec_clear(ec); return sa_fail("P-256 state initialization failed");
}
int sa_ec_nonce(SA_EC *ec, unsigned char out[33]) {
    EC_POINT *r = EC_POINT_new(ec->group); int ok = 0;
    if (!r || !ec->nonce) goto end;
    do { if (!BN_priv_rand_range_ex(ec->nonce, ec->order, 0, ec->ctx)) goto end; }
    while (BN_is_zero(ec->nonce));
    ok = EC_POINT_mul(ec->group, r, ec->nonce, NULL, NULL, ec->ctx) &&
        EC_POINT_point2oct(ec->group, r, POINT_CONVERSION_COMPRESSED, out, 33, ec->ctx) == 33;
end:
    EC_POINT_clear_free(r); return ok;
}
int sa_ec_response(SA_EC *ec, const unsigned char challenge[32], unsigned char out[32]) {
    BIGNUM *c = BN_bin2bn(challenge, 32, NULL), *x = BN_secure_new(); int ok = 0;
    if (!c || !x || !ec->secret || !ec->nonce) goto end;
    BN_set_flags(x, BN_FLG_CONSTTIME);
    ok = BN_mod_mul(x, ec->secret, c, ec->order, ec->ctx) &&
        BN_mod_add(x, x, ec->nonce, ec->order, ec->ctx) && BN_bn2binpad(x, out, 32) == 32;
end:
    BN_free(c); BN_clear_free(x); return ok;
}
int sa_ec_recover(SA_EC *ec, const unsigned char challenge[32], SA_VIEW response,
                  unsigned char out[33]) {
    BIGNUM *c = NULL, *x = NULL; EC_POINT *r = NULL; int ok = 0;
    if (!response.data || response.len != 32) return 0;
    c = BN_bin2bn(challenge, 32, NULL); x = BN_bin2bn(response.data, 32, NULL);
    r = EC_POINT_new(ec->group);
    if (!c || !x || !r || BN_cmp(x, ec->order) >= 0 ||
        !BN_nnmod(c, c, ec->order, ec->ctx) || !BN_mod_sub(c, ec->order, c, ec->order, ec->ctx)) goto end;
    ok = EC_POINT_mul(ec->group, r, x, ec->pub, c, ec->ctx) &&
        !EC_POINT_is_at_infinity(ec->group, r) &&
        EC_POINT_point2oct(ec->group, r, POINT_CONVERSION_COMPRESSED, out, 33, ec->ctx) == 33;
end:
    BN_free(c); BN_free(x); EC_POINT_free(r); return ok;
}
int sa_ec_encode(EVP_PKEY *key, unsigned char point[33]) {
    SA_EC ec;
    if (!sa_ec_init(&ec, key, 0)) return 0;
    int ok = EC_POINT_point2oct(ec.group, ec.pub, POINT_CONVERSION_COMPRESSED, point, 33, ec.ctx) == 33;
    sa_ec_clear(&ec); return ok;
}
/* Fixed local EC-Schnorr profile: c = SHAKE256(P_compressed || R_compressed || T, 32).
 * Signature c||x; all scalar byte strings are big-endian. This is not ECDSA/BIP340.
 */
int sa_impl_schnorr_sign(EVP_PKEY *key, SA_VIEW input, SA_BUFFER *out) {
    SA_EC ec; unsigned char p[33], r[33], sig[64]; int ok = 0;
    if (!key || !out || out->data || out->len ||
        (input.len && !input.data)) return sa_fail("invalid Schnorr sign input");
    if (!sa_ec_init(&ec, key, 1)) return 0;
    SA_VIEW parts[3] = { sa_view(p, 33), sa_view(r, 33), input };
    if (EC_POINT_point2oct(ec.group, ec.pub, POINT_CONVERSION_COMPRESSED, p, 33, ec.ctx) != 33 ||
        !sa_ec_nonce(&ec, r) || !sa_shake(parts, 3, sig, 32) || !sa_ec_response(&ec, sig, sig + 32)) goto end;
    out->data = OPENSSL_memdup(sig, sizeof(sig));
    if (!out->data) goto end;
    out->len = sizeof(sig); ok = 1;
end:
    sa_ec_clear(&ec); return ok ? 1 : sa_fail("Schnorr sign failed");
}
int sa_impl_schnorr_verify(EVP_PKEY *key, const unsigned char point[33], SA_VIEW input, SA_VIEW sig) {
    SA_EC ec; unsigned char r[33], c[32]; int ok = 0;
    if (!key || !sig.data || sig.len != 64 ||
        (input.len && !input.data)) return sa_fail("invalid Schnorr verify input");
    if (!sa_ec_init(&ec, key, 0)) return 0;
    SA_VIEW parts[3] = { sa_view(point, 33), sa_view(r, 33), input };
    if (!sa_ec_recover(&ec, sig.data, sa_view(sig.data + 32, 32), r) || !sa_shake(parts, 3, c, 32)) goto end;
    ok = CRYPTO_memcmp(c, sig.data, 32) == 0;
end:
    sa_ec_clear(&ec); return ok ? 1 : sa_fail("Schnorr verify failed");
}
