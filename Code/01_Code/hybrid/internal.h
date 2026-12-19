#ifndef HS_INTERNAL_H
#define HS_INTERNAL_H
#include "hybrid.h"
#include <openssl/evp.h>
struct hs_suite {
    uint32_t id;
    const char *name, *mode, *domain;
    int nested; /* 0: concatenation, 1: strong nesting, 2: Silithium-DGR */
    int schnorr;
};
struct hs_public_key {
    const HS_SUITE *suite;
    EVP_PKEY *t, *q;
    HS_BUFFER encoded;
    unsigned char fingerprint[32];
    unsigned char ec_point[33], fused_tr[64];
};
struct hs_secret_key {
    const HS_SUITE *suite;
    EVP_PKEY *t, *q;
    unsigned char fingerprint[32];
};
int hs_internal_fail(const char *);
int hs_ec_prepare(HS_PUBLIC_KEY *);
int hs_fused_sign_input(const HS_SECRET_KEY *, const HS_PUBLIC_KEY *, HS_VIEW,
                        HS_BUFFER *traditional, HS_BUFFER *pq);
int hs_fused_verify_input(const HS_PUBLIC_KEY *, HS_VIEW, HS_SIGNATURE_PARTS);
int hs_mldsa_mu(EVP_PKEY *, HS_VIEW mu, HS_BUFFER *out, HS_VIEW signature, int signing);
#endif
