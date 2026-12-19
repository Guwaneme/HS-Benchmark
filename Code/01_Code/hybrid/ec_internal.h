#ifndef HS_EC_INTERNAL_H
#define HS_EC_INTERNAL_H
#include "internal.h"
#include <openssl/ec.h>
#include <openssl/bn.h>
typedef struct {
    EC_GROUP *group;
    EC_POINT *pub;
    BN_CTX *ctx;
    BIGNUM *order, *secret, *nonce;
} HS_EC;
int hs_ec_init(HS_EC *, EVP_PKEY *, int signing);
void hs_ec_clear(HS_EC *);
int hs_ec_nonce(HS_EC *, unsigned char encoded[33]);
int hs_ec_response(HS_EC *, const unsigned char challenge[32], unsigned char response[32]);
int hs_ec_recover(HS_EC *, const unsigned char challenge[32], HS_VIEW response,
                  unsigned char encoded[33]);
int hs_shake(const HS_VIEW *, size_t count, unsigned char *, size_t);
#endif
