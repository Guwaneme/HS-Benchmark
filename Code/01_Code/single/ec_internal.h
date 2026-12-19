#ifndef SA_EC_INTERNAL_H
#define SA_EC_INTERNAL_H
#include "internal.h"
#include <openssl/ec.h>
#include <openssl/bn.h>
typedef struct {
    EC_GROUP *group;
    EC_POINT *pub;
    BN_CTX *ctx;
    BIGNUM *order, *secret, *nonce;
} SA_EC;
int sa_ec_encode(EVP_PKEY *, unsigned char point[33]);
int sa_ec_init(SA_EC *, EVP_PKEY *, int signing);
void sa_ec_clear(SA_EC *);
int sa_ec_nonce(SA_EC *, unsigned char encoded[33]);
int sa_ec_response(SA_EC *, const unsigned char challenge[32], unsigned char response[32]);
int sa_ec_recover(SA_EC *, const unsigned char challenge[32], SA_VIEW response,
                  unsigned char encoded[33]);
int sa_shake(const SA_VIEW *, size_t count, unsigned char *, size_t);
#endif
