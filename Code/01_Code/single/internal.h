#ifndef SA_INTERNAL_H
#define SA_INTERNAL_H
#include "single.h"
#include <openssl/evp.h>
struct sa_public_key {
    SA_ALGORITHM algorithm;
    EVP_PKEY *key;
    SA_BUFFER encoded;
    unsigned char fingerprint[32], ec_point[33];
};
struct sa_secret_key {
    SA_ALGORITHM algorithm;
    EVP_PKEY *key;
    unsigned char fingerprint[32];
};
int sa_fail(const char *);
int sa_impl_ecdsa_sign(EVP_PKEY *, SA_VIEW, SA_BUFFER *);
int sa_impl_ecdsa_verify(EVP_PKEY *, SA_VIEW, SA_VIEW);
int sa_impl_schnorr_sign(EVP_PKEY *, SA_VIEW, SA_BUFFER *);
int sa_impl_schnorr_verify(EVP_PKEY *, const unsigned char point[33], SA_VIEW, SA_VIEW);
int sa_impl_mldsa(EVP_PKEY *, SA_VIEW input, SA_VIEW context, int mu,
                  SA_BUFFER *out, SA_VIEW signature, int signing);
int sa_ec_encode(EVP_PKEY *, unsigned char point[33]);
#endif
