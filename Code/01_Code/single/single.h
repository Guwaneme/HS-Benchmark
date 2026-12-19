#ifndef SINGLE_H
#define SINGLE_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef enum { SA_ECDSA = 1, SA_EC_SCHNORR = 2, SA_ML_DSA_44 = 3 } SA_ALGORITHM;
typedef struct sa_public_key SA_PUBLIC_KEY;
typedef struct sa_secret_key SA_SECRET_KEY;
typedef struct { const unsigned char *data; size_t len; } SA_VIEW;
typedef struct { unsigned char *data; size_t len; } SA_BUFFER;
#define SA_MAX_MESSAGE_BYTES (16u * 1024u * 1024u)
/* Upper bound for encoded hybrid component inputs, including metadata and PK. */
#define SA_MAX_INPUT_BYTES (SA_MAX_MESSAGE_BYTES + 30u + 510u + 8192u + 72u)
#define SA_MAX_CONTEXT_BYTES 255u
#define SA_ECDSA_SIGNATURE_BYTES 64u
#define SA_SCHNORR_SIGNATURE_BYTES 64u
#define SA_MLDSA_SIGNATURE_BYTES 2420u
static inline SA_VIEW sa_view(const void *p, size_t n) { SA_VIEW v = {p, n}; return v; }
static inline SA_VIEW sa_buffer_view(const SA_BUFFER *p) { return sa_view(p->data, p->len); }
const char *sa_last_error(void);
const char *sa_algorithm_name(SA_ALGORITHM);
size_t sa_signature_bytes(SA_ALGORITHM);
void sa_buffer_free(SA_BUFFER *);
void sa_public_key_free(SA_PUBLIC_KEY *);
void sa_secret_key_free(SA_SECRET_KEY *);
/* Outputs must be empty. Buffers are owned by caller; views are borrowed.
 * Public keys are canonical SPKI DER, with no project-specific wrapper.
 * Each KeyGen generates only ONE algorithm's keypair.
 */
int sa_keygen(SA_ALGORITHM, SA_PUBLIC_KEY **, SA_SECRET_KEY **);
int sa_encode_public_key(const SA_PUBLIC_KEY *, SA_BUFFER *);
int sa_decode_public_key(SA_ALGORITHM, SA_VIEW spki, SA_PUBLIC_KEY **);
/* input is the exact component byte string (M, T or the nested outer input).
 * No transcript, application fields or external prehash are silently added.
 * native_context must be empty for the two EC algorithms; ML-DSA accepts 0..255 bytes.
 * Success returns 1. Failure / invalid signature returns 0.
 */
int sa_sign(const SA_SECRET_KEY *, const SA_PUBLIC_KEY *, SA_VIEW input,
            SA_VIEW native_context, SA_BUFFER *);
int sa_verify(const SA_PUBLIC_KEY *, SA_VIEW input, SA_VIEW native_context, SA_VIEW signature);
/* Explicit component-cost interface used by fusion: ML-DSA external mu, exactly 64 bytes.
 * Caller supplies a correctly constructed mu; this is NOT a pure-message signature API.
 */
int sa_mldsa_sign_mu(const SA_SECRET_KEY *, const SA_PUBLIC_KEY *, SA_VIEW mu, SA_BUFFER *);
int sa_mldsa_verify_mu(const SA_PUBLIC_KEY *, SA_VIEW mu, SA_VIEW signature);
#ifdef __cplusplus
}
#endif
#endif
