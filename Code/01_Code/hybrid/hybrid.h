#ifndef HYBRID_H
#define HYBRID_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HS_ECDSA_BYTES 64u
#define HS_MLDSA_BYTES 2420u
#define HS_SIGNATURE_BYTES 2496u /* Legacy / independent-component suites. Query the suite for general use. */
#define HS_FUSED_SIGNATURE_BYTES 2464u
#define HS_MAX_MESSAGE_BYTES (16u * 1024u * 1024u)
#define HS_MAX_CONTEXT_BYTES 255u
#define HS_MAX_APP_ID_BYTES 255u

typedef struct hs_suite HS_SUITE;
typedef struct hs_public_key HS_PUBLIC_KEY;
typedef struct hs_secret_key HS_SECRET_KEY;
typedef struct { const unsigned char *data; size_t len; } HS_VIEW;
typedef struct { unsigned char *data; size_t len; } HS_BUFFER;
/* Fused suites expose a 32-byte response in traditional, not a standalone signature. */
typedef struct { HS_VIEW traditional, post_quantum; } HS_SIGNATURE_PARTS;

extern const HS_SUITE HS_CONCAT;
extern const HS_SUITE HS_NESTED;
extern const HS_SUITE HS_SCHNORR_CONCAT;
extern const HS_SUITE HS_SCHNORR_NESTED;
extern const HS_SUITE HS_FUSED;

static inline HS_VIEW hs_view(const void *data, size_t len) {
    HS_VIEW v = { (const unsigned char *)data, len };
    return v;
}
static inline HS_VIEW hs_buffer_view(const HS_BUFFER *b) {
    return hs_view(b->data, b->len);
}

uint32_t hs_suite_id(const HS_SUITE *suite);
const char *hs_suite_name(const HS_SUITE *suite);
const char *hs_suite_mode(const HS_SUITE *suite);
size_t hs_suite_signature_bytes(const HS_SUITE *suite);
const char *hs_last_error(void);
void hs_buffer_free(HS_BUFFER *buffer);
void hs_public_key_free(HS_PUBLIC_KEY *key);
void hs_secret_key_free(HS_SECRET_KEY *key);

/* All output slots must be empty (NULL or {0}). Successful buffer/key outputs
 * belong to the caller. Release them with the matching hs_*_free function.
 * A zero-length view may have data == NULL. Nonempty views may not.
 * Return 1 on success, 0 on failure; verify also returns 0 for invalid input.
 * Objects are opaque, must come from this library, and must not be shallow-copied.
 * Signature parts borrow the encoded signature's storage; keep it alive.
 */
int hs_keygen(const HS_SUITE *, HS_PUBLIC_KEY **, HS_SECRET_KEY **);
int hs_encode_public_key(const HS_PUBLIC_KEY *, HS_BUFFER *);
int hs_decode_public_key(const HS_SUITE *, HS_VIEW, HS_PUBLIC_KEY **);
int hs_encode_signing_input(const HS_PUBLIC_KEY *, HS_VIEW message,
                           HS_VIEW context, HS_VIEW app_id, HS_BUFFER *);
int hs_encode_pq_input(const HS_SUITE *, HS_VIEW input, HS_VIEW traditional,
                       HS_BUFFER *);
int hs_encode_signature(const HS_SUITE *, HS_VIEW traditional,
                        HS_VIEW post_quantum, HS_BUFFER *);
int hs_decode_signature(const HS_SUITE *, HS_VIEW, HS_SIGNATURE_PARTS *);
int hs_sign(const HS_SECRET_KEY *, const HS_PUBLIC_KEY *, HS_VIEW message,
            HS_VIEW context, HS_VIEW app_id, HS_BUFFER *);
int hs_verify(const HS_PUBLIC_KEY *, HS_VIEW message, HS_VIEW context,
              HS_VIEW app_id, HS_VIEW signature);

/* Component hooks for isolated experiments; use hs_sign/hs_verify in applications.
 * Hooks reject incompatible suites; fused suites do not expose standalone hooks.
 */
int hs_ecdsa_sign(const HS_SECRET_KEY *, HS_VIEW, HS_BUFFER *);
int hs_ecdsa_verify(const HS_PUBLIC_KEY *, HS_VIEW, HS_VIEW signature);
int hs_mldsa_sign(const HS_SECRET_KEY *, HS_VIEW, HS_BUFFER *);
int hs_mldsa_verify(const HS_PUBLIC_KEY *, HS_VIEW, HS_VIEW signature);
int hs_schnorr_sign(const HS_SECRET_KEY *, HS_VIEW, HS_BUFFER *);
int hs_schnorr_verify(const HS_PUBLIC_KEY *, HS_VIEW, HS_VIEW signature);

#ifdef __cplusplus
}
#endif
#endif
