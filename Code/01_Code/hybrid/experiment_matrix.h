#ifndef EXPERIMENT_MATRIX_H
#define EXPERIMENT_MATRIX_H
#include "hybrid.h"

/* A/B RSA-PSS-3072, C/D ECDSA-P256, E/F Schnorr-P256.
 * Even pairs: ML-DSA-44; odd pairs: Falcon-512 (padded encoding).
 * Mode 0: parallel concatenation, 1: traditional-inside nesting, 2: published
 * internal combiner. C/fused and E/fused use the SAME Silithium Figure 10
 * kernel under Theorem 7 (ECDSA shared-key components) and Corollary 2
 * (EC-Schnorr components). Both have a Schnorr-type internal response.
 * Mode 3: weak nesting, A only. RSA signs T; ML-DSA signs the raw 384-byte
 * RSA signature, without T. Both components must verify. The original 18
 * profiles retain their IDs. F/fused now follows Figure 6's direct message
 * hash; signatures from the former extra-prehash variant are not compatible.
 */
typedef struct {
    unsigned pair, mode;
    uint32_t id;
    const char *pair_name, *mode_name, *construction, *source, *status;
    int available;
} MX_CASE;
typedef struct mx_key MX_KEY;
typedef struct mx_key_snapshot MX_KEY_SNAPSHOT;

const MX_CASE *mx_case(unsigned pair, unsigned mode);
const char *mx_error(void);
int mx_keygen(const MX_CASE *, MX_KEY **);
void mx_key_free(MX_KEY *);
/* Untimed fixture helper: same-pair clone for another canonical case. EVP
 * handles are retained, Falcon secret bytes copied, and case-specific public
 * caches rebuilt. The result owns its references and survives freeing src.
 * Public-only src yields a public-only clone. *out must initially be NULL. */
int mx_key_clone_for_case(const MX_KEY *src, const MX_CASE *spec, MX_KEY **out);
/* Benchmark setup is explicit: create exports canonical key bytes into RAM
 * outside timing; materialize imports fresh EVP objects and rebuilds caches.
 * Snapshot private buffers are cleansed on free and are never written/logged.
 * src->has_secret selects private/public; snapshots survive freeing src.
 * ML-DSA uses FIPS 204 expanded sk bytes, never a seed-only private encoding.
 * A timed materialize+operation measures key loading/state preparation plus
 * the operation, including import checks; it is not a minimal Sign kernel. */
int mx_key_snapshot_create(const MX_KEY *src, MX_KEY_SNAPSHOT **out);
/* Public snapshot directly from either kind of holder; no import/cache setup. */
int mx_key_snapshot_create_public(const MX_KEY *src, MX_KEY_SNAPSHOT **out);
void mx_key_snapshot_free(MX_KEY_SNAPSHOT *snapshot);
int mx_key_materialize(const MX_KEY_SNAPSHOT *snapshot, MX_KEY **out);
int mx_key_materialize_for_case(const MX_KEY_SNAPSHOT *snapshot, const MX_CASE *spec, MX_KEY **out);
/* Versioned, bounded binary transport for pipe/socket fds; regular files are
 * rejected. Caller must use a private inherited anonymous pipe/local socket.
 * receive only loads bytes, never imports a key.
 * The caller owns fd; on any partial-transfer failure discard that stream.
 * No authentication/encryption is added: use a private local inherited fd. */
int mx_key_snapshot_send(const MX_KEY_SNAPSHOT *snapshot, int fd);
int mx_key_snapshot_receive(int fd, MX_KEY_SNAPSHOT **out);
int mx_public_encode(const MX_KEY *, HS_BUFFER *);
int mx_public_decode(const MX_CASE *, HS_VIEW, MX_KEY **);
int mx_input(const MX_KEY *, HS_VIEW message, HS_VIEW context, HS_VIEW app_id, HS_BUFFER *);
int mx_sign(const MX_KEY *, HS_VIEW message, HS_VIEW context, HS_VIEW app_id, HS_BUFFER *);
int mx_verify(const MX_KEY *, HS_VIEW message, HS_VIEW context, HS_VIEW app_id, HS_VIEW signature);
int mx_decode_signature(const MX_CASE *, HS_VIEW, HS_SIGNATURE_PARTS *);
#endif
