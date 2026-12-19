#ifndef SA_ALIGNMENT_H
#define SA_ALIGNMENT_H
#include "single.h"
typedef struct {
    uint32_t suite_id;
    size_t message_bytes;
    SA_VIEW native_context, public_bundle, signature, expected_t_hash, expected_pq_hash, mu;
} SA_REFERENCE_CASE;
typedef struct {
    SA_BUFFER storage;
    SA_VIEW context, app_id;
    size_t count;
    SA_REFERENCE_CASE *cases;
} SA_REFERENCE;
int sa_reference_load(const char *, SA_REFERENCE *);
void sa_reference_free(SA_REFERENCE *);
const char *sa_reference_mode(uint32_t);
const char *sa_reference_name(uint32_t);
SA_ALGORITHM sa_reference_traditional(uint32_t);
int sa_reference_parts(const SA_REFERENCE_CASE *, SA_VIEW *ec_der, SA_VIEW *pq_der,
                        SA_VIEW *traditional, SA_VIEW *pq);
int sa_reference_inputs(const SA_REFERENCE *, const SA_REFERENCE_CASE *, SA_BUFFER *t, SA_BUFFER *pq_input);
int sa_reference_check_mu(const SA_REFERENCE_CASE *, SA_VIEW t);
#endif
