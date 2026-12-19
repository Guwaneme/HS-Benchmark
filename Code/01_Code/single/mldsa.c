#include "internal.h"
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/params.h>

/* ML-DSA-44 uses the provider's standard parameters and default hedged randomness. */
int sa_impl_mldsa(EVP_PKEY *key, SA_VIEW input, SA_VIEW context, int use_mu,
                  SA_BUFFER *out, SA_VIEW sig, int signing) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new(); int ok = 0;
    OSSL_PARAM params[2];
    if (use_mu) params[0] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_MU, &use_mu);
    else params[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)context.data, context.len);
    params[1] = OSSL_PARAM_construct_end();
    if (!ctx) goto end;
    if (signing) {
        if (EVP_DigestSignInit_ex(ctx, NULL, NULL, NULL, NULL, key, params) <= 0 ||
            !(out->data = OPENSSL_malloc(2420))) goto end;
        out->len = 2420;
        ok = EVP_DigestSign(ctx, out->data, &out->len, input.data, input.len) > 0 && out->len == 2420;
    } else if (EVP_DigestVerifyInit_ex(ctx, NULL, NULL, NULL, NULL, key, params) > 0) {
        ok = EVP_DigestVerify(ctx, sig.data, sig.len, input.data, input.len) == 1;
    }
end:
    EVP_MD_CTX_free(ctx);
    if (!ok) { if (signing) sa_buffer_free(out); return sa_fail("ML-DSA operation failed"); }
    return 1;
}
