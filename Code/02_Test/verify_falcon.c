/* Test-only raw Falcon verifier; deliberately does not link the hybrid core. */
#include <stdio.h>
#include <stdlib.h>
#include "falcon.h"

static unsigned char *read_file(const char *path, size_t *size) {
    FILE *f = fopen(path, "rb");
    unsigned char *data = NULL;
    long length;
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) || (length = ftell(f)) < 0 ||
        length > 20 * 1024 * 1024 || fseek(f, 0, SEEK_SET)) goto end;
    data = malloc(length ? (size_t)length : 1);
    if (!data) goto end;
    if (fread(data, 1, (size_t)length, f) != (size_t)length || ferror(f)) {
        free(data); data = NULL;
    } else *size = (size_t)length;
end:
    fclose(f);
    return data;
}

int main(int argc, char **argv) {
    unsigned char *pub = NULL, *sig = NULL, *message = NULL, *tmp = NULL;
    size_t pub_len = 0, sig_len = 0, message_len = 0;
    int result = 2;
    if (argc != 4) {
        fprintf(stderr, "usage: %s PUBLIC_KEY SIGNATURE MESSAGE\n", argv[0]);
        return 2;
    }
    pub = read_file(argv[1], &pub_len);
    sig = read_file(argv[2], &sig_len);
    message = read_file(argv[3], &message_len);
    tmp = malloc(FALCON_TMPSIZE_VERIFY(9));
    if (!pub || !sig || !message || !tmp ||
        pub_len != FALCON_PUBKEY_SIZE(9) || sig_len != FALCON_SIG_PADDED_SIZE(9)) {
        fprintf(stderr, "invalid Falcon-512 test input or allocation failure\n");
        goto end;
    }
    result = falcon_verify(sig, sig_len, FALCON_SIG_PADDED, pub, pub_len,
                          message, message_len, tmp, FALCON_TMPSIZE_VERIFY(9)) == 0 ? 0 : 1;
end:
    free(pub); free(sig); free(message); free(tmp);
    return result;
}
