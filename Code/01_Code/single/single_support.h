#ifndef SA_SUPPORT_H
#define SA_SUPPORT_H
#include "single.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#define REQUIRE(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s: %s\n", __FILE__, __LINE__, #x, sa_last_error()); ERR_print_errors_fp(stderr); exit(1); } } while (0)
#define TEXT(s) sa_view((s), sizeof(s)-1)
#endif
